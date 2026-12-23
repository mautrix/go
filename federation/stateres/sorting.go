// Copyright (c) 2026 Nexus Nicholson
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package stateres

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/rs/zerolog"
	"github.com/tidwall/gjson"
	"go.mau.fi/util/exgjson"
	"go.mau.fi/util/exmaps"

	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/federation/pdu"
	"maunium.net/go/mautrix/id"
)

// TreeKind indicates what type of tree should be walked in ReverseTopologicalSort.
type TreeKind uint8

const (
	// AuthEventTree instructs ReverseTopologicalSort to walk the `auth_events` tree.
	AuthEventTree TreeKind = iota
	// PrevEventTree instructs ReverseTopologicalSort to walk the `prev_events` tree.
	PrevEventTree
)

func getDependencies(tree TreeKind, p *pdu.PDU) []id.EventID {
	switch tree {
	case AuthEventTree:
		return p.AuthEvents
	case PrevEventTree:
		return p.PrevEvents
	default:
		return nil
	}
}

var (
	ErrNilNode         = errors.New("nil node")
	ErrSizeDiscrepancy = errors.New("size discrepancy")
)

// TopologicalSort performs a topological sort on the given graph (returns dependencies before their dependants).
//
// The graph provided to this function is not mutated. Which tree (auth or prev) is walked can be changed by supplying a
// different TreeKind.
func TopologicalSort(
	graph map[id.EventID]*pdu.PDU,
	sortWithKey func(a, b id.EventID) int,
	tree TreeKind,
) ([]id.EventID, error) {
	dependencies := make(map[id.EventID]uint, len(graph))
	dependants := make(map[id.EventID][]id.EventID, len(graph))

	for eventID, node := range graph {
		if node == nil {
			return nil, fmt.Errorf("%w in input graph: %s", ErrNilNode, eventID)
		}
		dependencies[eventID] = 0
	}
	for eventID, node := range graph {
		for _, dependency := range getDependencies(tree, node) {
			if _, ok := graph[dependency]; !ok {
				continue
			}
			dependencies[eventID]++
			dependants[dependency] = append(dependants[dependency], eventID)
		}
	}

	queue := make([]id.EventID, 0, len(graph))
	for eventID, count := range dependencies {
		if count == 0 {
			queue = append(queue, eventID)
		}
	}
	slices.SortStableFunc(queue, sortWithKey)

	result := make([]id.EventID, 0, len(graph))
	for len(queue) > 0 {
		eventID := queue[0]
		queue = queue[1:]
		result = append(result, eventID)

		for _, dependant := range dependants[eventID] {
			dependencies[dependant]--
			if dependencies[dependant] == 0 {
				queue = append(queue, dependant)
			}
		}
		slices.SortStableFunc(queue, sortWithKey)
	}

	if len(result) != len(graph) {
		return nil, fmt.Errorf(
			"%w in sorted nodes and input graph: computed %d sorted nodes, but had an input of %d nodes",
			ErrSizeDiscrepancy,
			len(result),
			len(graph),
		)
	}
	return result, nil
}

// addEventAndAuthChain is a helper that adds the apex event to the graph, and then each of its auth events.
func addEventAndAuthChain(
	ctx context.Context,
	graph map[id.EventID]exmaps.Set[id.EventID],
	apex id.EventID,
	fetchEvent FetchEventFunc,
) error {
	todo := []id.EventID{apex}
	for len(todo) > 0 {
		work := todo[0]
		todo = todo[1:]
		if _, ok := graph[work]; !ok {
			graph[work] = make(exmaps.Set[id.EventID])
		}

		evt, err := fetchEvent(ctx, work)
		if err != nil {
			return err
		}
		if evt != nil {
			for _, aeID := range evt.AuthEvents {
				if _, ok := graph[aeID]; !ok {
					todo = append(todo, aeID)
					graph[aeID] = make(exmaps.Set[id.EventID])
				}
				graph[work].Add(aeID)
			}
		}
	}
	return nil
}

// plForSender is a helper that determines a sender's power level at a specific event.
// If the create event cannot be found, and the specific event is itself not a create event, this function panics.
// Otherwise, normal PL determination is performed (creators honoured, no powerlevel event, etc.)
func plForSender(
	ctx context.Context,
	roomVersion id.RoomVersion,
	evtID id.EventID,
	fetchEvent FetchEventFunc,
) (int, error) {
	evt, err := fetchEvent(ctx, evtID)
	if err != nil || evt == nil {
		return 0, err
	}
	var powerLevels, create *pdu.PDU
	if roomVersion.RoomIDIsCreateEventID() && evt.RoomID != "" {
		create, err = fetchEvent(ctx, id.EventID("$"+evt.RoomID[1:]))
		if err != nil {
			return 0, err
		}
		if create == nil {
			return 0, ErrMissingCreateEvent
		}
		if create.Type != event.StateCreate.Type || create.StateKey == nil || *create.StateKey != "" {
			return 0, fmt.Errorf("invalid create event $%s: not a create event", evt.RoomID[1:])
		}
	}
	for _, aeID := range evt.AuthEvents {
		ae, err := fetchEvent(ctx, aeID)
		if err != nil {
			return 0, err
		}
		if ae == nil || ae.StateKey == nil || *ae.StateKey != "" {
			continue
		}
		switch ae.Type {
		case event.StatePowerLevels.Type:
			powerLevels = ae
		case event.StateCreate.Type:
			create = ae
		default:
		}
	}
	if create != nil && roomVersion.PrivilegedRoomCreators() {
		if evt.Sender == create.Sender {
			return math.MaxInt, nil
		}
		if additional := gjson.GetBytes(create.Content, "additional_creators"); additional.IsArray() {
			for _, result := range additional.Array() {
				if result.Str == evt.Sender.String() {
					return math.MaxInt, nil
				}
			}
		}
	}
	if powerLevels == nil {
		// If there's no power level, check if they are the creator of the room.
		if create == nil {
			return 0, nil
		}
		if roomVersion.CreatorInContent() {
			if gjson.GetBytes(create.Content, "creator").Str == evt.Sender.String() {
				return 100, nil
			}
		} else if create.Sender == evt.Sender {
			return 100, nil
		}
		return 0, nil
	}
	var usersDefault int
	if raw := gjson.GetBytes(powerLevels.Content, "users_default"); raw.Exists() && raw.Type == gjson.Number {
		usersDefault, err = strconv.Atoi(raw.String())
		if err != nil {
			return 0, fmt.Errorf("failed to parse users_default: %w", err)
		}
	}
	if raw := gjson.GetBytes(powerLevels.Content, exgjson.Path("users", evt.Sender.String())); raw.Exists() && raw.Type == gjson.Number {
		var userPowerLevel int
		userPowerLevel, err = strconv.Atoi(raw.String())
		if err != nil {
			return 0, fmt.Errorf("failed to parse users[%q]: %w", evt.Sender, err)
		}
		return userPowerLevel, nil
	}
	return usersDefault, nil
}

// ReverseTopologicalPowerSort sorts the incoming event IDs based on their reversed topological power ordering.
//
// See: https://spec.matrix.org/v1.18/rooms/v12/#definitions
//
// See also (internal): reverseTopologicalSort.
func ReverseTopologicalPowerSort(
	ctx context.Context,
	roomVersion id.RoomVersion,
	eventIDs []id.EventID,
	fetchEvent FetchEventFunc,
) ([]id.EventID, error) {
	eventMap := make(map[id.EventID]*pdu.PDU, len(eventIDs))
	fe := func(ctx context.Context, eid id.EventID) (*pdu.PDU, error) {
		if evt, ok := eventMap[eid]; ok {
			return evt, nil
		}
		evt, err := fetchEvent(ctx, eid)
		if err != nil {
			return nil, err
		}
		eventMap[eid] = evt
		return evt, nil
	}
	graph := make(map[id.EventID]exmaps.Set[id.EventID], len(eventIDs))
	for _, eventID := range eventIDs {
		zerolog.Ctx(ctx).Trace().Stringer("event_id", eventID).Msg("Resolving auth chain for event")
		err := addEventAndAuthChain(ctx, graph, eventID, fetchEvent)
		if err != nil {
			return nil, err
		}
		zerolog.Ctx(ctx).Trace().Stringer("event_id", eventID).Msg("Resolved")
	}
	plMap := make(map[id.EventID]int, len(graph))
	for eventID := range graph {
		var err error
		plMap[eventID], err = plForSender(ctx, roomVersion, eventID, fe)
		if err != nil {
			zerolog.Ctx(ctx).
				Warn().
				Err(err).
				Stringer("event_id", eventID).
				Msg("Failed to get sender power level at event")
		}
	}
	key := func(a, b id.EventID) int {
		ea := eventMap[a]
		eb := eventMap[b]
		apl := plMap[a]
		bpl := plMap[b]

		// If A's power level is greater than B's power level, A > B
		if apl != bpl {
			return apl - bpl
		}

		// If A's origin_server_ts is less than B's, A > B
		tsDiff := eb.OriginServerTS - ea.OriginServerTS
		if tsDiff != 0 {
			return int(tsDiff)
		}

		// Otherwise, just which event has a better ID.
		return strings.Compare(a.String(), b.String())
	}
	return TopologicalSort(eventMap, key, AuthEventTree)
}

// LexicographicalTopologicalSort performs a reverse topological sort with lexicographical ordering.
// That is, the tie-break is based on solely the event IDs themselves.
// Most callers will prefer ReverseTopologicalPowerSort, which also accounts for power levels.
func LexicographicalTopologicalSort(graph map[id.EventID]*pdu.PDU, tree TreeKind) ([]id.EventID, error) {
	key := func(a, b id.EventID) int {
		return strings.Compare(a.String(), b.String())
	}
	return TopologicalSort(graph, key, tree)
}
