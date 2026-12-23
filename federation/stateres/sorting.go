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

// ReverseTopologicalSort performs a reverse topological sort on the given graph (returns dependants before their
// dependencies).
//
// The graph provided to this function is not mutated. Which tree (auth or prev) is walked can be changed by supplying a
// different TreeKind.
func ReverseTopologicalSort(
	graph map[id.EventID]*pdu.PDU,
	sortWithKey func(a, b id.EventID) int,
	tree TreeKind,
) (result []id.EventID, err error) {
	// N.B. This function is documented under the assumption that it is handling auth events, as that is the typical
	// use-case, however it supports sorting by prev events too, and the same concepts apply.

	// Implementation based on (helpful reading):
	// 1. https://matrix.org/docs/older/stateres-v2/#kahn-s-algorithm
	// 2. https://github.com/matrix-org/gomatrixserverlib/blob/c9c46872/stateresolutionv2.go#L1025
	// 3. https://github.com/aofxta/Go-Algorithms/blob/06954bfe/graph/kahn.go
	// 4. https://github.com/element-hq/synapse/blob/8cd695a7/synapse/state/v2.py#L934
	// 5. https://spec.matrix.org/v1.18/rooms/v12/#definitions

	inDegrees := make(map[id.EventID]uint, len(graph))

	for eventID, node := range graph {
		if node == nil {
			return nil, fmt.Errorf("%w in input graph: %s", ErrNilNode, eventID)
		}
		// If we haven't seen this event yet, it has zero dependencies that we know of.
		// This will be incremented when another event references this one in its auth_events.
		if _, ok := inDegrees[eventID]; !ok {
			inDegrees[eventID] = 0
		}
		// For each event this one depends on, increment their dependency count by one.
		for _, authEventID := range getDependencies(tree, node) {
			if _, ok := graph[authEventID]; !ok {
				continue
			}
			inDegrees[authEventID]++
		}
	}

	// Now we find the events with zero dependencies, and process those first.
	queue := make([]id.EventID, 0, len(graph))
	for node := range graph {
		dependencies := inDegrees[node]
		if dependencies == 0 {
			queue = append(queue, node)
		}
	}
	// And sort it, since maps in Go aren't ordered.
	slices.SortStableFunc(queue, sortWithKey)

	// Now we can begin processing.
	// The below slice will always be a stable-ordered list by nature of the insertion order being sorted.
	result = make([]id.EventID, 0, len(graph))
	for len(queue) > 0 {
		// Get a node. All queue entries have zero remaining dependents, which means they can be inserted immediately
		// into result.
		eventID := queue[0]
		queue = queue[1:]
		evt := graph[eventID]
		if evt == nil {
			return nil, fmt.Errorf(
				"%w during sorting: %q is not in the graph map, but was in the queue",
				ErrNilNode,
				eventID,
			)
		}
		result = append(result, eventID)

		// Since we've now "resolved" this event, we can decrement the dependency counts for the events it depends on.
		for _, edge := range getDependencies(tree, evt) {
			if _, ok := graph[edge]; !ok {
				continue
			}
			inDegrees[edge]--

			// If the dependency no longer has any dependencies, it is eligible to be added to the queue.
			if degrees := inDegrees[edge]; degrees == 0 {
				queue = append(queue, edge)
			}
		}
		// Re-sort the queue.
		slices.SortStableFunc(queue, sortWithKey)
	}
	// And tada! If all has gone according to plan, every node no longer has any dependants, and the queue is empty.
	// We'll do a sanity check here to ensure the result is the same size as the input.
	// If it isn't, it's possible that we encountered a cycle, meaning this isn't a DAG.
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

// TopologicalSort performs a topological sort on the given graph (returns dependants before their dependencies).
// This literally just calls slices.Reverse on the result of reverseTopologicalSort.
//
// The graph provided to this function is not mutated. Which tree (auth or prev) is walked can be changed by supplying a
// different TreeKind.
func TopologicalSort(
	graph map[id.EventID]*pdu.PDU,
	sortWithKey func(a, b id.EventID) int,
	tree TreeKind,
) ([]id.EventID, error) {
	result, err := ReverseTopologicalSort(graph, sortWithKey, tree)
	slices.Reverse(result)
	return result, err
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
	return ReverseTopologicalSort(eventMap, key, AuthEventTree)
}

// LexicographicalTopologicalSort performs a reverse topological sort with lexicographical ordering.
// That is, the tie-break is based on solely the event IDs themselves.
// Most callers will prefer ReverseTopologicalPowerSort, which also accounts for power levels.
func LexicographicalTopologicalSort(graph map[id.EventID]*pdu.PDU, tree TreeKind) ([]id.EventID, error) {
	key := func(a, b id.EventID) int {
		return strings.Compare(b.String(), a.String())
	}
	return TopologicalSort(graph, key, tree)
}
