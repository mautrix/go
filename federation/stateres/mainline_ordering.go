// Copyright (c) 2026 Nexus Nicholson
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package stateres

import (
	"cmp"
	"context"
	"fmt"
	"math"
	"slices"
	"strings"

	"go.mau.fi/util/exmaps"

	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/federation/pdu"
	"maunium.net/go/mautrix/id"
)

// mainlineSort calls ReverseTopologicalSort with mainline sorting parameters.
//
// See: https://spec.matrix.org/v1.18/rooms/v12/#definitions
func mainlineSort(
	ctx context.Context,
	eventIDs []id.EventID,
	fetchEvent FetchEventFunc,
	depths map[id.EventID]int,
) ([]id.EventID, error) {
	eventMap := make(map[id.EventID]*pdu.PDU, len(eventIDs))
	for _, eventID := range eventIDs {
		e, err := fetchEvent(ctx, eventID)
		if err != nil {
			return nil, err
		}
		if e != nil {
			eventMap[eventID] = e
		}
	}
	key := func(x, y id.EventID) int {
		// negative = x < y, positive = x > y
		// x < y if:
		// 1. the mainline position of x is greater than the mainline position of y
		xpos := depths[x]
		ypos := depths[y]
		if xpos != ypos {
			// y - x will give us a negative number if x's depth is greater than y's (y wins on smaller depth)
			return ypos - xpos
		}
		// 2. x's `origin_server_ts` is less than y's `origin_server_ts`
		xts := eventMap[x]
		yts := eventMap[y]
		if tsDiff := cmp.Compare(xts.OriginServerTS, yts.OriginServerTS); tsDiff != 0 {
			// y - x will give us a negative number if x is newer than y (y wins on lower age)
			return tsDiff
		}

		// 3. x's event_id is less than y's event_id
		// strings.Compare returns -1 if x < y.
		// It can return zero if x == y, but the world's on fire if we get this far.
		return strings.Compare(x.String(), y.String())
	}
	return slices.SortedStableFunc(slices.Values(eventIDs), key), nil
}

// mainlineOrdering sorts the given slice of event IDs based on their mainline position.
//
// See also: https://spec.matrix.org/v1.17/rooms/v12/#definitions
func mainlineOrdering(
	ctx context.Context,
	eventIDs []id.EventID,
	powerLevelEvent *pdu.PDU,
	opts *ResolveOpts,
) ([]id.EventID, error) {
	if len(eventIDs) <= 1 {
		return eventIDs, nil
	}
	if powerLevelEvent == nil {
		// No power level event, just return events in lexicographical order
		return mainlineSort(ctx, eventIDs, opts.FetchEvent, make(map[id.EventID]int))
	}

	ml0eventID, err := powerLevelEvent.GetEventID(opts.RoomVersion)
	if err != nil {
		return nil, fmt.Errorf("failed to calculate the event ID of power level index 0: %w", err)
	}

	mainline := []id.EventID{ml0eventID}
	seen := make(exmaps.Set[id.EventID])
	var walk func(id.EventID) error
	walk = func(evtID id.EventID) error {
		if seen.Has(evtID) {
			return nil
		}
		evt, err := opts.FetchEvent(ctx, evtID)
		if err != nil || evt == nil {
			return fmt.Errorf("failed to fetch event %s during mainline ordering walk: %w", evtID, err)
		}
		seen.Add(evtID)
		if !isPowerLevelEvent(evt) {
			return nil
		}
		for _, aeID := range evt.AuthEvents {
			if seen.Has(aeID) {
				continue
			}
			ae, err := opts.FetchEvent(ctx, aeID)
			if err != nil {
				return fmt.Errorf(
					"failed to fetch auth event %s during mainline ordering walk of %s: %w",
					aeID,
					evtID,
					err,
				)
			}
			if ae != nil && ae.Type == event.StatePowerLevels.Type && ae.StateKey != nil && *ae.StateKey == "" {
				mainline = append(mainline, aeID)
				if err := walk(aeID); err != nil {
					return err
				}
				return nil
			}
			seen.Add(aeID)
		}
		return nil
	}
	if err := walk(mainline[0]); err != nil {
		return nil, err
	}

	depths := make(map[id.EventID]int, len(eventIDs))
	mainlineDepths := make(map[id.EventID]int, len(mainline))
	for idx, eventID := range mainline {
		mainlineDepths[eventID] = min(idx, math.MaxInt-1)
	}

	// Find the closest mainline depth
	var closestMainline func(id.EventID) (int, error)
	closestMainline = func(eID id.EventID) (int, error) {
		evt, err := opts.FetchEvent(ctx, eID)
		if err != nil {
			return 0, fmt.Errorf("failed to fetch event %s during mainline ordering walk: %w", eID, err)
		}
		if evt == nil {
			return math.MaxInt, nil
		}
		for _, aeID := range evt.AuthEvents {
			ae, err := opts.FetchEvent(ctx, aeID)
			if err != nil {
				return 0, fmt.Errorf("failed to fetch auth event %s: %w", aeID, err)
			}
			if !isPowerLevelEvent(ae) {
				continue
			}
			if depth, ok := mainlineDepths[aeID]; ok {
				return depth, nil
			}
			d, err := closestMainline(aeID)
			if err != nil {
				return 0, err
			}
			if d != math.MaxInt {
				return d, nil
			}
		}
		return math.MaxInt, nil
	}

	for _, eventID := range eventIDs {
		depths[eventID], err = closestMainline(eventID)
		if err != nil {
			return nil, err
		}
	}

	return mainlineSort(ctx, eventIDs, opts.FetchEvent, depths)
}

func isPowerLevelEvent(evt *pdu.PDU) bool {
	return evt != nil && evt.Type == event.StatePowerLevels.Type && evt.StateKey != nil && *evt.StateKey == ""
}
