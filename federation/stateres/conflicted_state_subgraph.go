// Copyright (c) 2026 Nexus Nicholson
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package stateres

import (
	"context"
	"maps"

	"go.mau.fi/util/exmaps"

	"maunium.net/go/mautrix/id"
)

// conflictedStateSubgraph computes the subgraph of auth events that connect events in the
// conflicted state set. Starting from an event in the conflicted state set and following auth_events edges may lead to
// another event in the conflicted state set. The union of all such paths between any pair of events in the conflicted
// state set (including endpoints) forms a subgraph of the original auth_event graph, called the conflicted state
// subgraph.
//
// See: https://spec.matrix.org/v1.17/rooms/v12/#definitions.
func conflictedStateSubgraph(
	ctx context.Context,
	conflictedStateSet exmaps.Set[id.EventID],
	fetchEvent FetchEventFunc,
) (exmaps.Set[id.EventID], error) {
	if conflictedStateSet.Size() == 0 {
		return nil, nil
	}

	reachableFromConflicted := maps.Clone(conflictedStateSet)
	predecessors := make(map[id.EventID]exmaps.Set[id.EventID])
	pending := conflictedStateSet.AsList()
	fetched := make(exmaps.Set[id.EventID])

	for len(pending) > 0 {
		current := pending[0]
		pending = pending[1:]
		if fetched.Has(current) {
			continue
		}
		fetched.Add(current)
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		evt, err := fetchEvent(ctx, current)
		if err != nil {
			return nil, err
		}
		if evt == nil {
			continue
		}
		for _, authEventID := range evt.AuthEvents {
			predecessorSet, ok := predecessors[authEventID]
			if !ok {
				predecessorSet = make(exmaps.Set[id.EventID])
				predecessors[authEventID] = predecessorSet
			}
			predecessorSet.Add(current)
			if !reachableFromConflicted.Has(authEventID) {
				reachableFromConflicted.Add(authEventID)
				pending = append(pending, authEventID)
			}
		}
	}

	canReachConflicted := maps.Clone(conflictedStateSet)
	pending = conflictedStateSet.AsList()
	visited := make(exmaps.Set[id.EventID])
	for len(pending) > 0 {
		current := pending[0]
		pending = pending[1:]
		if visited.Has(current) {
			continue
		}
		visited.Add(current)
		predecessorSet, ok := predecessors[current]
		if !ok {
			continue
		}
		for predecessor := range predecessorSet {
			if !canReachConflicted.Has(predecessor) {
				canReachConflicted.Add(predecessor)
				pending = append(pending, predecessor)
			}
		}
	}

	subgraph := maps.Clone(conflictedStateSet)
	maps.Copy(subgraph, setIntersection(reachableFromConflicted, canReachConflicted))
	return subgraph, nil
}
