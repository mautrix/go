// Copyright (c) 2026 Nexus Nicholson
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package stateres

import (
	"context"
	"maps"
	"slices"

	"go.mau.fi/util/exmaps"

	"maunium.net/go/mautrix/id"
)

// authDifference calculates the difference between the auth chains of a set of state sets.
//
// Each state set's auth chain is the union of the auth chains of all events in that state set.
//
// See: https://spec.matrix.org/v1.17/rooms/v12/#definitions.
func authDifference(ctx context.Context, stateSets []StateMap, fetchEvent FetchEventFunc) ([]id.EventID, error) {
	if len(stateSets) == 0 {
		return nil, nil
	}

	var union, intersection exmaps.Set[id.EventID]
	chains := make(map[id.EventID][]id.EventID, len(stateSets))
	for i, stateSet := range stateSets {
		stateChain := make(exmaps.Set[id.EventID])
		for _, eventID := range stateSet {
			chain, ok := chains[eventID]
			if !ok {
				var err error
				chain, err = authChain(ctx, eventID, fetchEvent)
				if err != nil {
					return nil, err
				}
				chains[eventID] = chain
			}
			stateChain.AddSeq(slices.Values(chain))
		}

		if i == 0 {
			union = maps.Clone(stateChain)
			intersection = stateChain
		} else {
			maps.Copy(union, stateChain)
			intersection = setIntersection(intersection, stateChain)
		}
	}

	return setDifference(union, intersection).AsList(), nil
}

func setIntersection[T comparable](a, b exmaps.Set[T]) exmaps.Set[T] {
	intersectionSet := make(exmaps.Set[T], max(len(a), len(b)))
	for element := range a {
		if b.Has(element) {
			intersectionSet.Add(element)
		}
	}
	for element := range b {
		if a.Has(element) {
			intersectionSet.Add(element)
		}
	}
	return intersectionSet
}

func setDifference[T comparable](a, b exmaps.Set[T]) exmaps.Set[T] {
	differenceSet := make(exmaps.Set[T], max(len(a), len(b)))
	for element := range a {
		if !b.Has(element) {
			differenceSet.Add(element)
		}
	}
	return differenceSet
}
