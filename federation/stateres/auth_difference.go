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

// authDifference calculates the difference in auth chains between a set of events.
//
// In essence, this calculates all auth events that aren't mutual to every event in the set.
//
// See: https://spec.matrix.org/v1.17/rooms/v12/#definitions.
func authDifference(ctx context.Context, eventIDs []id.EventID, fetchEvent FetchEventFunc) ([]id.EventID, error) {
	if len(eventIDs) == 0 {
		return nil, nil
	}

	chains := make([]exmaps.Set[id.EventID], 0, len(eventIDs))
	for _, eventID := range eventIDs {
		chain, err := authChain(ctx, eventID, fetchEvent)
		if err != nil {
			return nil, err
		}
		chains = append(chains, exmaps.NewSetWithItems(chain))
	}

	union := maps.Clone(chains[0])
	intersection := chains[0]
	for _, chain := range chains[1:] {
		maps.Copy(union, chain)
		intersection = setIntersection(intersection, chain)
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
