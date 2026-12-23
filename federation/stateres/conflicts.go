// Copyright (c) 2026 Nexus Nicholson
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package stateres

import (
	"maps"

	"go.mau.fi/util/exmaps"

	"maunium.net/go/mautrix/federation/pdu"
	"maunium.net/go/mautrix/id"
)

// StateSet represents a map of {(type, key): Set[V]}, where V is a set of event IDs that belong to state
// events. Generally this is used to represent state keys with multiple, conflicting state events as values.
//
// Each map key should always have more than one entry - otherwise, the sole value should go in a StateMap instead.
type StateSet map[pdu.StateKey]exmaps.Set[id.EventID]

func (ss StateSet) Flattened() exmaps.Set[id.EventID] {
	flat := make(exmaps.Set[id.EventID])
	for _, set := range ss {
		maps.Copy(flat, set)
	}
	return flat
}

// splitConflicts separates the conflicting events in the given incoming state maps,
// returning (non-conflicting, conflicting).
// See also: StateMap, StateSet.
//
// This function never returns nil.
func splitConflicts(incoming []StateMap) (StateMap, StateSet) {
	if len(incoming) == 0 {
		return make(StateMap), make(StateSet)
	}
	// We'll start by only having a conflicting set.
	// Once we've finished going over all the incoming maps, we can deduce non-conflicting ones by
	// filtering for keys with only one value.
	conflicting := make(StateSet)

	for _, stateMap := range incoming {
		for key, value := range stateMap {
			if _, ok := conflicting[key]; !ok {
				conflicting[key] = make(exmaps.Set[id.EventID])
			}
			conflicting[key].Add(value)
		}
	}

	// Now filter out keys with more than one value
	nonconflicting := make(StateMap)
	for key, values := range conflicting {
		if values.Size() == 1 {
			nonconflicting[key] = values.AsList()[0]
			delete(conflicting, key)
		}
	}

	return nonconflicting, conflicting
}
