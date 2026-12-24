// Copyright (C) 2026 Nexus Nicholson
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package stateres

import (
	"context"
	"slices"

	"go.mau.fi/util/exmaps"

	"maunium.net/go/mautrix/id"
)

// authChain recursively calculates the auth chain for a given event (i.e. every auth event leading up to it).
//
// See: https://spec.matrix.org/v1.17/rooms/v12/#definitions.
func authChain(
	ctx context.Context,
	eventID id.EventID,
	fetchEvent FetchEventFunc,
	memo map[id.EventID][]id.EventID,
) ([]id.EventID, error) {
	if memo == nil {
		memo = make(map[id.EventID][]id.EventID)
	}
	if chain, ok := memo[eventID]; ok {
		return chain, nil
	}

	evt, err := fetchEvent(ctx, eventID)
	if err != nil {
		return nil, err
	}
	if evt == nil {
		memo[eventID] = nil
		return nil, nil
	}

	chain := make(exmaps.Set[id.EventID])
	for _, authEventID := range evt.AuthEvents {
		authChainResult, err := authChain(ctx, authEventID, fetchEvent, memo)
		if err != nil {
			return nil, err
		}
		if authChainResult == nil {
			continue
		}
		chain.Add(authEventID)
		chain.AddSeq(slices.Values(authChainResult))
	}
	authEvents := chain.AsList()
	memo[eventID] = authEvents
	return authEvents, nil
}
