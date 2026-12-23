// Copyright (C) 2026 Nexus Nicholson
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package stateres

import (
	"context"

	"go.mau.fi/util/exmaps"

	"maunium.net/go/mautrix/federation/pdu"

	"maunium.net/go/mautrix/id"
)

// authChain recursively calculates the auth chain for a given event (i.e. every auth event leading up to it).
//
// See: https://spec.matrix.org/v1.17/rooms/v12/#definitions.
func authChain(ctx context.Context, eventID id.EventID, fetchEvent FetchEventFunc) ([]id.EventID, error) {
	root, err := fetchEvent(ctx, eventID)
	if err != nil || root == nil {
		return nil, err
	}
	chain := make(exmaps.Set[id.EventID])

	var walker func(evt *pdu.PDU) error
	walker = func(evt *pdu.PDU) error {
		for _, aeid := range evt.AuthEvents {
			if chain.Has(aeid) {
				continue
			}
			ae, err := fetchEvent(ctx, aeid)
			if err != nil {
				return err
			}
			if ae == nil {
				continue
			}
			chain.Add(aeid)
			if err := walker(ae); err != nil {
				return err
			}
		}
		return nil
	}
	err = walker(root)
	if err != nil {
		return nil, err
	}
	return chain.AsList(), nil
}
