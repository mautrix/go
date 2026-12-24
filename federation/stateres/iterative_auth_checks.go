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

	"maunium.net/go/mautrix/federation/eventauth"
	"maunium.net/go/mautrix/federation/pdu"
	"maunium.net/go/mautrix/id"
)

// iterativeAuthChecks runs a set of events through the iterative auth checks defined in the spec:
// https://spec.matrix.org/v1.17/rooms/v12/#definitions.
func iterativeAuthChecks(ctx context.Context, eventIDs []id.EventID, base StateMap, opts *ResolveOpts) error {
	for _, eid := range eventIDs {
		evt, err := opts.FetchEvent(ctx, eid)
		if err != nil {
			return err
		}
		if evt == nil {
			continue
		}

		// Build the auth state based on the events claimed by the event.
		// This will be used as a fallback when any events from the auth event selection are missing from the
		// base state.
		claimedAuthMap := make(map[pdu.StateKey]*pdu.PDU, len(evt.AuthEvents))
		for _, authEventID := range evt.AuthEvents {
			authEvent, err := opts.FetchEvent(ctx, authEventID)
			if err != nil {
				return err
			}
			if authEvent == nil || authEvent.StateKey == nil {
				continue
			}
			claimedAuthMap[pdu.StateKey{Type: authEvent.Type, StateKey: *authEvent.StateKey}] = authEvent
		}

		authEventsSelection := evt.AuthEventSelection(opts.RoomVersion)
		authState := make(map[id.EventID]*pdu.PDU, len(authEventsSelection))

		// Calculate the expected state for this event based on the base state.
		// If a key is not found in the base state, the event's relevant auth event is used instead, provided it is not
		// rejected.
		for _, expectedStateKey := range authEventsSelection {
			eventID, exists := base[expectedStateKey]
			var authEvent *pdu.PDU
			var err error
			if exists {
				authEvent, err = opts.FetchEvent(ctx, eventID)
				if err != nil {
					return err
				}
			} else {
				authEvent = claimedAuthMap[expectedStateKey]
				if authEvent != nil {
					eventID, err = authEvent.GetEventID(opts.RoomVersion)
					if err != nil {
						authEvent = nil
					} else if authEvent.InternalMeta.Rejected {
						authEvent = nil
					}
				}
			}
			if authEvent == nil {
				continue
			}
			authState[eventID] = authEvent
		}

		authErr := eventauth.Authorize(
			opts.RoomVersion,
			evt,
			slices.Collect(maps.Values(authState)),
			func(ids []id.EventID) ([]*pdu.PDU, error) {
				out := make([]*pdu.PDU, 0, len(ids))
				for _, eventID := range ids {
					fetched, err := opts.FetchEvent(ctx, eventID)
					if err != nil {
						return nil, err
					}
					if fetched != nil {
						out = append(out, fetched)
					}
				}
				return out, nil
			},
			opts.FetchSigningKey,
		)
		if authErr == nil {
			base[pdu.StateKey{Type: evt.Type, StateKey: *evt.StateKey}] = eid
		}
	}
	return nil
}
