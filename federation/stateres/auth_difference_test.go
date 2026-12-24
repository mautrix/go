// Copyright (c) 2026 Nexus Nicholson
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package stateres

import (
	"context"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"

	"maunium.net/go/mautrix/federation/pdu"
	"maunium.net/go/mautrix/id"
)

func TestAuthDifferenceGroupsAuthChainsByStateSet(t *testing.T) {
	events := map[id.EventID]*pdu.PDU{
		"$e1":     {AuthEvents: []id.EventID{"$shared", "$a"}},
		"$e2":     {AuthEvents: []id.EventID{"$b"}},
		"$other":  {AuthEvents: []id.EventID{"$shared", "$b"}},
		"$shared": {},
		"$a":      {},
		"$b":      {},
	}
	stateSets := []StateMap{
		{
			{Type: "m.room.member", StateKey: "@alice:example.com"}: "$e1",
			{Type: "m.room.member", StateKey: "@bob:example.com"}:   "$e2",
		},
		{{Type: "m.room.member", StateKey: "@charlie:example.com"}: "$other"},
	}

	got, err := authDifference(t.Context(), stateSets, func(_ context.Context, eventID id.EventID) (*pdu.PDU, error) {
		return events[eventID], nil
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	want := []id.EventID{"$a"}
	assert.Equal(t, want, got)
}
