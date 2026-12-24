// Copyright (c) 2026 Nexus Nicholson
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package stateres

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"

	"maunium.net/go/mautrix/federation/pdu"
	"maunium.net/go/mautrix/id"
)

func TestLexicographicalTopologicalSort(t *testing.T) {
	graph := map[id.EventID]*pdu.PDU{
		"$a": {AuthEvents: []id.EventID{"$c"}},
		"$b": {},
		"$c": {},
	}

	got, err := LexicographicalTopologicalSort(graph, AuthEventTree)
	if err != nil {
		t.Fatal(err)
	}
	want := []id.EventID{"$b", "$c", "$a"}
	assert.Equal(t, want, got)
}

func TestReverseTopologicalPowerSort(t *testing.T) {
	eventMap := map[id.EventID]*pdu.PDU{
		"$a": {AuthEvents: []id.EventID{"$c"}},
		"$b": {},
		"$c": {},
	}

	got, err := ReverseTopologicalPowerSort(
		t.Context(),
		testRoomVersion,
		[]id.EventID{"$a", "$b", "$c"},
		func(_ context.Context, eventID id.EventID) (*pdu.PDU, error) {
			return eventMap[eventID], nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	want := []id.EventID{"$b", "$c", "$a"}
	assert.Equal(t, want, got)
}

func TestReverseTopologicalPowerSortOnlyIncludesInputEvents(t *testing.T) {
	eventMap := map[id.EventID]*pdu.PDU{
		"$a": {AuthEvents: []id.EventID{"$c", "$missing"}},
		"$b": {},
		"$c": {},
	}

	got, err := ReverseTopologicalPowerSort(
		t.Context(),
		testRoomVersion,
		[]id.EventID{"$a", "$b"},
		func(_ context.Context, eventID id.EventID) (*pdu.PDU, error) {
			return eventMap[eventID], nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	want := []id.EventID{"$a", "$b"}
	assert.Equal(t, want, got)
}
