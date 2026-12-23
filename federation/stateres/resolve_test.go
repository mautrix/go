// Copyright (c) 2026 Nexus Nicholson
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package stateres

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"go.mau.fi/util/exerrors"

	"maunium.net/go/mautrix/crypto/canonicaljson"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/federation/pdu"
	"maunium.net/go/mautrix/id"
)

const testRoomVersion = id.RoomV11

const (
	senderAlice   = id.UserID("@alice:example.com")
	senderBob     = id.UserID("@bob:example.net")
	senderCharlie = id.UserID("@charlie:example.org")

	room1 = id.RoomID("!test-1:example.com")
	// room2 = id.RoomID("!test-2:example.net")
	// room3 = id.RoomID("!test-3:example.org").
)

var (
	contentCreate  = &event.CreateEventContent{RoomVersion: testRoomVersion}
	contentJoin    = &event.MemberEventContent{Membership: event.MembershipJoin}
	contentInvite  = &event.MemberEventContent{Membership: event.MembershipInvite}
	contentBan     = &event.MemberEventContent{Membership: event.MembershipBan}
	contentMessage = &event.MessageEventContent{MsgType: event.MsgText, Body: "Hello, world!"}

	globalDepth = 0
)

func init() {
	pdu.UseInternalMetaForGetEventID = true
}

type FinalState StateMap

func (fs FinalState) Get(eventType, stateKey string) id.EventID {
	value := fs[pdu.StateKey{Type: eventType, StateKey: stateKey}]
	return value
}

type FakeEvent struct {
	NodeID         id.EventID
	RoomID         id.RoomID
	Sender         id.UserID
	Type           string
	StateKey       *string
	OriginServerTS int64
	Depth          int
	Content        any // must be parsed content
	PrevEvents     []id.EventID
	AuthEvents     []id.EventID
}

func NewFakeEvent(nodeID id.EventID, sender id.UserID, eventType string, content any) *FakeEvent {
	globalDepth++
	return &FakeEvent{
		OriginServerTS: time.Now().UnixMilli(),
		NodeID:         nodeID,
		RoomID:         room1,
		Sender:         sender,
		Type:           eventType,
		Content:        content,
		Depth:          globalDepth,
		PrevEvents:     make([]id.EventID, 0, 1),
		AuthEvents:     make([]id.EventID, 0, 3),
	}
}

func (e *FakeEvent) WithStateKey(key string) *FakeEvent {
	e.StateKey = &key
	return e
}

func (e *FakeEvent) WithAuthEvents(a ...id.EventID) *FakeEvent {
	e.AuthEvents = a
	return e
}

func (e *FakeEvent) WithPrevEvents(a ...id.EventID) *FakeEvent {
	e.PrevEvents = a
	return e
}

func (e *FakeEvent) WithRoomID(roomID id.RoomID) *FakeEvent {
	e.RoomID = roomID
	return e
}

func (e *FakeEvent) WithTimestamp(timestamp int64) *FakeEvent {
	e.OriginServerTS = timestamp
	return e
}

func (e *FakeEvent) WithDepth(depth int) *FakeEvent {
	e.Depth = depth
	return e
}

func (e *FakeEvent) AsPDU() *pdu.PDU {
	return &pdu.PDU{
		AuthEvents:     e.AuthEvents,
		Content:        exerrors.Must(canonicaljson.Marshal(e.Content)),
		OriginServerTS: e.OriginServerTS,
		PrevEvents:     e.PrevEvents,
		RoomID:         e.RoomID,
		Sender:         e.Sender,
		StateKey:       e.StateKey,
		Type:           e.Type,
		InternalMeta: pdu.InternalMeta{
			EventID: e.NodeID,
		},
	}
}

func stateMapToJSON(m StateMap, indent bool) string {
	out := make(map[string]map[string]id.EventID)
	for sk, v := range m {
		t := sk.Type
		k := sk.StateKey
		if _, ok := out[t]; !ok {
			out[t] = make(map[string]id.EventID)
		}
		out[t][k] = v
	}
	var v []byte
	if indent {
		v, _ = json.MarshalIndent(out, "", "    ")
	} else {
		v, _ = json.Marshal(out)
	}
	return string(v)
}

func newTestLogger(t *testing.T) (*zerolog.Logger, context.Context) {
	writer := zerolog.NewConsoleWriter(zerolog.ConsoleTestWriter(t))
	logger := zerolog.New(writer)
	ctx := logger.WithContext(t.Context())
	return &logger, ctx
}

func buildEventMap(fakeEvts []*FakeEvent) map[id.EventID]*pdu.PDU {
	eventMap := make(map[id.EventID]*pdu.PDU, len(fakeEvts))
	for _, fakeEvt := range fakeEvts {
		eventMap[fakeEvt.NodeID] = fakeEvt.AsPDU()
	}
	return eventMap
}

func performIncrementalStateResolution(
	t *testing.T,
	ctx context.Context,
	fakeEvents []*FakeEvent,
) (eventMap map[id.EventID]*pdu.PDU, stateAtEvent map[id.EventID]StateMap, orderedNodes []id.EventID) {
	eventMap = buildEventMap(fakeEvents)
	stateAtEvent = make(map[id.EventID]StateMap, len(eventMap))
	orderedNodes = exerrors.Must(LexicographicalTopologicalSort(eventMap, AuthEventTree))
	t.Logf("Node order: %v", orderedNodes)

	for _, nodeID := range orderedNodes {
		t.Logf("Preparing to resolve state at %s", nodeID)
		evt := eventMap[nodeID]
		if evt == nil {
			t.Fatalf("node %s did not appear in event map", nodeID)
		}
		stateSets := make([]StateMap, 0, max(1, len(evt.PrevEvents)))
		for _, prevID := range evt.PrevEvents {
			pe := stateAtEvent[prevID]
			if pe == nil {
				t.Logf("node %s has no state", prevID)
			} else {
				stateSets = append(stateSets, pe)
			}
		}
		t.Logf("Node %s has %d prev states", nodeID, len(stateSets))
		newState, err := Resolve( // actually state before, but we mutate it after, so
			ctx,
			stateSets,
			ResolveOpts{
				RoomVersion: testRoomVersion,
				RoomID:      room1,
				FetchEvent: func(_ context.Context, eventID id.EventID) (*pdu.PDU, error) {
					return eventMap[eventID], nil
				},
			},
		)
		if !assert.NoError(t, err) {
			t.Fatalf("state resolution failed at %s: %v", nodeID, err)
		}
		if !assert.NotNil(t, newState) {
			t.Fatalf("state resolution failed at %s: nil return map", nodeID)
		}
		t.Logf("resolved state before %s: %v", nodeID, stateMapToJSON(newState, false))
		if evt.StateKey != nil {
			newState[pdu.StateKey{Type: evt.Type, StateKey: *evt.StateKey}] = nodeID
		}
		stateAtEvent[nodeID] = newState
		t.Logf("state at %s: %v", nodeID, stateMapToJSON(newState, false))
	}
	return eventMap, stateAtEvent, orderedNodes
}

func TestResolve_BanVsPowerLevel(t *testing.T) {
	t.Parallel()
	_, ctx := newTestLogger(t)
	fakeEvents := []*FakeEvent{
		// Create the room and join alice
		NewFakeEvent("$CREATE", senderAlice, "m.room.create", contentCreate).WithStateKey(""),
		NewFakeEvent("$AJ", senderAlice, "m.room.member", contentJoin).
			WithStateKey(senderAlice.String()).
			WithPrevEvents("$CREATE").
			WithAuthEvents("$CREATE"),
		// Create power levels and join rules
		NewFakeEvent("$APL", senderAlice, "m.room.power_levels", &event.PowerLevelsEventContent{
			Users: map[id.UserID]int{senderAlice: 100, senderBob: 50},
		}).
			WithStateKey("").
			WithAuthEvents("$CREATE", "$AJ").
			WithPrevEvents("$AJ"),
		NewFakeEvent("$JR", senderAlice, "m.room.join_rules", &event.JoinRulesEventContent{
			JoinRule: event.JoinRulePublic,
		}).WithStateKey("").WithAuthEvents("$CREATE", "$AJ", "$APL").WithPrevEvents("$APL"),
		// We can now join bob
		NewFakeEvent("$BJ", senderBob, "m.room.member", contentJoin).
			WithStateKey(senderBob.String()).
			WithPrevEvents("$JR").
			WithAuthEvents("$CREATE", "$JR", "$APL"),
		// Who gets banned by Alice
		NewFakeEvent("$BB", senderAlice, "m.room.member", contentBan).
			WithStateKey(senderBob.String()).
			WithAuthEvents("$CREATE", "$AJ", "$APL", "$BJ").
			WithPrevEvents("$BJ"),
		// But bob changed the power levels at the same time
		NewFakeEvent("$BPL", senderBob, "m.room.power_levels", &event.PowerLevelsEventContent{
			Users: map[id.UserID]int{senderAlice: 100, senderBob: 50, senderCharlie: 50},
		}).WithStateKey("").WithAuthEvents("$CREATE", "$BJ", "$APL").WithPrevEvents("$BJ"),
		// Oh no! We now have two extremities, one where bob is banned, and one where bob changed the
		// power levels. Because bob was banned just before he could change the power levels,
		// the latest power levels should be $APL.
		NewFakeEvent("$END", senderCharlie, "m.room.member", contentJoin).
			WithStateKey(senderCharlie.String()).
			WithAuthEvents("$CREATE", "$APL", "$JR").
			WithPrevEvents("$BB", "$BPL"),
	}

	_, stateAtEvent, _ := performIncrementalStateResolution(t, ctx, fakeEvents)
	finalState := stateAtEvent[fakeEvents[7].NodeID]
	if !assert.NotNil(t, finalState) {
		t.Fatalf("no state for node final node %s", fakeEvents[7].NodeID)
	}
	t.Logf("finalState: %v", stateMapToJSON(finalState, false))
	// Check that Bob is banned and that his power level event did not apply.
	bobMember := finalState[pdu.StateKey{Type: "m.room.member", StateKey: senderBob.String()}]
	if !assert.NotEmpty(t, bobMember) {
		t.Fatal("bob member not found in resolved state")
	}
	powerLevels := finalState[pdu.StateKey{Type: "m.room.power_levels"}]
	if !assert.NotEmpty(t, powerLevels) {
		t.Fatal("power levels not found in resolved state")
	}
	charlieMember := finalState[pdu.StateKey{Type: "m.room.member", StateKey: senderCharlie.String()}]
	if !assert.NotEmpty(t, charlieMember) {
		t.Fatal("charlie member not found in resolved state")
	}
	assert.Equal(t, id.EventID("$BB"), bobMember)
	assert.Equal(t, id.EventID("$APL"), powerLevels)
	assert.Equal(t, id.EventID("$END"), charlieMember)
}

func TestResolve_BanEvasion(t *testing.T) {
	// This test is basically the same as test_ban_vs_pl
	t.Parallel()
	_, ctx := newTestLogger(t)
	fakeEvents := []*FakeEvent{
		// Create the room and join alice
		NewFakeEvent("$CREATE", senderAlice, "m.room.create", contentCreate).WithStateKey(""),
		NewFakeEvent("$AJ", senderAlice, "m.room.member", contentJoin).
			WithStateKey(senderAlice.String()).
			WithPrevEvents("$CREATE").
			WithAuthEvents("$CREATE"),
		NewFakeEvent("$JR", senderAlice, "m.room.join_rules", &event.JoinRulesEventContent{
			JoinRule: event.JoinRulePublic,
		}).WithStateKey("").WithAuthEvents("$CREATE", "$AJ").WithPrevEvents("$AJ"),
		// We can now join bob
		NewFakeEvent("$BJ", senderBob, "m.room.member", contentJoin).
			WithStateKey(senderBob.String()).
			WithPrevEvents("$JR").
			WithAuthEvents("$CREATE", "$JR"),
		// Who gets banned by Alice
		NewFakeEvent("$BB", senderAlice, "m.room.member", contentBan).
			WithStateKey(senderBob.String()).
			WithPrevEvents("$BJ").
			WithAuthEvents("$CREATE", "$AJ", "$BJ"),
		// But Bob did not like that, and tries to re-join anyway.
		// Bob does this by forking the dag before he gets banned, sending another join.
		NewFakeEvent("$BJ2", senderBob, "m.room.member", contentJoin).
			WithStateKey(senderBob.String()).
			WithPrevEvents("$BJ").
			WithAuthEvents("$CREATE", "$JR", "$BJ"),
		// This creates two fork states: one at $BJ2, where bob is joined, and one at $BB, where bob is banned.
		// When these two fork states are mashed together, the resulting state should be that Bob's join is
		// still illegal, as the ban event is a power even and wins over $BJ2.

		// The $END node is purely for convenience
		NewFakeEvent("$END", senderAlice, "m.room.message", contentMessage).
			WithPrevEvents("$BB", "$BJ2").
			WithAuthEvents("$CREATE", "$AJ"),
	}

	_, stateAtEvent, _ := performIncrementalStateResolution(t, ctx, fakeEvents)
	finalState := stateAtEvent["$END"]
	t.Logf("finalState: %v", stateMapToJSON(finalState, false))
	// Check that Bob is banned
	bobMember := finalState[pdu.StateKey{Type: "m.room.member", StateKey: senderBob.String()}]
	if !assert.NotEmpty(t, bobMember) {
		t.Fatal("bob member not found in resolved state")
	}
	assert.Equalf(t, id.EventID("$BB"), bobMember, "Bob evaded his ban :(")
	t.Logf("Bob is banned :D")
}

func TestResolve_InviteForkCollision(t *testing.T) {
	t.Parallel()
	_, ctx := newTestLogger(t)
	// See: https://forgejo.ellis.link/continuwuation/continuwuity/issues/2016
	fakeEvents := []*FakeEvent{
		// Create the room and join alice
		NewFakeEvent("$CREATE", senderAlice, "m.room.create", contentCreate).WithStateKey(""),
		NewFakeEvent("$AJ", senderAlice, "m.room.member", contentJoin).
			WithStateKey(senderAlice.String()).
			WithPrevEvents("$CREATE").
			WithAuthEvents("$CREATE"),
		// We can now invite bob
		NewFakeEvent(
			"$BI",
			senderAlice,
			"m.room.member",
			contentInvite,
		).WithPrevEvents("$AJ").WithAuthEvents("$CREATE", "$AJ").WithStateKey(senderBob.String()),
		// and bob joins
		NewFakeEvent("$BJ", senderBob, "m.room.member", contentJoin).
			WithStateKey(senderBob.String()).
			WithPrevEvents("$BI").
			WithAuthEvents("$CREATE", "$BI"),

		NewFakeEvent(
			"$CI",
			senderAlice,
			"m.room.member",
			contentInvite,
		).WithAuthEvents("$CREATE", "$AJ").
			WithPrevEvents("$BJ").WithStateKey(senderCharlie.String()),
		NewFakeEvent(
			"$MSG",
			senderBob,
			"m.room.message",
			contentMessage,
		).WithAuthEvents("$CREATE", "$BJ").
			WithPrevEvents("$BJ"),

		// And now join charlie.
		// In the linked issue, referring to both $MSG and $CI causes $CI to be elided.
		NewFakeEvent(
			"$CJ",
			senderCharlie,
			"m.room.member",
			contentJoin,
		).WithAuthEvents("$CREATE", "$CI").
			WithPrevEvents("$CI", "$MSG").WithStateKey(senderCharlie.String()),
	}

	_, stateAtEvent, _ := performIncrementalStateResolution(t, ctx, fakeEvents)
	finalState := FinalState(stateAtEvent["$CJ"])
	// Check that Charlie is correctly joined
	charlieMember := finalState.Get("m.room.member", senderCharlie.String())
	if !assert.NotEmpty(t, charlieMember) {
		t.Fatal("charlie member not found in resolved state")
	} else if assert.Equalf(t, id.EventID("$CJ"), charlieMember, "Charlie was not joined :(") {
		t.Logf("Charlie is joined!")
	}
}
