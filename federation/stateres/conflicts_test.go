// Copyright (c) 2026 Nexus Nicholson
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package stateres

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/federation/pdu"
)

func TestSplitConflicts(t *testing.T) {
	t.Run("missing references count as conflicted", func(t *testing.T) {
		// if set A has Bob's join and set B has no Bob member event, Bob's join should be treated as conflicted.
		alice := pdu.StateKey{Type: event.StateMember.Type, StateKey: "@alice:example.com"}
		bob := pdu.StateKey{Type: event.StateMember.Type, StateKey: "@bob:example.com"}
		setA := StateMap{
			alice: "$ALICE",
			bob:   "$BOB",
		}
		setB := StateMap{
			alice: "$ALICE",
		}
		unconflicted, conflicted := splitConflicts([]StateMap{setA, setB})
		assert.Contains(t, unconflicted, alice, "Alice's membership should be unconflicted")
		assert.Len(t, conflicted, 1, "There should only be one conflicted state set")
		assert.Contains(t, conflicted, bob, "Bob's membership should be conflicted")
	})
}
