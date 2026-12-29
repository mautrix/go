// Copyright (c) 2026 Nexus Nicholson
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package stateres

import (
	"github.com/tidwall/gjson"

	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/federation/pdu"
)

// isPowerEvent determines whether the given event is a "power event".
//
// The spec defines a power event as any of the following:
//   - m.room.join_rules
//   - m.room.power_levels
//   - m.room.member (where membership is leave or ban, and the sender differs from the state key)
func isPowerEvent(evt *pdu.PDU) bool {
	if evt == nil || evt.StateKey == nil {
		return false
	}
	if evt.Type == event.StateMember.Type {
		return event.Membership(gjson.GetBytes(evt.Content, "membership").Str).IsLeaveOrBan() &&
			evt.Sender.String() != *evt.StateKey
	}
	if evt.StateKey == nil || *evt.StateKey != "" {
		return false // remaining power events cannot have a populated state key
	}
	switch evt.Type {
	case event.StatePowerLevels.Type, event.StateJoinRules.Type:
		return true
	default:
		return false
	}
}
