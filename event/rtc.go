// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package event

import (
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"time"

	"maunium.net/go/mautrix/crypto/canonicaljson"
	"maunium.net/go/mautrix/id"
)

// MatrixRTC (MSC4143) and its calling application (MSC4196).
const (
	RTCApplicationCall = "m.call"
	// RTCCallSlotID is the slot of a room's default call.
	RTCCallSlotID = RTCApplicationCall + "#room"

	RTCEncryptionPerMember = "m.per_member"
	RTCTransportLivekit    = "m.livekit"

	RTCIntentAudio = "m.audio"
	RTCIntentVideo = "m.video"
)

type RTCSlotStatus string

const (
	RTCSlotOpen   RTCSlotStatus = "open"
	RTCSlotClosed RTCSlotStatus = "closed"
)

// RTCSlotEventContent represents the content of a m.rtc.slot state event, whose state key is the slot ID.
type RTCSlotEventContent struct {
	Status      RTCSlotStatus   `json:"status"`
	Application *RTCApplication `json:"application,omitempty"`
	Encryption  *RTCEncryption  `json:"encryption,omitempty"`
}

// IsOpenFor returns whether the slot is open for the given slot ID's application.
func (content *RTCSlotEventContent) IsOpenFor(slotID string) bool {
	return content != nil && content.Status == RTCSlotOpen && content.Application != nil &&
		strings.HasPrefix(slotID, content.Application.Type+"#")
}

type RTCEncryption struct {
	Type string `json:"type"`
}

type RTCApplication struct {
	Type string `json:"type"`
	// For calls, whether the member intends to send only audio or video too (MSC4196).
	Intent string `json:"intent,omitempty"`
	// For calls, the call features the member's client supports (MSC4196).
	Capabilities []string `json:"capabilities,omitempty"`
}

type RTCMembership string

const (
	RTCMembershipJoin  RTCMembership = "join"
	RTCMembershipLeave RTCMembership = "leave"
)

// RTCMemberEventContent represents the content of a m.rtc.member sticky event.
type RTCMemberEventContent struct {
	SlotID      string               `json:"slot_id"`
	Member      RTCMember            `json:"member"`
	Application *RTCApplication      `json:"application,omitempty"`
	Transports  *RTCMemberTransports `json:"transports,omitempty"`
	// Why the member left, for leaves after joining.
	LeaveReason *RTCLeaveReason `json:"leave_reason,omitempty"`
	// Must be the same as Member.ID.
	StickyKey string `json:"sticky_key"`
}

type RTCMember struct {
	ID         string        `json:"id"`
	Membership RTCMembership `json:"membership"`
}

type RTCLeaveReason struct {
	Code   string `json:"code"`
	Reason string `json:"reason,omitempty"`
}

const (
	RTCLeaveCodeLeave        = "leave"
	RTCLeaveCodeDelayedLeave = "delayed_leave"
	RTCLeaveCodeSlotClosed   = "slot_closed"
)

type RTCMemberTransports struct {
	Published    []RTCTransport `json:"published"`
	CanSubscribe []string       `json:"can_subscribe,omitempty"`
}

type RTCTransport struct {
	Type string `json:"type"`
	// The SFU's WebSocket URL, for m.livekit transports (MSC4195).
	URL string `json:"url,omitempty"`
	// The server whose SFU this is, when it isn't the member's own (MSC4195).
	ServerName string `json:"server_name,omitempty"`
}

// RTCInviteMaxLifetime is the longest an MSC4075 invite can be active for, whatever its lifetime says.
const RTCInviteMaxLifetime = 2 * time.Minute

// RTCInviteEventContent represents the content of an MSC4075 call invite sticky event.
// An invite without a slot ID withdraws the sender's previous one.
type RTCInviteEventContent struct {
	SlotID   string    `json:"slot_id,omitempty"`
	SenderTS int64     `json:"sender_ts,omitempty"`
	Lifetime int64     `json:"lifetime,omitempty"`
	Mentions *Mentions `json:"m.mentions,omitempty"`
	// Must be the same as SlotID.
	StickyKey string `json:"sticky_key"`
}

// ExpiresAt returns when the invite stops being active, given the timestamp the server gave it.
// The lifetime counts from the sender's timestamp, but no later than the server's, so that senders
// can't extend invites by claiming a later one.
func (content *RTCInviteEventContent) ExpiresAt(serverTS time.Time) time.Time {
	start := time.UnixMilli(min(content.SenderTS, serverTS.UnixMilli()))
	return start.Add(min(time.Duration(content.Lifetime)*time.Millisecond, RTCInviteMaxLifetime))
}

// RTCDeclineEventContent represents the content of an MSC4075 call decline sticky event.
type RTCDeclineEventContent struct {
	RelatesTo RelatesTo `json:"m.relates_to"`
	// Must be the ID of the invite.
	StickyKey string `json:"sticky_key"`
}

func (content *RTCDeclineEventContent) GetRelatesTo() *RelatesTo {
	return &content.RelatesTo
}

func (content *RTCDeclineEventContent) OptionalGetRelatesTo() *RelatesTo {
	if content.RelatesTo.Type == "" {
		return nil
	}
	return &content.RelatesTo
}

func (content *RTCDeclineEventContent) SetRelatesTo(rel *RelatesTo) {
	content.RelatesTo = *rel
}

// RTCEncryptionKeyEventContent represents the content of a m.rtc.encryption_key to-device event.
type RTCEncryptionKeyEventContent struct {
	RoomID   id.RoomID   `json:"room_id"`
	MemberID string      `json:"member_id"`
	MediaKey RTCMediaKey `json:"media_key"`
}

type RTCMediaKey struct {
	Index int `json:"index"`
	// The key, as unpadded base64.
	Key string `json:"key"`
}

func rtcHash(values ...string) string {
	data, err := canonicaljson.Marshal(values)
	if err != nil {
		panic(err)
	}
	hash := sha256.Sum256(data)
	return base64.RawStdEncoding.EncodeToString(hash[:])
}

// LivekitRoomName returns the LiveKit room name of a slot, as MSC4195 derives it.
func LivekitRoomName(roomID id.RoomID, slotID string) string {
	return rtcHash(roomID.String(), slotID)
}

// LivekitParticipantIdentity returns the LiveKit participant identity of a slot member, as MSC4195 derives it.
func LivekitParticipantIdentity(sender id.UserID, memberID string) string {
	return rtcHash(sender.String(), memberID)
}
