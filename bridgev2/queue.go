// Copyright (c) 2024 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package bridgev2

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rs/zerolog"

	"maunium.net/go/mautrix/bridgev2/bridgeconfig"
	"maunium.net/go/mautrix/bridgev2/networkid"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
)

func rejectInvite(ctx context.Context, evt *event.Event, intent MatrixAPI, reason string) {
	resp, err := intent.SendState(ctx, evt.RoomID, event.StateMember, intent.GetMXID().String(), &event.Content{
		Parsed: &event.MemberEventContent{
			Membership: event.MembershipLeave,
			Reason:     reason,
		},
	}, time.Time{})
	if err != nil {
		zerolog.Ctx(ctx).Err(err).
			Stringer("room_id", evt.RoomID).
			Stringer("inviter_id", evt.Sender).
			Stringer("invitee_id", intent.GetMXID()).
			Str("reason", reason).
			Msg("Failed to reject invite")
	} else {
		zerolog.Ctx(ctx).Debug().
			Stringer("leave_event_id", resp.EventID).
			Stringer("room_id", evt.RoomID).
			Stringer("inviter_id", evt.Sender).
			Stringer("invitee_id", intent.GetMXID()).
			Str("reason", reason).
			Msg("Rejected invite")
	}
}

func (br *Bridge) rejectInviteOnNoPermission(ctx context.Context, evt *event.Event, permType string) bool {
	if evt.Type != event.StateMember || evt.Content.AsMember().Membership != event.MembershipInvite {
		return false
	}
	userID := id.UserID(evt.GetStateKey())
	parsed, isGhost := br.Matrix.ParseGhostMXID(userID)
	if userID != br.Bot.GetMXID() && !isGhost {
		return false
	}
	var intent MatrixAPI
	if userID == br.Bot.GetMXID() {
		intent = br.Bot
	} else {
		intent = br.Matrix.GhostIntent(parsed)
	}
	rejectInvite(ctx, evt, intent, "You don't have permission to "+permType+" this bridge")
	return true
}

var (
	ErrEventSenderUserNotFound = WrapErrorInStatus(errors.New("sender not found for event")).WithIsCertain(true).WithErrorAsMessage()
	ErrNoPermissionToInteract  = WrapErrorInStatus(errors.New("you don't have permission to send messages")).WithIsCertain(true).WithSendNotice(false).WithErrorAsMessage()
	ErrNoPermissionForCommands = WrapErrorInStatus(WrapErrorInStatus(errors.New("you don't have permission to use commands")).WithIsCertain(true).WithSendNotice(false).WithErrorAsMessage())
	ErrCantRelayStateRequest   = WrapErrorInStatus(errors.New("relayed users can't use beeper state requests")).WithIsCertain(true).WithErrorAsMessage()
	ErrCantRelayAccountData    = WrapErrorInStatus(errors.New("relayed users can't use room account data")).WithIsCertain(true).WithErrorAsMessage()
)

func (br *Bridge) QueueMatrixEvent(ctx context.Context, evt *event.Event) EventHandlingResult {
	// TODO maybe HandleMatrixEvent would be more appropriate as this also handles bot invites and commands

	log := zerolog.Ctx(ctx)
	var sender *User
	if evt.Sender != "" {
		var err error
		sender, err = br.GetUserByMXID(ctx, evt.Sender)
		if err != nil {
			log.Err(err).Msg("Failed to get sender user for incoming Matrix event")
			err = fmt.Errorf("%w: failed to get sender user: %w", ErrDatabaseError, err)
			status := WrapErrorInStatus(err)
			br.Matrix.SendMessageStatus(ctx, &status, StatusEventInfoFromEvent(evt))
			return EventHandlingResultFailed.WithError(err)
		} else if sender == nil {
			log.Error().Msg("Couldn't get sender for incoming non-ephemeral Matrix event")
			br.Matrix.SendMessageStatus(ctx, &ErrEventSenderUserNotFound, StatusEventInfoFromEvent(evt))
			return EventHandlingResultFailed.WithError(ErrEventSenderUserNotFound)
		} else if !sender.Permissions.SendEvents {
			if !br.rejectInviteOnNoPermission(ctx, evt, "interact with") {
				br.Matrix.SendMessageStatus(ctx, &ErrNoPermissionToInteract, StatusEventInfoFromEvent(evt))
			}
			return EventHandlingResultIgnored
		} else if !sender.Permissions.Commands && br.rejectInviteOnNoPermission(ctx, evt, "send commands to") {
			return EventHandlingResultIgnored
		}
	} else if evt.Type.Class != event.EphemeralEventType {
		log.Error().Msg("Missing sender for incoming non-ephemeral Matrix event")
		br.Matrix.SendMessageStatus(ctx, &ErrEventSenderUserNotFound, StatusEventInfoFromEvent(evt))
		return EventHandlingResultIgnored
	}
	if evt.Type == event.EventMessage && sender != nil {
		msg := evt.Content.AsMessage()
		msg.RemoveReplyFallback()
		msg.RemovePerMessageProfileFallback()
		if strings.HasPrefix(msg.Body, br.Config.CommandPrefix) || evt.RoomID == sender.ManagementRoom {
			if !sender.Permissions.Commands {
				br.Matrix.SendMessageStatus(ctx, &ErrNoPermissionForCommands, StatusEventInfoFromEvent(evt))
				return EventHandlingResultIgnored
			}
			go br.Commands.Handle(
				ctx,
				evt.RoomID,
				evt.ID,
				sender,
				strings.TrimPrefix(msg.Body, br.Config.CommandPrefix+" "),
				msg.RelatesTo.GetReplyTo(),
			)
			return EventHandlingResultQueued
		}
	}
	if evt.Type == event.StateMember && evt.GetStateKey() == br.Bot.GetMXID().String() && evt.Content.AsMember().Membership == event.MembershipInvite && sender != nil {
		return br.handleBotInvite(ctx, evt, sender)
	} else if sender != nil && evt.RoomID == sender.ManagementRoom {
		if evt.Type == event.StateMember && evt.Content.AsMember().Membership == event.MembershipLeave && (evt.GetStateKey() == br.Bot.GetMXID().String() || evt.GetStateKey() == sender.MXID.String()) {
			sender.ManagementRoom = ""
			err := br.DB.User.Update(ctx, sender.User)
			if err != nil {
				log.Err(err).Msg("Failed to clear user's management room in database")
				return EventHandlingResultFailed.WithError(fmt.Errorf("failed to clear user's management room: %w", err))
			}
			log.Debug().Msg("Cleared user's management room due to leave event")
		}
		return EventHandlingResultSuccess
	}
	portal, err := br.GetPortalByMXID(ctx, evt.RoomID)
	if err != nil {
		log.Err(err).Msg("Failed to get portal for incoming Matrix event")
		err = fmt.Errorf("%w: failed to get portal: %w", ErrDatabaseError, err)
		status := WrapErrorInStatus(err)
		br.Matrix.SendMessageStatus(ctx, &status, StatusEventInfoFromEvent(evt))
		return EventHandlingResultFailed.WithError(err)
	} else if portal != nil {
		return portal.queueEvent(ctx, &portalMatrixEvent{
			evt:    evt,
			sender: sender,
		})
	} else if evt.Type == event.StateMember && br.IsGhostMXID(id.UserID(evt.GetStateKey())) && evt.Content.AsMember().Membership == event.MembershipInvite && evt.Content.AsMember().IsDirect && sender != nil {
		return br.handleGhostDMInvite(ctx, evt, sender)
	} else if evt.Type == event.BeeperDeleteChat && sender != nil && sender.Permissions.Admin {
		err = br.Bot.DeleteRoom(ctx, evt.RoomID, true)
		if err != nil {
			log.Err(err).Msg("Failed to delete non-portal room")
			status := WrapErrorInStatus(err)
			br.Matrix.SendMessageStatus(ctx, &status, StatusEventInfoFromEvent(evt))
			return EventHandlingResultFailed.WithError(err)
		}
		log.Debug().Msg("Successfully deleted non-portal room after delete chat event")
		return EventHandlingResultSuccess
	} else {
		status := WrapErrorInStatus(ErrNoPortal)
		br.Matrix.SendMessageStatus(ctx, &status, StatusEventInfoFromEvent(evt))
		return EventHandlingResultIgnored
	}
}

type EventHandlingResult struct {
	Success bool
	Ignored bool
	Queued  bool

	SkipStateEcho bool

	// Error is an optional reason for failure. It is not required, Success may be false even without a specific error.
	Error error
	// Whether the Error should be sent as a MSS event.
	SendMSS bool

	// EventID from the network
	EventID id.EventID
	// Stream order from the network
	StreamOrder int64
}

func (ehr EventHandlingResult) WithEventID(id id.EventID) EventHandlingResult {
	ehr.EventID = id
	return ehr
}

func (ehr EventHandlingResult) WithStreamOrder(order int64) EventHandlingResult {
	ehr.StreamOrder = order
	return ehr
}

func (ehr EventHandlingResult) WithError(err error) EventHandlingResult {
	if err == nil {
		return ehr
	}
	ehr.Error = err
	ehr.Success = false
	return ehr
}

func (ehr EventHandlingResult) WithMSS() EventHandlingResult {
	ehr.SendMSS = true
	return ehr
}

func (ehr EventHandlingResult) WithSkipStateEcho(skip bool) EventHandlingResult {
	ehr.SkipStateEcho = skip
	return ehr
}

func (ehr EventHandlingResult) WithMSSError(err error) EventHandlingResult {
	if err == nil {
		return ehr
	}
	return ehr.WithError(err).WithMSS()
}

var (
	EventHandlingResultFailed  = EventHandlingResult{}
	EventHandlingResultQueued  = EventHandlingResult{Success: true, Queued: true}
	EventHandlingResultSuccess = EventHandlingResult{Success: true}
	EventHandlingResultIgnored = EventHandlingResult{Success: true, Ignored: true}
)

func (ul *UserLogin) QueueRemoteEvent(evt RemoteEvent) EventHandlingResult {
	return ul.Bridge.QueueRemoteEvent(ul, evt)
}

func shouldCreatePortalForRemoteEvent(
	filter *bridgeconfig.PortalCreateFilter,
	source networkid.UserLoginID,
	key networkid.PortalKey,
	portalExists bool,
) bool {
	return portalExists || filter.ShouldAllow(source, key)
}

func (br *Bridge) getPortalForRemoteEvent(ctx context.Context, login *UserLogin, key networkid.PortalKey) (*Portal, bool, error) {
	portal, err := br.GetExistingPortalByKey(ctx, key)
	if err != nil || !shouldCreatePortalForRemoteEvent(&br.Config.PortalCreateFilter, login.ID, key, portal != nil) {
		return portal, portal == nil && err == nil, err
	}
	if portal != nil {
		return portal, false, nil
	}
	portal, err = br.GetPortalByKey(ctx, key)
	return portal, false, err
}

func (br *Bridge) QueueRemoteEvent(login *UserLogin, evt RemoteEvent) EventHandlingResult {
	evtType := evt.GetType()
	log := login.Log
	if login.deleted.Load() {
		log.Debug().Stringer("event_type", evtType).Msg("Dropping remote event from deleted login")
		return EventHandlingResultIgnored
	}
	ctx := log.WithContext(br.BackgroundCtx)
	maybeUncertain, ok := evt.(RemoteEventWithUncertainPortalReceiver)
	isUncertain := ok && maybeUncertain.PortalReceiverIsUncertain()
	maybeOnlyExisting, ok := evt.(RemoteEventForExistingPortalsOnly)
	onlyForExisting := (ok && maybeOnlyExisting.OnlyExistingPortals()) || (!ok && evtType == RemoteEventChatDelete)
	key := evt.GetPortalKey()
	var portal *Portal
	var filtered bool
	var err error
	if (isUncertain && !br.Config.SplitPortals) || onlyForExisting {
		portal, err = br.GetExistingPortalByKey(ctx, key)
		if err == nil && portal == nil && !onlyForExisting {
			fetcher, ok := evt.(RemoteEventWithUncertainPortalReceiverFetcher)
			if ok {
				newKey := fetcher.FetchCertainPortalKey(ctx)
				if !newKey.IsEmpty() {
					key = newKey
					portal, filtered, err = br.getPortalForRemoteEvent(ctx, login, newKey)
				}
			}
		}
	} else {
		portal, filtered, err = br.getPortalForRemoteEvent(ctx, login, key)
	}
	if filtered {
		log.Debug().Object("portal_key", key).Msg("Dropping remote event because portal creation is disallowed")
		return EventHandlingResultIgnored
	}
	if err != nil {
		log.Err(err).Object("portal_key", key).Bool("uncertain_receiver", isUncertain).
			Msg("Failed to get portal to handle remote event")
		return EventHandlingResultFailed.WithError(fmt.Errorf("failed to get portal: %w", err))
	} else if portal == nil {
		level := zerolog.WarnLevel
		if onlyForExisting {
			level = zerolog.DebugLevel
		}
		log.WithLevel(level).
			Stringer("event_type", evtType).
			Object("portal_key", key).
			Bool("uncertain_receiver", isUncertain).
			Bool("only_for_existing", onlyForExisting).
			Msg("Portal not found to handle remote event")
		return EventHandlingResultIgnored
	}
	switch evtType {
	case RemoteEventUnknown, RemoteEventChatInfoChange, RemoteEventChatDelete:
	default:
		login.MarkInPortal(ctx, portal)
	}
	return portal.queueEvent(ctx, &portalRemoteEvent{
		evt:    evt,
		source: login,
	})
}
