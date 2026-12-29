// Copyright (c) 2020 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package appservice

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
)

type IntentAPI struct {
	*mautrix.Client
	bot    *mautrix.Client
	as     *AppService
	UserID id.UserID

	lastUsed atomic.Uint32

	registerLock sync.Mutex

	IsCustomPuppet bool
	Registered     atomic.Bool
}

// Deprecated: Intents should not be created manually
func (as *AppService) NewIntentAPI(localpart string) *IntentAPI {
	as.intentsLock.Lock()
	defer as.intentsLock.Unlock()
	return as.newIntentAPIUnlocked(id.NewUserID(localpart, as.HomeserverDomain))
}

func (as *AppService) NewDoublePuppetIntent(userID id.UserID, client *mautrix.Client) *IntentAPI {
	return &IntentAPI{
		Client: client,
		bot:    as.BotClient(),
		as:     as,
		UserID: userID,

		IsCustomPuppet: true,
	}
}

func (as *AppService) newIntentAPIUnlocked(userID id.UserID) *IntentAPI {
	bot := as.botClientUnlocked()
	if userID == bot.UserID {
		bot = nil
	}
	return &IntentAPI{
		Client: as.makeClientUnlocked(userID),
		bot:    bot,
		as:     as,
		UserID: userID,

		IsCustomPuppet: false,
	}
}

var cacheStart = time.Now()

func (intent *IntentAPI) Touch() {
	intent.lastUsed.Store(uint32(time.Since(cacheStart) / 1e9))
}

func (intent *IntentAPI) Register(ctx context.Context) error {
	_, err := intent.Client.MakeRequest(ctx, http.MethodPost, intent.BuildClientURL("v3", "register"), &mautrix.ReqRegister[any]{
		Username:     intent.UserID.Localpart(),
		Type:         mautrix.AuthTypeAppservice,
		InhibitLogin: true,
	}, nil)
	return err
}

func (intent *IntentAPI) EnsureRegistered(ctx context.Context) error {
	if intent.IsCustomPuppet || intent.Registered.Load() {
		return nil
	}
	intent.registerLock.Lock()
	defer intent.registerLock.Unlock()
	if intent.Registered.Load() {
		return nil
	}
	isRegistered, err := intent.as.StateStore.IsRegistered(ctx, intent.UserID)
	if err != nil {
		return fmt.Errorf("failed to check if user is registered: %w", err)
	} else if isRegistered {
		intent.Registered.Store(true)
		return nil
	}

	err = intent.Register(ctx)
	if err != nil && !errors.Is(err, mautrix.MUserInUse) {
		return fmt.Errorf("failed to ensure registered: %w", err)
	}
	err = intent.as.StateStore.MarkRegistered(ctx, intent.UserID)
	if err != nil {
		return fmt.Errorf("failed to mark user as registered in state store: %w", err)
	}
	intent.Registered.Store(true)
	return nil
}

type EnsureJoinedParams struct {
	IgnoreCache  bool
	BotOverride  *mautrix.Client
	Via          []string
	ExtraContent map[string]any
}

func (intent *IntentAPI) EnsureJoined(ctx context.Context, roomID id.RoomID, extra ...EnsureJoinedParams) error {
	var params EnsureJoinedParams
	if len(extra) > 1 {
		panic("invalid number of extra parameters")
	} else if len(extra) == 1 {
		params = extra[0]
	}
	if intent.as.StateStore.IsInRoom(ctx, roomID, intent.UserID) && !params.IgnoreCache {
		return nil
	}

	err := intent.EnsureRegistered(ctx)
	if err != nil {
		return fmt.Errorf("failed to ensure joined: %w", err)
	}

	useCustomMember := intent.IsCustomPuppet || len(params.ExtraContent) > 0
	var joinContent *event.MemberEventContent
	sendJoin := func() (id.RoomID, error) {
		if useCustomMember {
			if joinContent == nil {
				joinContent = &event.MemberEventContent{Membership: event.MembershipJoin}
				if err := intent.fillMemberContent(ctx, roomID, intent.UserID, joinContent); err != nil {
					return "", err
				}
			}
			_, err := intent.SendStateEvent(ctx, roomID, event.StateMember, intent.UserID.String(), &event.Content{
				Parsed: joinContent,
				Raw:    maps.Clone(params.ExtraContent),
			})
			return roomID, err
		}
		resp, err := intent.Client.JoinRoomByID(ctx, roomID)
		if err != nil {
			return "", err
		}
		return resp.RoomID, nil
	}

	var joinedRoomID id.RoomID
	if len(params.Via) > 0 {
		var resp *mautrix.RespJoinRoom
		resp, err = intent.JoinRoom(ctx, roomID.String(), &mautrix.ReqJoinRoom{Via: params.Via})
		if err == nil {
			joinedRoomID = resp.RoomID
		}
	} else {
		joinedRoomID, err = sendJoin()
	}
	if err != nil {
		bot := intent.bot
		if params.BotOverride != nil {
			bot = params.BotOverride
		}
		if !errors.Is(err, mautrix.MForbidden) || bot == nil {
			return fmt.Errorf("failed to ensure joined: %w", err)
		}
		var inviteErr error
		if useCustomMember {
			if joinContent == nil {
				joinContent = &event.MemberEventContent{Membership: event.MembershipJoin}
				if fillErr := intent.fillMemberContent(ctx, roomID, intent.UserID, joinContent); fillErr != nil {
					return fmt.Errorf("failed to fill member content for invite in ensure joined: %w", fillErr)
				}
			}
			inviteContent := *joinContent
			inviteContent.Membership = event.MembershipInvite
			inviteExtra := maps.Clone(params.ExtraContent)
			if inviteExtra == nil {
				inviteExtra = make(map[string]any)
			}
			inviteExtra["fi.mau.will_auto_accept"] = true
			_, inviteErr = bot.SendStateEvent(ctx, roomID, event.StateMember, intent.UserID.String(), &event.Content{
				Raw:    inviteExtra,
				Parsed: &inviteContent,
			})
		} else {
			_, inviteErr = bot.InviteUser(ctx, roomID, &mautrix.ReqInviteUser{
				UserID: intent.UserID,
			})
		}
		if inviteErr != nil {
			return fmt.Errorf("failed to invite in ensure joined: %w", inviteErr)
		}
		joinedRoomID, err = sendJoin()
		if err != nil {
			return fmt.Errorf("failed to ensure joined after invite: %w", err)
		}
	}
	if joinContent != nil && (joinContent.Displayname != "" || joinContent.AvatarURL != "") {
		err = intent.as.StateStore.SetMember(ctx, joinedRoomID, intent.UserID, joinContent)
	} else {
		err = intent.as.StateStore.SetMembership(ctx, joinedRoomID, intent.UserID, event.MembershipJoin)
	}
	if err != nil {
		return fmt.Errorf("failed to set membership in state store: %w", err)
	}
	return nil
}

func (intent *IntentAPI) IsDoublePuppet() bool {
	return intent.IsCustomPuppet && intent.as.DoublePuppetValue != ""
}

func (intent *IntentAPI) AddDoublePuppetValue(into any) any {
	return intent.AddDoublePuppetValueWithTS(into, 0)
}

func (intent *IntentAPI) AddDoublePuppetValueWithTS(into any, ts int64) any {
	if !intent.IsDoublePuppet() {
		return into
	}
	// Only use ts deduplication feature with appservice double puppeting
	if !intent.SetAppServiceUserID {
		ts = 0
	}
	switch val := into.(type) {
	case *map[string]any:
		if *val == nil {
			valNonPtr := make(map[string]any)
			*val = valNonPtr
		}
		(*val)[DoublePuppetKey] = intent.as.DoublePuppetValue
		if ts != 0 {
			(*val)[DoublePuppetTSKey] = ts
		}
		return val
	case map[string]any:
		val[DoublePuppetKey] = intent.as.DoublePuppetValue
		if ts != 0 {
			val[DoublePuppetTSKey] = ts
		}
		return val
	case *event.Content:
		if val.Raw == nil {
			val.Raw = make(map[string]any)
		}
		val.Raw[DoublePuppetKey] = intent.as.DoublePuppetValue
		if ts != 0 {
			val.Raw[DoublePuppetTSKey] = ts
		}
		return val
	case event.Content:
		if val.Raw == nil {
			val.Raw = make(map[string]any)
		}
		val.Raw[DoublePuppetKey] = intent.as.DoublePuppetValue
		if ts != 0 {
			val.Raw[DoublePuppetTSKey] = ts
		}
		return val
	default:
		content := &event.Content{
			Raw: map[string]any{
				DoublePuppetKey: intent.as.DoublePuppetValue,
			},
			Parsed: val,
		}
		if ts != 0 {
			content.Raw[DoublePuppetTSKey] = ts
		}
		return content
	}
}

func (intent *IntentAPI) SendMessageEvent(ctx context.Context, roomID id.RoomID, eventType event.Type, contentJSON any, extra ...mautrix.ReqSendEvent) (*mautrix.RespSendEvent, error) {
	if err := intent.EnsureJoined(ctx, roomID); err != nil {
		return nil, err
	}
	contentJSON = intent.AddDoublePuppetValue(contentJSON)
	return intent.Client.SendMessageEvent(ctx, roomID, eventType, contentJSON, extra...)
}

// Deprecated: use SendMessageEvent with mautrix.ReqSendEvent.Timestamp instead
func (intent *IntentAPI) SendMassagedMessageEvent(ctx context.Context, roomID id.RoomID, eventType event.Type, contentJSON any, ts int64) (*mautrix.RespSendEvent, error) {
	return intent.SendMessageEvent(ctx, roomID, eventType, contentJSON, mautrix.ReqSendEvent{Timestamp: ts})
}

func (intent *IntentAPI) SendStateEvent(ctx context.Context, roomID id.RoomID, eventType event.Type, stateKey string, contentJSON any, extra ...mautrix.ReqSendEvent) (*mautrix.RespSendEvent, error) {
	if eventType != event.StateMember || stateKey != string(intent.UserID) {
		if err := intent.EnsureJoined(ctx, roomID); err != nil {
			return nil, err
		}
	} else if err := intent.EnsureRegistered(ctx); err != nil {
		return nil, err
	}
	contentJSON = intent.AddDoublePuppetValue(contentJSON)
	return intent.Client.SendStateEvent(ctx, roomID, eventType, stateKey, contentJSON, extra...)
}

// Deprecated: use SendStateEvent with mautrix.ReqSendEvent.Timestamp instead
func (intent *IntentAPI) SendMassagedStateEvent(ctx context.Context, roomID id.RoomID, eventType event.Type, stateKey string, contentJSON any, ts int64) (*mautrix.RespSendEvent, error) {
	return intent.SendStateEvent(ctx, roomID, eventType, stateKey, contentJSON, mautrix.ReqSendEvent{Timestamp: ts})
}

func (intent *IntentAPI) StateEvent(ctx context.Context, roomID id.RoomID, eventType event.Type, stateKey string, outContent any) error {
	if err := intent.EnsureJoined(ctx, roomID); err != nil {
		return err
	}
	return intent.Client.StateEvent(ctx, roomID, eventType, stateKey, outContent)
}

func (intent *IntentAPI) State(ctx context.Context, roomID id.RoomID) (mautrix.RoomStateMap, error) {
	if err := intent.EnsureJoined(ctx, roomID); err != nil {
		return nil, err
	}
	return intent.Client.State(ctx, roomID)
}

func (intent *IntentAPI) fillMemberContent(ctx context.Context, roomID id.RoomID, target id.UserID, content *event.MemberEventContent) error {
	var memberContent *event.MemberEventContent
	if intent.as.GetProfile != nil {
		memberContent = intent.as.GetProfile(target, roomID)
	}
	if memberContent == nil {
		var err error
		memberContent, err = intent.as.StateStore.TryGetMember(ctx, roomID, target)
		if err != nil {
			return fmt.Errorf("failed to get old member content from state store: %w", err)
		}
		if memberContent != nil && memberContent.Displayname == "" && memberContent.AvatarURL == "" {
			memberContent = nil
		}
	}
	if memberContent == nil {
		profile, err := intent.GetProfile(ctx, target)
		if err != nil {
			intent.Log.Debug().Err(err).
				Str("target_user_id", target.String()).
				Str("membership", string(content.Membership)).
				Msg("Failed to get profile to fill new membership event")
		} else {
			content.Displayname = profile.DisplayName
			content.AvatarURL = profile.AvatarURL.CUString()
		}
	} else {
		content.Displayname = memberContent.Displayname
		content.AvatarURL = memberContent.AvatarURL
	}
	return nil
}

func (intent *IntentAPI) SendCustomMembershipEvent(ctx context.Context, roomID id.RoomID, target id.UserID, membership event.Membership, reason string, extraContent ...map[string]any) (*mautrix.RespSendEvent, error) {
	content := &event.MemberEventContent{
		Membership: membership,
		Reason:     reason,
	}
	if err := intent.fillMemberContent(ctx, roomID, target, content); err != nil {
		return nil, err
	}
	var extra map[string]any
	if len(extraContent) > 0 {
		extra = maps.Clone(extraContent[0])
	}
	return intent.SendStateEvent(ctx, roomID, event.StateMember, target.String(), &event.Content{
		Parsed: content,
		Raw:    extra,
	})
}

func (intent *IntentAPI) JoinRoomByID(ctx context.Context, roomID id.RoomID, extraContent ...map[string]any) (resp *mautrix.RespJoinRoom, err error) {
	if intent.IsCustomPuppet || len(extraContent) > 0 {
		_, err = intent.SendCustomMembershipEvent(ctx, roomID, intent.UserID, event.MembershipJoin, "", extraContent...)
		return &mautrix.RespJoinRoom{RoomID: roomID}, err
	}
	return intent.Client.JoinRoomByID(ctx, roomID)
}

func (intent *IntentAPI) LeaveRoom(ctx context.Context, roomID id.RoomID, extra ...any) (resp *mautrix.RespLeaveRoom, err error) {
	var extraContent map[string]any
	leaveReq := &mautrix.ReqLeave{}
	for _, item := range extra {
		switch val := item.(type) {
		case map[string]any:
			extraContent = val
		case *mautrix.ReqLeave:
			leaveReq = val
		}
	}
	if intent.IsCustomPuppet || extraContent != nil {
		_, err = intent.SendCustomMembershipEvent(ctx, roomID, intent.UserID, event.MembershipLeave, leaveReq.Reason, extraContent)
		return &mautrix.RespLeaveRoom{}, err
	}
	return intent.Client.LeaveRoom(ctx, roomID, leaveReq)
}

func (intent *IntentAPI) InviteUser(ctx context.Context, roomID id.RoomID, req *mautrix.ReqInviteUser, extraContent ...map[string]any) (resp *mautrix.RespInviteUser, err error) {
	if intent.IsCustomPuppet || len(extraContent) > 0 {
		_, err = intent.SendCustomMembershipEvent(ctx, roomID, req.UserID, event.MembershipInvite, req.Reason, extraContent...)
		return &mautrix.RespInviteUser{}, err
	}
	return intent.Client.InviteUser(ctx, roomID, req)
}

func (intent *IntentAPI) KickUser(ctx context.Context, roomID id.RoomID, req *mautrix.ReqKickUser, extraContent ...map[string]any) (resp *mautrix.RespKickUser, err error) {
	if intent.IsCustomPuppet || len(extraContent) > 0 {
		_, err = intent.SendCustomMembershipEvent(ctx, roomID, req.UserID, event.MembershipLeave, req.Reason, extraContent...)
		return &mautrix.RespKickUser{}, err
	}
	return intent.Client.KickUser(ctx, roomID, req)
}

func (intent *IntentAPI) BanUser(ctx context.Context, roomID id.RoomID, req *mautrix.ReqBanUser, extraContent ...map[string]any) (resp *mautrix.RespBanUser, err error) {
	if intent.IsCustomPuppet || len(extraContent) > 0 {
		_, err = intent.SendCustomMembershipEvent(ctx, roomID, req.UserID, event.MembershipBan, req.Reason, extraContent...)
		return &mautrix.RespBanUser{}, err
	}
	return intent.Client.BanUser(ctx, roomID, req)
}

func (intent *IntentAPI) UnbanUser(ctx context.Context, roomID id.RoomID, req *mautrix.ReqUnbanUser, extraContent ...map[string]any) (resp *mautrix.RespUnbanUser, err error) {
	if intent.IsCustomPuppet || len(extraContent) > 0 {
		_, err = intent.SendCustomMembershipEvent(ctx, roomID, req.UserID, event.MembershipLeave, req.Reason, extraContent...)
		return &mautrix.RespUnbanUser{}, err
	}
	return intent.Client.UnbanUser(ctx, roomID, req)
}

func (intent *IntentAPI) Member(ctx context.Context, roomID id.RoomID, userID id.UserID) *event.MemberEventContent {
	member, err := intent.as.StateStore.TryGetMember(ctx, roomID, userID)
	if err != nil {
		zerolog.Ctx(ctx).Warn().Err(err).
			Str("room_id", roomID.String()).
			Str("user_id", userID.String()).
			Msg("Failed to get member from state store")
	}
	if member == nil {
		_ = intent.StateEvent(ctx, roomID, event.StateMember, string(userID), &member)
	}
	return member
}

func (intent *IntentAPI) FillPowerLevelCreateEvent(ctx context.Context, roomID id.RoomID, pl *event.PowerLevelsEventContent) error {
	if pl.CreateEvent != nil {
		return nil
	}
	var err error
	pl.CreateEvent, err = intent.StateStore.GetCreate(ctx, roomID)
	if err != nil {
		return fmt.Errorf("failed to get create event from cache: %w", err)
	} else if pl.CreateEvent != nil {
		return nil
	}
	pl.CreateEvent, err = intent.FullStateEvent(ctx, roomID, event.StateCreate, "")
	if err != nil {
		return fmt.Errorf("failed to get create event from server: %w", err)
	}
	return nil
}

func (intent *IntentAPI) PowerLevels(ctx context.Context, roomID id.RoomID) (pl *event.PowerLevelsEventContent, err error) {
	pl, err = intent.as.StateStore.GetPowerLevels(ctx, roomID)
	if err != nil {
		err = fmt.Errorf("failed to get cached power levels: %w", err)
		return
	}
	if pl == nil {
		pl = &event.PowerLevelsEventContent{}
		err = intent.StateEvent(ctx, roomID, event.StatePowerLevels, "", pl)
		if err != nil {
			return
		}
	}
	if pl.CreateEvent == nil {
		pl.CreateEvent, err = intent.FullStateEvent(ctx, roomID, event.StateCreate, "")
	}
	return
}

func (intent *IntentAPI) SetPowerLevels(ctx context.Context, roomID id.RoomID, levels *event.PowerLevelsEventContent) (resp *mautrix.RespSendEvent, err error) {
	return intent.SendStateEvent(ctx, roomID, event.StatePowerLevels, "", &levels)
}

func (intent *IntentAPI) SetPowerLevel(ctx context.Context, roomID id.RoomID, userID id.UserID, level int) (*mautrix.RespSendEvent, error) {
	pl, err := intent.PowerLevels(ctx, roomID)
	if err != nil {
		return nil, err
	}

	if pl.EnsureUserLevelAs(intent.UserID, userID, level) {
		return intent.SendStateEvent(ctx, roomID, event.StatePowerLevels, "", &pl)
	}
	return nil, nil
}

func (intent *IntentAPI) SendText(ctx context.Context, roomID id.RoomID, text string) (*mautrix.RespSendEvent, error) {
	if err := intent.EnsureJoined(ctx, roomID); err != nil {
		return nil, err
	}
	return intent.Client.SendText(ctx, roomID, text)
}

func (intent *IntentAPI) SendNotice(ctx context.Context, roomID id.RoomID, text string) (*mautrix.RespSendEvent, error) {
	if err := intent.EnsureJoined(ctx, roomID); err != nil {
		return nil, err
	}
	return intent.Client.SendNotice(ctx, roomID, text)
}

func (intent *IntentAPI) RedactEvent(ctx context.Context, roomID id.RoomID, eventID id.EventID, extra ...mautrix.ReqRedact) (*mautrix.RespSendEvent, error) {
	if err := intent.EnsureJoined(ctx, roomID); err != nil {
		return nil, err
	}
	var req mautrix.ReqRedact
	if len(extra) > 0 {
		req = extra[0]
	}
	intent.AddDoublePuppetValue(&req.Extra)
	return intent.Client.RedactEvent(ctx, roomID, eventID, req)
}

func (intent *IntentAPI) SetRoomName(ctx context.Context, roomID id.RoomID, roomName string) (*mautrix.RespSendEvent, error) {
	return intent.SendStateEvent(ctx, roomID, event.StateRoomName, "", map[string]any{
		"name": roomName,
	})
}

func (intent *IntentAPI) SetRoomAvatar(ctx context.Context, roomID id.RoomID, avatarURL id.ContentURI) (*mautrix.RespSendEvent, error) {
	return intent.SendStateEvent(ctx, roomID, event.StateRoomAvatar, "", map[string]any{
		"url": avatarURL.String(),
	})
}

func (intent *IntentAPI) SetRoomTopic(ctx context.Context, roomID id.RoomID, topic string) (*mautrix.RespSendEvent, error) {
	return intent.SendStateEvent(ctx, roomID, event.StateTopic, "", map[string]any{
		"topic": topic,
	})
}

func (intent *IntentAPI) UploadMedia(ctx context.Context, data mautrix.ReqUploadMedia) (*mautrix.RespMediaUpload, error) {
	if err := intent.EnsureRegistered(ctx); err != nil {
		return nil, err
	}
	return intent.Client.UploadMedia(ctx, data)
}

func (intent *IntentAPI) UploadAsync(ctx context.Context, data mautrix.ReqUploadMedia) (*mautrix.RespCreateMXC, error) {
	if err := intent.EnsureRegistered(ctx); err != nil {
		return nil, err
	}
	return intent.Client.UploadAsync(ctx, data)
}

func (intent *IntentAPI) SetDisplayName(ctx context.Context, displayName string) error {
	if err := intent.EnsureRegistered(ctx); err != nil {
		return err
	}
	resp, err := intent.Client.GetOwnDisplayName(ctx)
	if err != nil {
		return fmt.Errorf("failed to check current displayname: %w", err)
	} else if resp.DisplayName == displayName {
		// No need to update
		return nil
	}
	return intent.Client.SetDisplayName(ctx, displayName)
}

func (intent *IntentAPI) SetAvatarURL(ctx context.Context, avatarURL id.ContentURI) error {
	if err := intent.EnsureRegistered(ctx); err != nil {
		return err
	}
	resp, err := intent.Client.GetOwnAvatarURL(ctx)
	if err != nil {
		return fmt.Errorf("failed to check current avatar URL: %w", err)
	} else if resp.FileID == avatarURL.FileID && resp.Homeserver == avatarURL.Homeserver {
		// No need to update
		return nil
	}
	if !avatarURL.IsEmpty() && !intent.SpecVersions.Supports(mautrix.BeeperFeatureHungry) {
		// Some homeservers require the avatar to be downloaded before setting it
		resp, _ := intent.Download(ctx, avatarURL)
		if resp != nil {
			_ = resp.Body.Close()
		}
	}
	return intent.Client.SetAvatarURL(ctx, avatarURL)
}

func (intent *IntentAPI) SetProfileField(ctx context.Context, key string, value any) error {
	if err := intent.EnsureRegistered(ctx); err != nil {
		return err
	}
	return intent.Client.SetProfileField(ctx, key, value)
}

func (intent *IntentAPI) UnstableOverwriteProfile(ctx context.Context, data any) (err error) {
	if err := intent.EnsureRegistered(ctx); err != nil {
		return err
	}
	return intent.Client.UnstableOverwriteProfile(ctx, data)
}

func (intent *IntentAPI) BeeperUpdateProfile(ctx context.Context, data any) error {
	if err := intent.EnsureRegistered(ctx); err != nil {
		return err
	}
	return intent.Client.BeeperUpdateProfile(ctx, data)
}

func (intent *IntentAPI) Whoami(ctx context.Context) (*mautrix.RespWhoami, error) {
	if err := intent.EnsureRegistered(ctx); err != nil {
		return nil, err
	}
	return intent.Client.Whoami(ctx)
}

func (intent *IntentAPI) EnsureInvited(ctx context.Context, roomID id.RoomID, userID id.UserID) error {
	if !intent.as.StateStore.IsInvited(ctx, roomID, userID) {
		_, err := intent.InviteUser(ctx, roomID, &mautrix.ReqInviteUser{
			UserID: userID,
		})
		if httpErr, ok := err.(mautrix.HTTPError); ok &&
			httpErr.RespError != nil &&
			(strings.Contains(httpErr.RespError.Err, "is already in the room") || strings.Contains(httpErr.RespError.Err, "is already joined to room")) {
			return nil
		}
		return err
	}
	return nil
}
