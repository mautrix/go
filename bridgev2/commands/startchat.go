// Copyright (c) 2025 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package commands

import (
	"context"
	"errors"
	"fmt"
	"html"
	"maps"
	"slices"
	"strings"

	"github.com/rs/zerolog"

	"maunium.net/go/mautrix/bridgev2"
	"maunium.net/go/mautrix/bridgev2/networkid"
	"maunium.net/go/mautrix/bridgev2/provisionutil"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/format"
	"maunium.net/go/mautrix/id"
)

var CommandResolveIdentifier = &FullHandler{
	Func: fnResolveIdentifier,
	Name: "resolve-identifier",
	Help: HelpMeta{
		Section:     HelpSectionChats,
		Description: "Check if a given identifier is on the remote network",
		Args:        "[_login ID_] <_identifier_>",
	},
	RequiresLogin: true,
	NetworkAPI:    NetworkAPIImplements[bridgev2.IdentifierResolvingNetworkAPI],
}

var CommandStartChat = &FullHandler{
	Func:    fnResolveIdentifier,
	Name:    "start-chat",
	Aliases: []string{"pm"},
	Help: HelpMeta{
		Section:     HelpSectionChats,
		Description: "Start a direct chat with the given user",
		Args:        "[_login ID_] <_identifier_>",
	},
	RequiresLogin: true,
	NetworkAPI:    NetworkAPIImplements[bridgev2.IdentifierResolvingNetworkAPI],
}

func getClientForStartingChat[T bridgev2.NetworkAPI](ce *Event, thing string) (login *bridgev2.UserLogin, api T, remainingArgs []string) {
	if len(ce.Args) > 1 {
		remainingArgs = ce.Args[1:]
	}
	if len(ce.Args) > 0 {
		login = ce.Bridge.GetCachedUserLoginByID(networkid.UserLoginID(ce.Args[0]))
	}
	if login == nil || login.UserMXID != ce.User.MXID {
		remainingArgs = ce.Args
		if ce.Portal != nil && ce.Portal.Receiver != "" {
			login = ce.Bridge.GetCachedUserLoginByID(ce.Portal.Receiver)
		}
		if login == nil || login.UserMXID != ce.User.MXID {
			login = ce.User.GetDefaultLogin()
		}
		if login == nil {
			ce.Reply("You're not logged in")
			return
		}
	}
	var ok bool
	api, ok = login.Client.(T)
	if !ok {
		ce.Reply("This bridge does not support %s", thing)
	}
	return login, api, remainingArgs
}

func formatResolveIdentifierResult(resp *provisionutil.RespResolveIdentifier) string {
	if resp.MXID != "" {
		return fmt.Sprintf("%s / %s", format.SafeMarkdownCode(resp.ID), format.MarkdownMentionWithName(resp.Name, resp.MXID))
	} else if resp.Name != "" {
		return fmt.Sprintf("%s / %s", format.SafeMarkdownCode(resp.ID), format.EscapeMarkdown(resp.Name))
	} else {
		return format.SafeMarkdownCode(resp.ID)
	}
}

func fnResolveIdentifier(ce *Event) {
	if len(ce.Args) == 0 {
		ce.Reply("Usage: `$cmdprefix %s <identifier>`", ce.Command)
		return
	}
	login, api, identifierParts := getClientForStartingChat[bridgev2.IdentifierResolvingNetworkAPI](ce, "resolving identifiers")
	if api == nil {
		return
	}
	allLogins := ce.User.GetUserLogins()
	createChat := ce.Command == "start-chat" || ce.Command == "pm"
	identifier := strings.Join(identifierParts, " ")
	resp, err := provisionutil.ResolveIdentifier(ce.Ctx, login, identifier, createChat)
	for i := 0; i < len(allLogins) && errors.Is(err, bridgev2.ErrResolveIdentifierTryNext); i++ {
		resp, err = provisionutil.ResolveIdentifier(ce.Ctx, allLogins[i], identifier, createChat)
	}
	if err != nil {
		ce.Reply("Failed to resolve identifier: %v", err)
		return
	} else if resp == nil {
		ce.ReplyAdvanced(fmt.Sprintf("Identifier <code>%s</code> not found", html.EscapeString(identifier)), false, true)
		return
	}
	formattedName := formatResolveIdentifierResult(resp)
	if createChat {
		portalLink := format.MarkdownMentionRoomID(resp.Portal.Name, resp.Portal.MXID)
		if !resp.JustCreated {
			ce.Reply("You already have a direct chat with %s at %s", formattedName, portalLink)
		} else {
			ce.Reply("Created chat with %s: %s", formattedName, portalLink)
		}
	} else {
		ce.Reply("Found %s", formattedName)
	}
}

var CommandCreateGroup = &FullHandler{
	Func:    fnCreateGroup,
	Name:    "create-group",
	Aliases: []string{"create"},
	Help: HelpMeta{
		Section:     HelpSectionChats,
		Description: "Create a new group chat for the current Matrix room, or in a new room if a name and participants are given",
		Args:        "[_group type_] [\"_name_\" <_participants..._>]",
	},
	RequiresLogin:      true,
	NetworkAPI:         NetworkAPIImplements[bridgev2.GroupCreatingNetworkAPI],
	RequiresEventLevel: event.StateBridge,
}

func getState[T any](ctx context.Context, roomID id.RoomID, evtType event.Type, provider bridgev2.MatrixConnectorWithArbitraryRoomState) (content T) {
	evt, err := provider.GetStateEvent(ctx, roomID, evtType, "")
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Stringer("event_type", evtType).Msg("Failed to get state event for group creation")
	} else if evt != nil {
		content, _ = evt.Content.Parsed.(T)
	}
	return
}

func getGroupParamsFromArgs(ce *Event, login *bridgev2.UserLogin, name, participants string) *bridgev2.GroupCreateParams {
	params := &bridgev2.GroupCreateParams{
		Name: &event.RoomNameEventContent{Name: name},
	}
	for _, identifier := range strings.Fields(participants) {
		resp, err := provisionutil.ResolveIdentifier(ce.Ctx, login, identifier, false)
		if err != nil {
			ce.Reply("Failed to resolve %s: %v", format.SafeMarkdownCode(identifier), err)
			return nil
		} else if resp == nil {
			ce.Reply("Identifier %s not found", format.SafeMarkdownCode(identifier))
			return nil
		}
		params.Participants = append(params.Participants, resp.ID)
	}
	return params
}

func getGroupParamsFromRoom(ce *Event) *bridgev2.GroupCreateParams {
	stateProvider, ok := ce.Bridge.Matrix.(bridgev2.MatrixConnectorWithArbitraryRoomState)
	if !ok {
		ce.Reply("Matrix connector doesn't support fetching room state")
		return nil
	}
	members, err := ce.Bridge.Matrix.GetMembers(ce.Ctx, ce.RoomID)
	if err != nil {
		ce.Log.Err(err).Msg("Failed to get room members for group creation")
		ce.Reply("Failed to get room members: %v", err)
		return nil
	}
	params := &bridgev2.GroupCreateParams{
		Username:     "",
		Participants: make([]networkid.UserID, 0, len(members)-2),
		Parent:       nil, // TODO check space parent event
		Name:         getState[*event.RoomNameEventContent](ce.Ctx, ce.RoomID, event.StateRoomName, stateProvider),
		Avatar:       getState[*event.RoomAvatarEventContent](ce.Ctx, ce.RoomID, event.StateRoomAvatar, stateProvider),
		Topic:        getState[*event.TopicEventContent](ce.Ctx, ce.RoomID, event.StateTopic, stateProvider),
		Disappear:    getState[*event.BeeperDisappearingTimer](ce.Ctx, ce.RoomID, event.StateBeeperDisappearingTimer, stateProvider),
		RoomID:       ce.RoomID,
	}
	hasNetworkAPIWithUserID := true
	for userID, member := range members {
		if userID == ce.User.MXID || userID == ce.Bot.GetMXID() || !member.Membership.IsInviteOrJoin() {
			continue
		}
		if parsedUserID, ok := ce.Bridge.Matrix.ParseGhostMXID(userID); ok {
			params.Participants = append(params.Participants, parsedUserID)
		} else if !ce.Bridge.Config.SplitPortals && hasNetworkAPIWithUserID && member.Membership == event.MembershipJoin {
			if user, err := ce.Bridge.GetExistingUserByMXID(ce.Ctx, userID); err != nil {
				ce.Log.Err(err).Stringer("user_id", userID).Msg("Failed to get user for room member")
			} else if user != nil {
				for _, login := range user.GetUserLogins() {
					nui, ok := login.Client.(bridgev2.NetworkAPIWithUserID)
					if !ok {
						hasNetworkAPIWithUserID = false
						break
					}
					loginUserID := nui.GetUserID()
					if loginUserID != "" && nui.IsLoggedIn() {
						params.Participants = append(params.Participants, loginUserID)
					}
				}
			}
		}
	}
	if !hasNetworkAPIWithUserID {
		ce.Log.Warn().Msg("Network connector doesn't support adding other logged-in users to newly created groups. Some Matrix users were not considered as initial members.")
	}
	return params
}

func fnCreateGroup(ce *Event) {
	if alreadyBridged(ce) {
		return
	}
	login, api, remainingArgs := getClientForStartingChat[bridgev2.GroupCreatingNetworkAPI](ce, "creating group")
	if api == nil {
		return
	}
	parts := strings.SplitN(strings.Join(remainingArgs, " "), `"`, 3)
	if len(parts) == 3 {
		remainingArgs = strings.Fields(parts[0])
	}
	if len(remainingArgs) > 1 {
		ce.Reply("Usage: `$cmdprefix create-group [group type] [\"name\" <participants...>]`")
		return
	}
	var params *bridgev2.GroupCreateParams
	if len(parts) == 3 {
		params = getGroupParamsFromArgs(ce, login, parts[1], parts[2])
	} else {
		params = getGroupParamsFromRoom(ce)
	}
	if params == nil {
		return
	}

	caps := ce.Bridge.Network.GetCapabilities()
	if len(caps.Provisioning.GroupCreation) == 0 {
		ce.Reply("No group creation types defined in network capabilities")
		return
	} else if len(remainingArgs) > 0 {
		params.Type = remainingArgs[0]
	} else if len(caps.Provisioning.GroupCreation) == 1 {
		for params.Type = range caps.Provisioning.GroupCreation {
			// The loop assigns the variable we want
		}
	} else {
		types := strings.Join(slices.Collect(maps.Keys(caps.Provisioning.GroupCreation)), "`, `")
		ce.Reply("Please specify type of group to create: `%s`", types)
		return
	}
	resp, err := provisionutil.CreateGroup(ce.Ctx, login, params)
	if err != nil {
		ce.Reply("Failed to create group: %v", err)
		return
	}
	var postfix string
	if len(resp.FailedParticipants) > 0 {
		failedParticipantsStrings := make([]string, len(resp.FailedParticipants))
		i := 0
		for participantID, meta := range resp.FailedParticipants {
			failedParticipantsStrings[i] = fmt.Sprintf("* %s: %s", format.SafeMarkdownCode(participantID), format.EscapeMarkdown(meta.Reason))
			i++
		}
		postfix += "\n\nFailed to add some participants:\n" + strings.Join(failedParticipantsStrings, "\n")
	}
	ce.Reply("Successfully created group %s: %s%s", format.SafeMarkdownCode(resp.ID), format.MarkdownMentionRoomID(resp.Portal.Name, resp.MXID), postfix)
}

var CommandCreatePortal = &FullHandler{
	Func: fnCreatePortal,
	Name: "create-portal",
	Help: HelpMeta{
		Section:     HelpSectionChats,
		Description: "Create a new Matrix room for an existing chat on the remote network",
		Args:        "[login ID] <chat ID>",
	},
}

func getCreatePortalInput(ce *Event, allowRelay, preferRelay bool) (portal *bridgev2.Portal, login *bridgev2.UserLogin, ok bool) {
	portalID := networkid.PortalID(ce.Args[len(ce.Args)-1])
	if len(ce.Args) == 2 {
		loginID := networkid.UserLoginID(ce.Args[0])
		login = ce.Bridge.GetCachedUserLoginByID(loginID)
		if login == nil {
			ce.Reply("No login found with ID %s", format.SafeMarkdownCode(loginID))
			return
		} else if login.UserMXID != ce.User.MXID &&
			!(ce.User.Permissions.Admin || (allowRelay && slices.Contains(ce.Bridge.Config.Relay.DefaultRelays, login.ID))) {
			ce.Reply("Login %s does not belong to you", format.SafeMarkdownCode(loginID))
			return
		}
	} else if login = ce.User.GetDefaultLogin(); login == nil || preferRelay {
		if !allowRelay || len(ce.Bridge.Config.Relay.DefaultRelays) == 0 {
			ce.Reply("You're not logged in")
			return
		}
		for _, relayID := range ce.Bridge.Config.Relay.DefaultRelays {
			login = ce.Bridge.GetCachedUserLoginByID(relayID)
			if login != nil {
				break
			}
		}
		if login == nil {
			ce.Reply("You're not logged in and none of the default relays were found")
			return
		}
	}
	if !login.Client.IsLoggedIn() {
		ce.Reply("Login %s is not logged in", format.SafeMarkdownCode(login.ID))
		return
	}
	var err error
	portal, err = ce.Bridge.GetExistingPortalByKey(ce.Ctx, networkid.PortalKey{
		ID:       portalID,
		Receiver: login.ID,
	})
	if err != nil {
		ce.Log.Err(err).Msg("Failed to get portal")
		ce.Reply("Failed to get portal")
	} else if portal == nil {
		if ce.Command == "create-portal" {
			ce.Reply("No portal found with ID %s. Try `$cmdprefix filter allow` instead", format.SafeMarkdownCode(portalID))
		} else {
			ce.Reply("No portal found with ID %s. You may need to receive a message in the chat first", format.SafeMarkdownCode(portalID))
		}
	} else {
		ok = true
	}
	return
}

func fnCreatePortal(ce *Event) {
	if len(ce.Args) == 0 || len(ce.Args) > 2 {
		ce.Reply("Usage: `$cmdprefix create-portal [login ID] <chat ID>`")
		return
	}
	portal, login, ok := getCreatePortalInput(ce, false, false)
	if !ok {
		return
	}
	if portal.MXID != "" {
		// TODO allow showing room ID if the user is already in the room, even if they don't have admin permissions
		if ce.User.Permissions.Admin {
			ce.Reply("That chat already has a Matrix room at %s", format.MarkdownMentionRoomID(portal.Name, portal.MXID))
		} else {
			ce.Reply("That chat already has a Matrix room")
		}
	} else if info, err := login.Client.GetChatInfo(ce.Ctx, portal); err != nil {
		ce.Log.Err(err).Msg("Failed to get chat info for creating portal")
		ce.Reply("Failed to get chat info: %v", err)
	} else if info == nil {
		ce.Reply("Chat info not found")
	} else if err = portal.CreateMatrixRoom(ce.Ctx, login, info); err != nil {
		ce.Log.Err(err).Msg("Failed to create portal room")
		ce.Reply("Failed to create portal room: %v", err)
	} else {
		ce.Reply("Successfully created portal room %s", format.MarkdownMentionRoomID(portal.Name, portal.MXID))
	}
}

var CommandSearch = &FullHandler{
	Func: fnSearch,
	Name: "search",
	Help: HelpMeta{
		Section:     HelpSectionChats,
		Description: "Search for users on the remote network",
		Args:        "<_query_>",
	},
	RequiresLogin: true,
	NetworkAPI:    NetworkAPIImplements[bridgev2.UserSearchingNetworkAPI],
}

func fnSearch(ce *Event) {
	if len(ce.Args) == 0 {
		ce.Reply("Usage: `$cmdprefix search <query>`")
		return
	}
	login, api, queryParts := getClientForStartingChat[bridgev2.UserSearchingNetworkAPI](ce, "searching users")
	if api == nil {
		return
	}
	resp, err := provisionutil.SearchUsers(ce.Ctx, login, strings.Join(queryParts, " "))
	if err != nil {
		ce.Reply("Failed to search for users: %v", err)
		return
	}
	resultsString := make([]string, len(resp.Results))
	for i, res := range resp.Results {
		formattedName := formatResolveIdentifierResult(res)
		resultsString[i] = fmt.Sprintf("* %s", formattedName)
		if res.Portal != nil && res.Portal.MXID != "" {
			resultsString[i] = fmt.Sprintf("%s - DM portal: %s", resultsString[i], format.MarkdownMentionRoomID(res.Portal.Name, res.Portal.MXID))
		}
	}
	ce.Reply("Search results:\n\n%s", strings.Join(resultsString, "\n"))
}
