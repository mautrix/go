// Copyright (c) 2024 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package matrix

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	_ "github.com/lib/pq"
	"github.com/rs/zerolog"
	"go.mau.fi/util/dbutil"
	_ "go.mau.fi/util/dbutil/litestream"
	"go.mau.fi/util/exbytes"
	"go.mau.fi/util/exos"
	"go.mau.fi/util/exsync"
	"go.mau.fi/util/random"
	"golang.org/x/sync/semaphore"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/appservice"
	"maunium.net/go/mautrix/bridgev2"
	"maunium.net/go/mautrix/bridgev2/bridgeconfig"
	"maunium.net/go/mautrix/bridgev2/commands"
	"maunium.net/go/mautrix/bridgev2/database"
	"maunium.net/go/mautrix/bridgev2/networkid"
	"maunium.net/go/mautrix/bridgev2/status"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
	"maunium.net/go/mautrix/mediaproxy"
	"maunium.net/go/mautrix/sqlstatestore"
)

type Crypto interface {
	HandleMemberEvent(context.Context, *event.Event)
	Decrypt(context.Context, *event.Event) (*event.Event, error)
	Encrypt(context.Context, id.RoomID, event.Type, *event.Content) error
	WaitForSession(context.Context, id.RoomID, id.SenderKey, id.SessionID, time.Duration) bool
	RequestSession(context.Context, id.RoomID, id.SenderKey, id.SessionID, id.UserID, id.DeviceID)
	ResetSession(context.Context, id.RoomID)
	Init(ctx context.Context) error
	Start()
	Stop()
	Reset(ctx context.Context, startAfterReset bool) error
	Client() *mautrix.Client
	ShareKeys(context.Context) error
	BeeperStreamPublisher() bridgev2.BeeperStreamPublisher
}

type Connector struct {
	AS           *appservice.AppService
	Bot          *appservice.IntentAPI
	StateStore   *sqlstatestore.SQLStateStore
	Crypto       Crypto
	Log          *zerolog.Logger
	Config       *bridgeconfig.Config
	Bridge       *bridgev2.Bridge
	Provisioning *ProvisioningAPI
	DoublePuppet *doublePuppetUtil
	MediaProxy   *mediaproxy.MediaProxy

	uploadSema     *semaphore.Weighted
	dmaSigKey      [32]byte
	pubMediaSigKey []byte

	doublePuppetIntents *exsync.Map[id.UserID, *appservice.IntentAPI]

	messageStatusQueues     map[id.EventID]*exsync.Queue[messageStatusRequest]
	messageStatusQueuesLock sync.Mutex

	deterministicEventIDServer string
	BridgeStateVersion         any

	MediaConfig             mautrix.RespMediaConfig
	SpecVersions            *mautrix.RespVersions
	SpecCaps                *mautrix.Capabilities
	specCapsLock            sync.Mutex
	Capabilities            *bridgev2.MatrixCapabilities
	IgnoreUnsupportedServer bool
	MaxDownloadSize         int64
	MaxMemoryDownloadSize   int64
	CreateTemp              exos.CreateTempFunc

	EventProcessor *appservice.EventProcessor

	userIDRegex *regexp.Regexp

	Websocket                      bool
	wsStopPinger                   chan struct{}
	wsStarted                      chan struct{}
	wsStopped                      chan struct{}
	wsShortCircuitReconnectBackoff chan struct{}
	wsStartupWait                  *sync.WaitGroup
	stopping                       bool
	hasSentAnyStates               bool
	OnWebsocketReplaced            func()
}

var (
	_ bridgev2.MatrixConnector                           = (*Connector)(nil)
	_ bridgev2.MatrixConnectorWithServer                 = (*Connector)(nil)
	_ bridgev2.MatrixConnectorWithArbitraryRoomState     = (*Connector)(nil)
	_ bridgev2.MatrixConnectorWithPostRoomBridgeHandling = (*Connector)(nil)
	_ bridgev2.MatrixConnectorWithPublicMedia            = (*Connector)(nil)
	_ bridgev2.MatrixConnectorWithNameDisambiguation     = (*Connector)(nil)
	_ bridgev2.MatrixConnectorWithURLPreviews            = (*Connector)(nil)
	_ bridgev2.MatrixConnectorWithAnalytics              = (*Connector)(nil)
	_ bridgev2.MatrixConnectorWithEventSizeLimit         = (*Connector)(nil)
)

func NewConnector(cfg *bridgeconfig.Config) *Connector {
	c := &Connector{}
	c.Config = cfg
	c.userIDRegex = cfg.MakeUserIDRegex("(.+)")
	c.MediaConfig.UploadSize = 50 * 1024 * 1024
	c.MaxDownloadSize = 2 * 1024 * 1024 * 1024
	c.MaxMemoryDownloadSize = 100 * 1024 * 1024
	if cfg.Matrix.MaxDownloadSize > 0 {
		c.MaxDownloadSize = cfg.Matrix.MaxDownloadSize
		c.MaxMemoryDownloadSize = cfg.Matrix.MaxDownloadSize
	}
	c.uploadSema = semaphore.NewWeighted(c.MediaConfig.UploadSize + 1)
	c.CreateTemp = exos.CreateTemp
	c.Capabilities = &bridgev2.MatrixCapabilities{}
	c.doublePuppetIntents = exsync.NewMap[id.UserID, *appservice.IntentAPI]()
	c.messageStatusQueues = make(map[id.EventID]*exsync.Queue[messageStatusRequest])
	return c
}

func (br *Connector) Init(bridge *bridgev2.Bridge) {
	br.Bridge = bridge
	br.Log = &bridge.Log
	br.StateStore = sqlstatestore.NewSQLStateStore(bridge.DB.Database, dbutil.ZeroLogger(br.Log.With().Str("db_section", "matrix_state").Logger()), false)
	br.AS = br.Config.MakeAppService()
	br.AS.IntentCacheSize = 2048
	br.AS.Log = bridge.Log
	br.AS.StateStore = br.StateStore
	br.EventProcessor = appservice.NewEventProcessor(br.AS)
	if !br.Config.AppService.AsyncTransactions {
		br.EventProcessor.ExecMode = appservice.Sync
	}
	for evtType := range status.CheckpointTypes {
		br.EventProcessor.On(evtType, br.sendBridgeCheckpoint)
	}
	for _, evtType := range []event.Type{
		event.EventMessage,
		event.EventSticker,
		event.EventUnstablePollStart,
		event.EventUnstablePollResponse,
		event.EventReaction,
		event.EventRedaction,
		event.StateMember,
		event.StatePowerLevels,
		event.StateRoomName,
		event.BeeperSendState,
		event.StateRoomAvatar,
		event.StateTopic,
		event.StateTombstone,
		event.StateBeeperDisappearingTimer,
		event.BeeperDeleteChat,
		event.BeeperBlockUser,
		event.BeeperAcceptMessageRequest,
	} {
		br.EventProcessor.On(evtType, br.handleRoomEvent)
	}
	br.EventProcessor.On(event.EventEncrypted, br.handleEncryptedEvent)
	br.EventProcessor.On(event.EphemeralEventReceipt, br.handleEphemeralEvent)
	br.EventProcessor.On(event.EphemeralEventTyping, br.handleEphemeralEvent)
	br.Bot = br.AS.BotIntent()
	br.Crypto = NewCryptoHelper(br)
	br.Bridge.Commands.(*commands.Processor).AddHandlers(
		CommandDiscardMegolmSession, CommandSetPowerLevel,
		CommandLoginMatrix, CommandPingMatrix, CommandLogoutMatrix,
	)
	br.Provisioning = &ProvisioningAPI{br: br}
	br.DoublePuppet = newDoublePuppetUtil(br)
	br.deterministicEventIDServer = "backfill." + br.Config.Homeserver.Domain
}

func (br *Connector) Start(ctx context.Context) error {
	br.Provisioning.Init()
	err := br.initDirectMedia()
	if err != nil {
		return err
	}
	err = br.initPublicMedia()
	if err != nil {
		return err
	}
	needsStateResync := br.Config.Encryption.Default &&
		br.Bridge.DB.KV.Get(ctx, database.KeyEncryptionStateResynced) != "true"
	if needsStateResync {
		dbExists, err := br.StateStore.TableExists(ctx, "mx_version")
		if err != nil {
			return fmt.Errorf("failed to check if mx_version table exists: %w", err)
		} else if !dbExists {
			needsStateResync = false
			br.Bridge.DB.KV.Set(ctx, database.KeyEncryptionStateResynced, "true")
		}
	}
	err = br.StateStore.Upgrade(ctx)
	if err != nil {
		return bridgev2.DBUpgradeError{Section: "matrix_state", Err: err}
	}
	if br.Config.Homeserver.Websocket || len(br.Config.Homeserver.WSProxy) > 0 {
		br.Websocket = true
		br.Log.Debug().Msg("Starting appservice websocket")
		var wg sync.WaitGroup
		wg.Add(1)
		br.wsStartupWait = &wg
		br.wsShortCircuitReconnectBackoff = make(chan struct{})
		go br.startWebsocket(&wg)
	} else if br.Config.AppService.NoServer {
		br.Log.Debug().Msg("Not starting appservice HTTP server, assuming someone else is routing traffic")
	} else if br.AS.Host.IsConfigured() {
		br.Log.Debug().Msg("Starting appservice HTTP server")
		go br.AS.Start()
	} else {
		br.Log.WithLevel(zerolog.FatalLevel).Msg("Neither appservice HTTP listener nor websocket is enabled")
		return ExitError{23}
	}

	br.Log.Debug().Msg("Checking connection to homeserver")
	if err := br.ensureConnection(ctx); err != nil {
		return err
	}
	go br.fetchMediaConfig(ctx)
	if br.Crypto != nil {
		err = br.Crypto.Init(ctx)
		if err != nil {
			return err
		}
	}
	br.EventProcessor.Start(ctx)
	go br.UpdateBotProfile(ctx)
	if br.Crypto != nil {
		go br.Crypto.Start()
	}
	parsed, _ := url.Parse(br.Bridge.Network.GetName().NetworkURL)
	if parsed != nil {
		br.deterministicEventIDServer = strings.TrimPrefix(parsed.Hostname(), "www.")
	}
	br.AS.Ready = true
	if br.Websocket && br.Config.Homeserver.WSPingInterval > 0 {
		br.wsStopPinger = make(chan struct{}, 1)
		go br.websocketServerPinger()
	}
	if needsStateResync {
		br.ResyncEncryptionState(ctx)
	}
	return nil
}

func (br *Connector) ResyncEncryptionState(ctx context.Context) {
	log := zerolog.Ctx(ctx)
	roomIDScanner := dbutil.ConvertRowFn[id.RoomID](dbutil.ScanSingleColumn[id.RoomID])
	rooms, err := roomIDScanner.NewRowIter(br.Bridge.DB.Query(ctx, `
		SELECT rooms.room_id
		FROM (SELECT DISTINCT(room_id) FROM mx_user_profile WHERE room_id<>'') rooms
		LEFT JOIN mx_room_state ON rooms.room_id = mx_room_state.room_id
		WHERE mx_room_state.encryption IS NULL
	`)).AsList()
	if err != nil {
		log.Err(err).Msg("Failed to get room list to resync state")
		return
	}
	var failedCount, successCount, forbiddenCount int
	for _, roomID := range rooms {
		if roomID == "" {
			continue
		}
		var outContent *event.EncryptionEventContent
		err = br.Bot.Client.StateEvent(ctx, roomID, event.StateEncryption, "", &outContent)
		if errors.Is(err, mautrix.MForbidden) {
			// Most likely non-existent room
			log.Debug().Err(err).Stringer("room_id", roomID).Msg("Failed to get state for room")
			forbiddenCount++
		} else if err != nil {
			log.Err(err).Stringer("room_id", roomID).Msg("Failed to get state for room")
			failedCount++
		} else {
			successCount++
		}
	}
	br.Bridge.DB.KV.Set(ctx, database.KeyEncryptionStateResynced, "true")
	log.Info().
		Int("success_count", successCount).
		Int("forbidden_count", forbiddenCount).
		Int("failed_count", failedCount).
		Msg("Resynced rooms")
}

func (br *Connector) GetPublicAddress() string {
	if br.Config.AppService.PublicAddress == "https://bridge.example.com" {
		return ""
	}
	return strings.TrimRight(br.Config.AppService.PublicAddress, "/")
}

func (br *Connector) GetRouter() *http.ServeMux {
	if br.GetPublicAddress() != "" {
		return br.AS.Router
	}
	return nil
}

func (br *Connector) GetCapabilities() *bridgev2.MatrixCapabilities {
	return br.Capabilities
}

func (br *Connector) GetBeeperStreamPublisher() bridgev2.BeeperStreamPublisher {
	if br == nil || br.Crypto == nil {
		return nil
	}
	return br.Crypto.BeeperStreamPublisher()
}

func sendStopSignal(ch chan struct{}) {
	if ch != nil {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (br *Connector) PreStop() {
	br.stopping = true
	br.AS.Stop()
	if stopWebsocket := br.AS.StopWebsocket; stopWebsocket != nil {
		stopWebsocket(appservice.ErrWebsocketManualStop)
	}
	sendStopSignal(br.wsStopPinger)
	sendStopSignal(br.wsShortCircuitReconnectBackoff)
}

func (br *Connector) Stop() {
	br.EventProcessor.Stop()
	if br.Crypto != nil {
		br.Crypto.Stop()
	}
	if wsStopChan := br.wsStopped; wsStopChan != nil {
		select {
		case <-wsStopChan:
		case <-time.After(4 * time.Second):
			br.Log.Warn().Msg("Timed out waiting for websocket to close")
		}
	}
}

var MinSpecVersion = mautrix.SpecV14

func (br *Connector) logInitialRequestError(err error, defaultMessage string) {
	if errors.Is(err, mautrix.MUnknownToken) {
		br.Log.WithLevel(zerolog.FatalLevel).Msg("The as_token was not accepted. Is the registration file installed in your homeserver correctly?")
		br.Log.Info().Msg("See https://docs.mau.fi/faq/as-token for more info")
	} else if errors.Is(err, mautrix.MExclusive) {
		br.Log.WithLevel(zerolog.FatalLevel).Msg("The as_token was accepted, but the /register request was not. Are the homeserver domain, bot username and username template in the config correct, and do they match the values in the registration?")
		br.Log.Info().Msg("See https://docs.mau.fi/faq/as-register for more info")
	} else {
		br.Log.WithLevel(zerolog.FatalLevel).Err(err).Msg(defaultMessage)
	}
}

func (br *Connector) ensureConnection(ctx context.Context) error {
	triedToRegister := false
	for {
		versions, err := br.Bot.Versions(ctx)
		if err != nil {
			if errors.Is(err, mautrix.MForbidden) && !triedToRegister {
				br.Log.Debug().Msg("M_FORBIDDEN in /versions, trying to register before retrying")
				err = br.Bot.EnsureRegistered(ctx)
				if err != nil {
					br.logInitialRequestError(err, "Failed to register after /versions failed with M_FORBIDDEN")
					return fmt.Errorf("%w: failed to register after /versions failed with M_FORBIDDEN: %w", ExitError{16}, err)
				}
				triedToRegister = true
			} else if errors.Is(err, mautrix.MUnknownToken) || errors.Is(err, mautrix.MExclusive) {
				br.logInitialRequestError(err, "/versions request failed with auth error")
				return fmt.Errorf("%w: /versions request failed with auth error: %w", ExitError{16}, err)
			} else if errors.Is(err, context.Canceled) {
				br.logInitialRequestError(err, "/versions request was canceled")
				return fmt.Errorf("%w: /versions request was canceled: %w", ExitError{16}, err)
			} else {
				br.Log.Err(err).Msg("Failed to connect to homeserver, retrying in 10 seconds...")
				select {
				case <-time.After(10 * time.Second):
				case <-ctx.Done():
					return fmt.Errorf("%w: %w", ExitError{16}, ctx.Err())
				}
			}
		} else {
			br.SpecVersions = versions
			*br.AS.SpecVersions = *versions
			br.Capabilities.AutoJoinInvites = br.SpecVersions.Supports(mautrix.BeeperFeatureAutojoinInvites)
			br.Capabilities.BatchSending = br.SpecVersions.Supports(mautrix.BeeperFeatureBatchSending)
			br.Capabilities.ArbitraryMemberChange = br.SpecVersions.Supports(mautrix.BeeperFeatureArbitraryMemberChange)
			br.Capabilities.ReplaceEntireProfile = br.SpecVersions.Supports(mautrix.FeatureUnstableReplaceProfile) ||
				br.SpecVersions.Supports(mautrix.FeatureStableReplaceProfile)
			br.Capabilities.ExtraProfileMeta = br.SpecVersions.Supports(mautrix.BeeperFeatureArbitraryProfileMeta) ||
				(br.SpecVersions.Supports(mautrix.FeatureArbitraryProfileFields) && br.Config.Matrix.GhostExtraProfileInfo)
			break
		}
	}

	unsupportedServerLogLevel := zerolog.FatalLevel
	if br.IgnoreUnsupportedServer {
		unsupportedServerLogLevel = zerolog.ErrorLevel
	}
	if br.Config.Homeserver.Software == bridgeconfig.SoftwareHungry && !br.SpecVersions.Supports(mautrix.BeeperFeatureHungry) {
		br.Log.WithLevel(zerolog.FatalLevel).Msg("The config claims the homeserver is hungryserv, but the /versions response didn't confirm it")
		return ExitError{18}
	} else if br.Config.Backfill.Queue.AnyEnabled() && !br.SpecVersions.Supports(mautrix.BeeperFeatureBatchSending) {
		br.Log.WithLevel(zerolog.FatalLevel).Msg("Backfill queue is enabled in the config, but the homeserver doesn't support it")
		return ExitError{18}
	} else if !br.SpecVersions.ContainsGreaterOrEqual(MinSpecVersion) {
		br.Log.WithLevel(unsupportedServerLogLevel).
			Stringer("server_supports", br.SpecVersions.GetLatest()).
			Stringer("bridge_requires", MinSpecVersion).
			Msg("The homeserver is outdated (supported spec versions are below minimum required by bridge)")
		if !br.IgnoreUnsupportedServer {
			return ExitError{18}
		}
	}

	resp, err := br.Bot.Whoami(ctx)
	if err != nil {
		br.logInitialRequestError(err, "/whoami request failed with unknown error")
		return fmt.Errorf("%w: /whoami request failed with unknown error: %w", ExitError{16}, err)
	} else if resp.UserID != br.Bot.UserID {
		br.Log.WithLevel(zerolog.FatalLevel).
			Stringer("got_user_id", resp.UserID).
			Stringer("expected_user_id", br.Bot.UserID).
			Msg("Unexpected user ID in whoami call")
		return ExitError{17}
	}

	if br.Websocket {
		br.Log.Debug().Msg("Websocket mode: no need to check status of homeserver -> bridge connection")
	} else if !br.SpecVersions.Supports(mautrix.FeatureAppservicePing) {
		br.Log.Debug().Msg("Homeserver does not support checking status of homeserver -> bridge connection")
	} else if !br.Bot.EnsureAppserviceConnection(ctx) {
		return ExitError{13}
	}
	return nil
}

func (br *Connector) fetchCapabilities(ctx context.Context) *mautrix.Capabilities {
	br.specCapsLock.Lock()
	defer br.specCapsLock.Unlock()
	if br.SpecCaps != nil {
		return br.SpecCaps
	}
	caps, err := br.Bot.Capabilities(ctx)
	if err != nil {
		br.Log.Err(err).Msg("Failed to fetch capabilities from homeserver")
		return nil
	}
	br.SpecCaps = caps.Capabilities
	return caps.Capabilities
}

func (br *Connector) fetchMediaConfig(ctx context.Context) {
	cfg, err := br.Bot.GetMediaConfig(ctx)
	if err != nil {
		br.Log.Warn().Err(err).Msg("Failed to fetch media config")
	} else {
		if cfg.UploadSize == 0 {
			cfg.UploadSize = 50 * 1024 * 1024
		}
		br.MediaConfig = *cfg
		mfsn, ok := br.Bridge.Network.(bridgev2.MaxFileSizeingNetwork)
		if ok {
			mfsn.SetMaxFileSize(br.MediaConfig.UploadSize)
		}
		br.uploadSema = semaphore.NewWeighted(br.MediaConfig.UploadSize + 1)
	}
}

func (br *Connector) UpdateBotProfile(ctx context.Context) {
	br.Log.Debug().Msg("Updating bot profile")
	botConfig := &br.Config.AppService.Bot

	var err error
	var mxc id.ContentURI
	if botConfig.Avatar == "remove" {
		err = br.Bot.SetAvatarURL(ctx, mxc)
	} else if !botConfig.ParsedAvatar.IsEmpty() {
		err = br.Bot.SetAvatarURL(ctx, botConfig.ParsedAvatar)
	}
	if err != nil {
		br.Log.Warn().Err(err).Msg("Failed to update bot avatar")
	}

	if botConfig.Displayname == "remove" {
		err = br.Bot.SetDisplayName(ctx, "")
	} else if len(botConfig.Displayname) > 0 {
		err = br.Bot.SetDisplayName(ctx, botConfig.Displayname)
	}
	if err != nil {
		br.Log.Warn().Err(err).Msg("Failed to update bot displayname")
	}

	if br.SpecVersions.Supports(mautrix.BeeperFeatureArbitraryProfileMeta) {
		br.Log.Debug().Msg("Setting contact info on the appservice bot")
		netName := br.Bridge.Network.GetName()
		err = br.Bot.BeeperUpdateProfile(ctx, event.BeeperProfileExtra{
			Service:     netName.BeeperBridgeType,
			Network:     netName.NetworkID,
			IsBridgeBot: true,
		})
		if err != nil {
			br.Log.Warn().Err(err).Msg("Failed to update bot contact info")
		}
	}
}

func (br *Connector) GhostIntent(userID networkid.UserID) bridgev2.MatrixAPI {
	return br.newASIntent(br.FormatGhostMXID(userID), br.AS.Intent)
}

func (br *Connector) SendBridgeStatus(ctx context.Context, state *status.BridgeState) error {
	state.Version = br.BridgeStateVersion
	if br.Websocket {
		br.hasSentAnyStates = true
		return br.AS.SendWebsocket(ctx, &appservice.WebsocketRequest{
			Command: "bridge_status",
			Data:    state,
		})
	} else if br.Config.Homeserver.StatusEndpoint != "" {
		// Connecting states aren't really relevant unless the bridge runs somewhere with an unreliable network
		if state.StateEvent == status.StateConnecting {
			return nil
		}
		return state.SendHTTP(ctx, br.AS.HTTPClient, br.Config.Homeserver.StatusEndpoint, br.Config.AppService.ASToken)
	} else {
		return nil
	}
}

type messageStatusRequest struct {
	ctx context.Context
	ms  *bridgev2.MessageStatus
	evt *bridgev2.MessageStatusEventInfo
}

func (br *Connector) SendMessageStatus(ctx context.Context, ms *bridgev2.MessageStatus, evt *bridgev2.MessageStatusEventInfo) {
	if evt.EventType.IsEphemeral() || evt.SourceEventID == "" {
		return
	}
	br.messageStatusQueuesLock.Lock()
	queue, running := br.messageStatusQueues[evt.SourceEventID]
	if !running {
		queue = exsync.NewQueue[messageStatusRequest]()
		br.messageStatusQueues[evt.SourceEventID] = queue
	}
	queue.Push(messageStatusRequest{ctx: ctx, ms: ms, evt: evt})
	br.messageStatusQueuesLock.Unlock()
	if !running {
		go br.sendQueuedMessageStatuses(evt.SourceEventID, queue)
	}
}

func (br *Connector) sendQueuedMessageStatuses(eventID id.EventID, queue *exsync.Queue[messageStatusRequest]) {
	for {
		req, ok := queue.Pop()
		if !ok {
			br.messageStatusQueuesLock.Lock()
			if queue.Len() > 0 {
				br.messageStatusQueuesLock.Unlock()
				continue
			}
			delete(br.messageStatusQueues, eventID)
			br.messageStatusQueuesLock.Unlock()
			return
		}
		br.internalSendMessageStatus(req.ctx, req.ms, req.evt, "")
	}
}

func (br *Connector) internalSendMessageStatus(ctx context.Context, ms *bridgev2.MessageStatus, evt *bridgev2.MessageStatusEventInfo, editEvent id.EventID) id.EventID {
	if evt.EventType.IsEphemeral() || evt.SourceEventID == "" {
		return ""
	}
	log := zerolog.Ctx(ctx)

	if !evt.IsSourceEventDoublePuppeted {
		err := br.SendMessageCheckpoints(ctx, []*status.MessageCheckpoint{ms.ToCheckpoint(evt)})
		if err != nil {
			log.Err(err).Msg("Failed to send message checkpoint")
		}
	}

	if !ms.DisableMSS && br.Config.Matrix.MessageStatusEvents {
		mssEvt := ms.ToMSSEvent(evt)
		_, err := br.Bot.SendMessageEvent(ctx, evt.RoomID, event.BeeperMessageStatus, mssEvt)
		if err != nil {
			log.Err(err).
				Stringer("room_id", evt.RoomID).
				Stringer("event_id", evt.SourceEventID).
				Any("mss_content", mssEvt).
				Msg("Failed to send MSS event")
		}
	}
	if ms.SendNotice && br.Config.Matrix.MessageErrorNotices && evt.MessageType != event.MsgNotice &&
		(ms.Status == event.MessageStatusFail || ms.Status == event.MessageStatusRetriable || ms.Step == status.MsgStepDecrypted) {
		content := ms.ToNoticeEvent(evt)
		if editEvent != "" {
			content.SetEdit(editEvent)
		}
		resp, err := br.Bot.SendMessageEvent(ctx, evt.RoomID, event.EventMessage, content)
		if err != nil {
			log.Err(err).
				Stringer("room_id", evt.RoomID).
				Stringer("event_id", evt.SourceEventID).
				Str("notice_message", content.Body).
				Msg("Failed to send notice event")
		} else {
			return resp.EventID
		}
	}
	if ms.Status == event.MessageStatusSuccess && br.Config.Matrix.DeliveryReceipts {
		err := br.Bot.SendReceipt(ctx, evt.RoomID, evt.SourceEventID, event.ReceiptTypeRead, nil)
		if err != nil {
			log.Err(err).
				Stringer("room_id", evt.RoomID).
				Stringer("event_id", evt.SourceEventID).
				Msg("Failed to send Matrix delivery receipt")
		}
	}
	return ""
}

func (br *Connector) SendMessageCheckpoints(ctx context.Context, checkpoints []*status.MessageCheckpoint) error {
	checkpointsJSON := status.CheckpointsJSON{Checkpoints: checkpoints}

	if br.Websocket {
		return br.AS.SendWebsocket(ctx, &appservice.WebsocketRequest{
			Command: "message_checkpoint",
			Data:    checkpointsJSON,
		})
	}

	endpoint := br.Config.Homeserver.MessageSendCheckpointEndpoint
	if endpoint == "" {
		return nil
	}

	return checkpointsJSON.SendHTTP(ctx, br.AS.HTTPClient, endpoint, br.AS.Registration.AppToken)
}

func (br *Connector) ParseGhostMXID(userID id.UserID) (networkid.UserID, bool) {
	match := br.userIDRegex.FindStringSubmatch(string(userID))
	if match == nil || userID == br.Bot.UserID {
		return "", false
	}
	decoded, err := id.DecodeUserLocalpart(match[1])
	if err != nil {
		return "", false
	}
	return networkid.UserID(decoded), true
}

func (br *Connector) FormatGhostMXID(userID networkid.UserID) id.UserID {
	localpart := br.Config.AppService.FormatUsername(id.EncodeUserLocalpart(string(userID)))
	return id.NewUserID(localpart, br.Config.Homeserver.Domain)
}

func (br *Connector) NewUserIntent(ctx context.Context, userID id.UserID, accessToken string) (bridgev2.MatrixAPI, string, error) {
	intent, newToken, err := br.DoublePuppet.Setup(ctx, userID, accessToken)
	if err != nil {
		if errors.Is(err, ErrNoAccessToken) {
			err = nil
		}
		return nil, accessToken, err
	}
	br.doublePuppetIntents.Set(userID, intent)
	return br.newASIntent(userID, br.getDoublePuppetIntent), newToken, nil
}

func (br *Connector) getDoublePuppetIntent(userID id.UserID) *appservice.IntentAPI {
	intent, _ := br.doublePuppetIntents.Get(userID)
	return intent
}

func (br *Connector) BotIntent() bridgev2.MatrixAPI {
	return br.newASIntent(br.Bot.UserID, br.getBotIntent)
}

func (br *Connector) getBotIntent(userID id.UserID) *appservice.IntentAPI {
	if userID != br.Bot.UserID {
		panic("getBotIntent called with non-bot user ID")
	}
	return br.Bot
}

func (br *Connector) GetPowerLevels(ctx context.Context, roomID id.RoomID) (*event.PowerLevelsEventContent, error) {
	return br.Bot.PowerLevels(ctx, roomID)
}

func (br *Connector) GetStateEvent(ctx context.Context, roomID id.RoomID, eventType event.Type, stateKey string) (*event.Event, error) {
	if stateKey == "" {
		switch eventType {
		case event.StateCreate:
			createEvt, err := br.Bot.StateStore.GetCreate(ctx, roomID)
			if err != nil || createEvt != nil {
				return createEvt, err
			}
		case event.StateJoinRules:
			joinRulesContent, err := br.Bot.StateStore.GetJoinRules(ctx, roomID)
			if err != nil {
				return nil, err
			} else if joinRulesContent != nil {
				return &event.Event{
					Type:     event.StateJoinRules,
					RoomID:   roomID,
					StateKey: new(""),
					Content:  event.Content{Parsed: joinRulesContent},
				}, nil
			}
		}
	}
	return br.Bot.FullStateEvent(ctx, roomID, eventType, stateKey)
}

func (br *Connector) GetMembers(ctx context.Context, roomID id.RoomID) (map[id.UserID]*event.MemberEventContent, error) {
	fetched, err := br.Bot.StateStore.HasFetchedMembers(ctx, roomID)
	if err != nil {
		return nil, err
	} else if fetched {
		return br.Bot.StateStore.GetAllMembers(ctx, roomID)
	}
	members, err := br.Bot.Members(ctx, roomID)
	if err != nil {
		return nil, err
	}
	output := make(map[id.UserID]*event.MemberEventContent, len(members.Chunk))
	for _, evt := range members.Chunk {
		output[id.UserID(evt.GetStateKey())] = evt.Content.AsMember()
	}
	return output, nil
}

func (br *Connector) GetMemberInfo(ctx context.Context, roomID id.RoomID, userID id.UserID) (*event.MemberEventContent, error) {
	// TODO fetch from network sometimes?
	return br.AS.StateStore.GetMember(ctx, roomID, userID)
}

func (br *Connector) IsConfusableName(ctx context.Context, roomID id.RoomID, userID id.UserID, name string) ([]id.UserID, error) {
	return br.AS.StateStore.IsConfusableName(ctx, roomID, userID, name)
}

func (br *Connector) GetUniqueBridgeID() string {
	return fmt.Sprintf("%s/%s", br.Config.Homeserver.Domain, br.Config.AppService.ID)
}

func (br *Connector) isEncrypted(ctx context.Context, roomID id.RoomID) (bool, error) {
	if br.Config.Encryption.Require {
		return true, nil
	}
	return br.StateStore.IsEncrypted(ctx, roomID)
}

func (br *Connector) GetEventSizeLimit(ctx context.Context, roomID id.RoomID) int {
	// The federation event size limit is 64 KiB. Allow around 1kb of overhead for federation stuff,
	// plus 33% for base64 of encrypted messages.
	if encrypted, err := br.isEncrypted(ctx, roomID); encrypted || err != nil {
		return 48000
	}
	return 64000
}

func (br *Connector) addForwardedFallback(ctx context.Context, roomID id.RoomID, content *event.Content) {
	msgContent, ok := content.Parsed.(*event.MessageEventContent)
	if !ok || msgContent.MSC4553Forwarded == nil || msgContent.MSC4553Forwarded.Content != nil {
		return
	}
	full := *msgContent
	fwd := *msgContent.MSC4553Forwarded
	full.MSC4553Forwarded = &fwd
	full.AddForwardedFallback()
	data, err := json.Marshal(&event.Content{Parsed: &full, Raw: content.Raw})
	if err == nil && len(data) <= br.GetEventSizeLimit(ctx, roomID) {
		*msgContent = full
	} else {
		msgContent.AddMinimalForwardedFallback()
	}
}

func (br *Connector) BatchSend(ctx context.Context, roomID id.RoomID, req *mautrix.ReqBeeperBatchSend, extras []*bridgev2.MatrixSendExtra) (*mautrix.RespBeeperBatchSend, error) {
	for _, evt := range req.Events {
		if evt.Type == event.EventMessage || evt.Type == event.EventSticker {
			br.addForwardedFallback(ctx, roomID, &evt.Content)
		}
	}
	if encrypted, err := br.isEncrypted(ctx, roomID); err != nil {
		return nil, fmt.Errorf("failed to check if room is encrypted: %w", err)
	} else if encrypted {
		for _, evt := range req.Events {
			intent, _ := br.doublePuppetIntents.Get(evt.Sender)
			if intent != nil {
				intent.AddDoublePuppetValueWithTS(&evt.Content, evt.Timestamp)
			}
			if evt.Type != event.EventEncrypted && evt.Type != event.EventReaction {
				err = br.Crypto.Encrypt(ctx, roomID, evt.Type, &evt.Content)
				if err != nil {
					return nil, err
				}
				evt.Type = event.EventEncrypted
				if intent != nil {
					intent.AddDoublePuppetValueWithTS(&evt.Content, evt.Timestamp)
				}
			}
		}
	}
	return br.Bot.BeeperBatchSend(ctx, roomID, req)
}

func (br *Connector) GenerateDeterministicEventID(roomID id.RoomID, _ networkid.PortalKey, messageID networkid.MessageID, partID networkid.PartID) id.EventID {
	data := make([]byte, 0, len(roomID)+1+len(messageID)+1+len(partID))
	data = append(data, roomID...)
	data = append(data, 0)
	data = append(data, messageID...)
	data = append(data, 0)
	data = append(data, partID...)

	hash := sha256.Sum256(data)
	hashB64Len := base64.RawURLEncoding.EncodedLen(len(hash))

	eventID := make([]byte, 1+hashB64Len+1+len(br.deterministicEventIDServer))
	eventID[0] = '$'
	base64.RawURLEncoding.Encode(eventID[1:1+hashB64Len], hash[:])
	eventID[1+hashB64Len] = ':'
	copy(eventID[1+hashB64Len+1:], br.deterministicEventIDServer)

	return id.EventID(exbytes.UnsafeString(eventID))
}

func (br *Connector) GenerateDeterministicRoomID(key networkid.PortalKey) id.RoomID {
	return id.RoomID(fmt.Sprintf("!%s.%s:%s", key.ID, key.Receiver, br.ServerName()))
}

func (br *Connector) GenerateReactionEventID(roomID id.RoomID, targetMessage *database.Message, sender networkid.UserID, emojiID networkid.EmojiID) id.EventID {
	// We don't care about determinism for reactions
	return id.EventID(fmt.Sprintf("$%s:%s", base64.RawURLEncoding.EncodeToString(random.Bytes(32)), br.deterministicEventIDServer))
}

func (br *Connector) ServerName() string {
	return br.Config.Homeserver.Domain
}

func (br *Connector) HandleNewlyBridgedRoom(ctx context.Context, roomID id.RoomID) error {
	_, err := br.Bot.Members(ctx, roomID)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to fetch members in newly bridged room")
	}
	if !br.Config.Encryption.Default {
		return nil
	}
	_, err = br.Bot.SendStateEvent(ctx, roomID, event.StateEncryption, "", &event.Content{
		Parsed: br.getDefaultEncryptionEvent(),
	})
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to enable encryption in newly bridged room")
		return fmt.Errorf("failed to enable encryption")
	}
	return nil
}

func (br *Connector) GetURLPreview(ctx context.Context, url string) (*event.LinkPreview, error) {
	return br.Bot.GetURLPreview(ctx, url, false)
}
