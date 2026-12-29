// Copyright (c) 2024 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package bridgev2

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
	"unsafe"

	"github.com/rs/zerolog"
	"go.mau.fi/util/exerrors"
	"go.mau.fi/util/exfmt"
	"go.mau.fi/util/exmaps"
	"go.mau.fi/util/exslices"
	"go.mau.fi/util/exsync"
	"go.mau.fi/util/ptr"
	"go.mau.fi/util/variationselector"
	"golang.org/x/exp/maps"
	"golang.org/x/exp/slices"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/bridgev2/database"
	"maunium.net/go/mautrix/bridgev2/networkid"
	"maunium.net/go/mautrix/bridgev2/status"
	"maunium.net/go/mautrix/crypto/canonicaljson"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
)

type portalMatrixEvent struct {
	evt    *event.Event
	sender *User
}

type portalRemoteEvent struct {
	evt     RemoteEvent
	source  *UserLogin
	evtType RemoteEventType
}

type portalCreateEvent struct {
	ctx    context.Context
	source *UserLogin
	info   *ChatInfo
	cb     func(error)
}

func (pme *portalMatrixEvent) isPortalEvent() {}
func (pre *portalRemoteEvent) isPortalEvent() {}
func (pre *portalCreateEvent) isPortalEvent() {}

type portalEvent interface {
	isPortalEvent()
}

type outgoingMessage struct {
	db        *database.Message
	evt       *event.Event
	ignore    bool
	handle    func(RemoteMessage, *database.Message) (bool, error)
	ackedAt   time.Time
	timeouted bool

	disappearSetting database.DisappearingSetting
}

type Portal struct {
	*database.Portal
	Bridge *Bridge
	Log    zerolog.Logger
	Parent *Portal
	Relay  *UserLogin

	currentlyTyping       []id.UserID
	currentlyTypingLogins map[id.UserID]*UserLogin
	currentlyTypingLock   sync.Mutex
	currentlyTypingGhosts *exsync.Set[id.UserID]
	typingUpdaterRunning  bool
	lastMatrixTyping      time.Time

	outgoingMessages           map[networkid.TransactionID]*outgoingMessage
	outgoingMessagesLock       sync.Mutex
	outgoingTimeoutLoopRunning bool

	roomCreateLock   sync.Mutex
	cancelRoomCreate atomic.Pointer[context.CancelFunc]
	backgroundCtx    context.Context
	cancelBackground context.CancelFunc
	deleted          <-chan struct{}
	RoomCreated      *exsync.Event

	functionalMembersLock  sync.Mutex
	functionalMembersCache *event.ElementFunctionalMembersContent

	events         chan portalEvent
	eventsSendLock sync.RWMutex

	eventsLock       sync.Mutex
	eventIdx         int
	eventLoopRunning bool

	channelFullLogged atomic.Int64

	backfillLock             sync.Mutex
	forwardBackfillLock      sync.Mutex
	nextBackfillDoneCallback func(error)
}

var PanicOnStuckEvent = false
var EventHandlingTimeoutTicks = 10

func (br *Bridge) loadPortal(ctx context.Context, dbPortal *database.Portal, queryErr error, key *networkid.PortalKey) (*Portal, error) {
	if queryErr != nil {
		return nil, fmt.Errorf("failed to query db: %w", queryErr)
	}
	if dbPortal == nil {
		if key == nil {
			return nil, nil
		}
		dbPortal = &database.Portal{
			BridgeID:  br.ID,
			PortalKey: *key,
		}
		err := br.DB.Portal.Insert(ctx, dbPortal)
		if err != nil {
			return nil, fmt.Errorf("failed to insert new portal: %w", err)
		}
	}
	portal := &Portal{
		Portal: dbPortal,
		Bridge: br,

		currentlyTypingLogins: make(map[id.UserID]*UserLogin),
		currentlyTypingGhosts: exsync.NewSet[id.UserID](),
		outgoingMessages:      make(map[networkid.TransactionID]*outgoingMessage),

		RoomCreated: exsync.NewEvent(),
	}
	portal.backgroundCtx, portal.cancelBackground = context.WithCancel(br.BackgroundCtx)
	portal.deleted = portal.backgroundCtx.Done()
	if portal.MXID != "" {
		portal.RoomCreated.Set()
	}
	// Putting the portal in the cache before it's fully initialized is mildly dangerous,
	// but loading the relay user login may depend on it.
	br.portalsByKey[portal.PortalKey] = portal
	if portal.MXID != "" {
		br.portalsByMXID[portal.MXID] = portal
	}
	var err error
	if portal.ParentKey.ID != "" {
		portal.Parent, err = br.UnlockedGetPortalByKey(ctx, portal.ParentKey, false)
		if err != nil {
			delete(br.portalsByKey, portal.PortalKey)
			if portal.MXID != "" {
				delete(br.portalsByMXID, portal.MXID)
			}
			return nil, fmt.Errorf("failed to load parent portal (%s): %w", portal.ParentKey, err)
		}
	}
	if portal.RelayLoginID != "" && br.Config.Relay.Enabled {
		portal.Relay, err = br.unlockedGetExistingUserLoginByID(ctx, portal.RelayLoginID)
		if err != nil {
			delete(br.portalsByKey, portal.PortalKey)
			if portal.MXID != "" {
				delete(br.portalsByMXID, portal.MXID)
			}
			return nil, fmt.Errorf("failed to load relay login (%s): %w", portal.RelayLoginID, err)
		}
	}
	portal.updateLogger()
	if br.Config.PortalEventBuffer != 0 {
		portal.events = make(chan portalEvent, br.Config.PortalEventBuffer)
	}
	return portal, nil
}

func (portal *Portal) updateLogger() {
	logWith := portal.Bridge.Log.With().
		Str("portal_id", string(portal.ID)).
		Str("portal_receiver", string(portal.Receiver)).
		Str("portal_pointer", strconv.FormatUint(uint64(uintptr(unsafe.Pointer(portal))), 16))
	if portal.MXID != "" {
		logWith = logWith.Stringer("portal_mxid", portal.MXID)
	}
	portal.Log = logWith.Logger()
}

func (br *Bridge) loadManyPortals(ctx context.Context, portals []*database.Portal) ([]*Portal, error) {
	output := make([]*Portal, 0, len(portals))
	for _, dbPortal := range portals {
		if cached, ok := br.portalsByKey[dbPortal.PortalKey]; ok {
			output = append(output, cached)
		} else {
			loaded, err := br.loadPortal(ctx, dbPortal, nil, nil)
			if err != nil {
				return nil, err
			} else if loaded != nil {
				output = append(output, loaded)
			}
		}
	}
	return output, nil
}

func (br *Bridge) loadPortalWithCacheCheck(ctx context.Context, dbPortal *database.Portal) (*Portal, error) {
	if dbPortal == nil {
		return nil, nil
	} else if cached, ok := br.portalsByKey[dbPortal.PortalKey]; ok {
		return cached, nil
	} else {
		return br.loadPortal(ctx, dbPortal, nil, nil)
	}
}

func (br *Bridge) UnlockedGetPortalByKey(ctx context.Context, key networkid.PortalKey, onlyIfExists bool) (*Portal, error) {
	if br.Config.SplitPortals && key.Receiver == "" {
		return nil, fmt.Errorf("receiver must always be set when split portals is enabled")
	}
	cached, ok := br.portalsByKey[key]
	if ok {
		return cached, nil
	}
	keyPtr := &key
	if onlyIfExists {
		keyPtr = nil
	}
	db, err := br.DB.Portal.GetByKey(ctx, key)
	return br.loadPortal(ctx, db, err, keyPtr)
}

func (br *Bridge) FindPortalReceiver(ctx context.Context, id networkid.PortalID, maybeReceiver networkid.UserLoginID) (networkid.PortalKey, error) {
	key := br.FindCachedPortalReceiver(id, maybeReceiver)
	if !key.IsEmpty() {
		return key, nil
	}
	key, err := br.DB.Portal.FindReceiver(ctx, id, maybeReceiver)
	if err != nil {
		return networkid.PortalKey{}, err
	}
	return key, nil
}

func (br *Bridge) FindCachedPortalReceiver(id networkid.PortalID, maybeReceiver networkid.UserLoginID) networkid.PortalKey {
	if br.Config.SplitPortals {
		return networkid.PortalKey{ID: id, Receiver: maybeReceiver}
	}
	br.cacheLock.Lock()
	defer br.cacheLock.Unlock()
	portal, ok := br.portalsByKey[networkid.PortalKey{
		ID:       id,
		Receiver: maybeReceiver,
	}]
	if ok {
		return portal.PortalKey
	}
	portal, ok = br.portalsByKey[networkid.PortalKey{ID: id}]
	if ok {
		return portal.PortalKey
	}
	return networkid.PortalKey{}
}

func (br *Bridge) GetPortalByMXID(ctx context.Context, mxid id.RoomID) (*Portal, error) {
	br.cacheLock.Lock()
	defer br.cacheLock.Unlock()
	cached, ok := br.portalsByMXID[mxid]
	if ok {
		return cached, nil
	}
	db, err := br.DB.Portal.GetByMXID(ctx, mxid)
	return br.loadPortal(ctx, db, err, nil)
}

func (br *Bridge) GetAllPortalsWithMXID(ctx context.Context) ([]*Portal, error) {
	br.cacheLock.Lock()
	defer br.cacheLock.Unlock()
	rows, err := br.DB.Portal.GetAllWithMXID(ctx)
	if err != nil {
		return nil, err
	}
	return br.loadManyPortals(ctx, rows)
}

func (br *Bridge) GetAllPortals(ctx context.Context) ([]*Portal, error) {
	br.cacheLock.Lock()
	defer br.cacheLock.Unlock()
	rows, err := br.DB.Portal.GetAll(ctx)
	if err != nil {
		return nil, err
	}
	return br.loadManyPortals(ctx, rows)
}

func (br *Bridge) GetDMPortalsWith(ctx context.Context, otherUserID networkid.UserID) ([]*Portal, error) {
	br.cacheLock.Lock()
	defer br.cacheLock.Unlock()
	rows, err := br.DB.Portal.GetAllDMsWith(ctx, otherUserID)
	if err != nil {
		return nil, err
	}
	return br.loadManyPortals(ctx, rows)
}

func (br *Bridge) GetChildPortals(ctx context.Context, parent networkid.PortalKey) ([]*Portal, error) {
	br.cacheLock.Lock()
	defer br.cacheLock.Unlock()
	rows, err := br.DB.Portal.GetChildren(ctx, parent)
	if err != nil {
		return nil, err
	}
	return br.loadManyPortals(ctx, rows)
}

func (br *Bridge) GetDMPortal(ctx context.Context, receiver networkid.UserLoginID, otherUserID networkid.UserID) (*Portal, error) {
	br.cacheLock.Lock()
	defer br.cacheLock.Unlock()
	dbPortal, err := br.DB.Portal.GetDM(ctx, receiver, otherUserID)
	if err != nil {
		return nil, err
	}
	return br.loadPortalWithCacheCheck(ctx, dbPortal)
}

func (br *Bridge) GetPortalByKey(ctx context.Context, key networkid.PortalKey) (*Portal, error) {
	br.cacheLock.Lock()
	defer br.cacheLock.Unlock()
	return br.UnlockedGetPortalByKey(ctx, key, false)
}

func (br *Bridge) GetExistingPortalByKey(ctx context.Context, key networkid.PortalKey) (*Portal, error) {
	br.cacheLock.Lock()
	defer br.cacheLock.Unlock()
	if key.Receiver == "" || br.Config.SplitPortals {
		return br.UnlockedGetPortalByKey(ctx, key, true)
	}
	cached, ok := br.portalsByKey[key]
	if ok {
		return cached, nil
	}
	cached, ok = br.portalsByKey[networkid.PortalKey{ID: key.ID}]
	if ok {
		return cached, nil
	}
	db, err := br.DB.Portal.GetByIDWithUncertainReceiver(ctx, key)
	return br.loadPortal(ctx, db, err, nil)
}

func (portal *Portal) deletedEventResult() EventHandlingResult {
	if err := portal.Bridge.BackgroundCtx.Err(); err != nil {
		return EventHandlingResultFailed.WithError(fmt.Errorf("bridge shutting down: %w", err))
	}
	return EventHandlingResultIgnored
}

func (portal *Portal) sendToEventChannel(ctx context.Context, evt portalEvent) bool {
	portal.eventsSendLock.RLock()
	defer portal.eventsSendLock.RUnlock()
	if portal.backgroundCtx.Err() != nil {
		return false
	}
	select {
	case portal.events <- evt:
		portal.startEventLoop()
		return true
	case <-portal.deleted:
		return false
	default:
		zerolog.Ctx(ctx).Warn().
			Str("portal_id", string(portal.ID)).
			Msg("Portal event channel is full, queue will block")
		for {
			select {
			case portal.events <- evt:
				portal.startEventLoop()
				return true
			case <-portal.deleted:
				return false
			case <-time.After(1 * time.Minute):
				prevLogAt := portal.channelFullLogged.Load()
				now := time.Now().Unix()
				if prevLogAt+55 < now && portal.channelFullLogged.CompareAndSwap(prevLogAt, now) {
					zerolog.Ctx(ctx).Warn().
						Str("portal_id", string(portal.ID)).
						Msg("Portal event channel is still full")
				}
			}
		}
	}
}

func (portal *Portal) queueEvent(ctx context.Context, evt portalEvent) EventHandlingResult {
	if portal.backgroundCtx.Err() != nil {
		res := portal.deletedEventResult()
		portal.finalizeDroppedEvent(evt, res)
		return res
	}
	if portal.Bridge.Config.PortalEventBuffer == 0 {
		portal.eventsLock.Lock()
		defer portal.eventsLock.Unlock()
		portal.eventIdx++
		return portal.handleSingleEventWithDelayLogging(portal.eventIdx, evt)
	} else {
		if portal.events == nil {
			panic(fmt.Errorf("queueEvent into uninitialized portal %s", portal.PortalKey))
		}
		if portal.sendToEventChannel(ctx, evt) {
			return EventHandlingResultQueued
		}
		res := portal.deletedEventResult()
		portal.finalizeDroppedEvent(evt, res)
		return res
	}
}

func (portal *Portal) startEventLoop() {
	portal.eventsLock.Lock()
	defer portal.eventsLock.Unlock()
	if !portal.eventLoopRunning {
		portal.eventLoopRunning = true
		go portal.eventLoop()
	}
}

func (portal *Portal) eventLoop() {
	for {
		if portal.backgroundCtx.Err() != nil {
			portal.drainDeletedEvents()
			return
		}
		select {
		case rawEvt, ok := <-portal.events:
			if !ok || rawEvt == nil {
				portal.eventsLock.Lock()
				portal.eventLoopRunning = false
				portal.eventsLock.Unlock()
				return
			}
			if portal.backgroundCtx.Err() != nil {
				portal.finalizeDroppedEvent(rawEvt, portal.deletedEventResult())
				portal.drainDeletedEvents()
				return
			}
			portal.eventIdx++
			if portal.Bridge.Config.AsyncEvents {
				go portal.handleSingleEventWithDelayLogging(portal.eventIdx, rawEvt)
			} else {
				portal.handleSingleEventWithDelayLogging(portal.eventIdx, rawEvt)
			}
		case <-portal.deleted:
			portal.drainDeletedEvents()
			return
		default:
			portal.eventsLock.Lock()
			if len(portal.events) == 0 {
				portal.eventLoopRunning = false
				portal.eventsLock.Unlock()
				return
			}
			portal.eventsLock.Unlock()
		}
	}
}

func blockBubblingEventError(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, mautrix.MForbidden) ||
		errors.Is(err, mautrix.MNotFound) ||
		errors.Is(err, mautrix.MBadJSON) ||
		errors.Is(err, mautrix.MInvalidParam) ||
		errors.Is(err, mautrix.MBadState)
}

func (portal *Portal) handleSingleEventWithDelayLogging(idx int, rawEvt any) (outerRes EventHandlingResult) {
	ctx := portal.getEventCtxWithLog(rawEvt, idx)
	log := zerolog.Ctx(ctx)
	doneCh := make(chan struct{})
	var backgrounded atomic.Bool
	start := time.Now()
	var handleDuration time.Duration
	// Note: this will assume success if the handler times out
	outerRes = EventHandlingResult{Queued: true, Success: true, Error: ErrHandlerBackgrounded}
	go portal.handleSingleEvent(ctx, rawEvt, func(res EventHandlingResult) {
		// If the portal was deleted, ignore errors.
		// The bridge background ctx check distinguishes bridge stops from portal deletions.
		if res.Error != nil && portal.backgroundCtx.Err() != nil && portal.Bridge.BackgroundCtx.Err() == nil {
			log.Debug().Err(res.Error).Msg("Not bubbling up error from event handler because portal is deleted")
			res = EventHandlingResultIgnored
		}
		// Sometimes the homeserver is expected to refuse events. We don't want to bubble those up,
		// because any bubbled errors will disconnect the remote client if the portal event buffer is 0.
		if !res.Ignored && blockBubblingEventError(res.Error) {
			log.Debug().Err(res.Error).Msg("Not bubbling up Matrix error from event handler")
			res = EventHandlingResultIgnored
		}
		outerRes = res
		handleDuration = time.Since(start)
		close(doneCh)
		if backgrounded.Load() {
			log.Debug().
				Time("started_at", start).
				Stringer("duration", handleDuration).
				Msg("Event that took too long finally finished handling")
		}
	})
	tick := time.NewTicker(30 * time.Second)
	_, isCreate := rawEvt.(*portalCreateEvent)
	defer tick.Stop()
	for i := 0; i < EventHandlingTimeoutTicks || isCreate; i++ {
		select {
		case <-doneCh:
			if i > 0 {
				log.Debug().
					Time("started_at", start).
					Stringer("duration", handleDuration).
					Msg("Event that took long finished handling")
			}
			return
		case <-tick.C:
			log.Warn().
				Time("started_at", start).
				Msg("Event handling is taking long")
		}
	}
	backgrounded.Store(true)
	if PanicOnStuckEvent {
		panic(fmt.Errorf("event handling started at %v is still not finished", start))
	}
	log.Warn().
		Time("started_at", start).
		Msg("Event handling is taking too long, continuing in background")
	return
}

type contextKey int

const (
	contextKeyRemoteEvent contextKey = iota
	contextKeyMatrixEvent
)

func GetMatrixEventFromContext(ctx context.Context) (evt *event.Event) {
	evt, _ = ctx.Value(contextKeyMatrixEvent).(*event.Event)
	return
}

func GetRemoteEventFromContext(ctx context.Context) (evt RemoteEvent) {
	evt, _ = ctx.Value(contextKeyRemoteEvent).(RemoteEvent)
	return
}

func (portal *Portal) getEventCtxWithLog(rawEvt any, idx int) context.Context {
	var logWith zerolog.Context
	switch evt := rawEvt.(type) {
	case *portalMatrixEvent:
		logWith = portal.Log.With().Int("event_loop_index", idx).
			Str("action", "handle matrix event").
			Stringer("event_id", evt.evt.ID).
			Str("event_type", evt.evt.Type.Type)
		if evt.evt.Type.Class != event.EphemeralEventType {
			logWith = logWith.
				Stringer("event_id", evt.evt.ID).
				Stringer("sender", evt.sender.MXID)
		}
		ctx := portal.backgroundCtx
		ctx = context.WithValue(ctx, contextKeyMatrixEvent, evt.evt)
		ctx = logWith.Logger().WithContext(ctx)
		return ctx
	case *portalRemoteEvent:
		evt.evtType = evt.evt.GetType()
		logWith = portal.Log.With().Int("event_loop_index", idx).
			Str("action", "handle remote event").
			Str("source_id", string(evt.source.ID)).
			Stringer("bridge_evt_type", evt.evtType)
		logWith = evt.evt.AddLogContext(logWith)
		if remoteSender := evt.evt.GetSender(); remoteSender.Sender != "" || remoteSender.IsFromMe {
			logWith = logWith.Object("remote_sender", remoteSender)
		}
		if remoteMsg, ok := evt.evt.(RemoteMessage); ok {
			if remoteMsgID := remoteMsg.GetID(); remoteMsgID != "" {
				logWith = logWith.Str("remote_message_id", string(remoteMsgID))
			}
		}
		if remoteMsg, ok := evt.evt.(RemoteEventWithTargetMessage); ok {
			if targetMsgID := remoteMsg.GetTargetMessage(); targetMsgID != "" {
				logWith = logWith.Str("remote_target_message_id", string(targetMsgID))
			}
		}
		if remoteMsg, ok := evt.evt.(RemoteEventWithStreamOrder); ok {
			if remoteStreamOrder := remoteMsg.GetStreamOrder(); remoteStreamOrder != 0 {
				logWith = logWith.Int64("remote_stream_order", remoteStreamOrder)
			}
		}
		if remoteMsg, ok := evt.evt.(RemoteEventWithTimestamp); ok {
			if remoteTimestamp := remoteMsg.GetTimestamp(); !remoteTimestamp.IsZero() {
				logWith = logWith.Time("remote_timestamp", remoteTimestamp)
			}
		}
		ctx := portal.backgroundCtx
		ctx = context.WithValue(ctx, contextKeyRemoteEvent, evt.evt)
		ctx = logWith.Logger().WithContext(ctx)
		if ctxMut, ok := evt.evt.(RemoteEventWithContextMutation); ok {
			ctx = ctxMut.MutateContext(ctx)
		}
		return ctx
	case *portalCreateEvent:
		return evt.ctx
	default:
		panic(fmt.Errorf("invalid type %T in getEventCtxWithLog", evt))
	}
}

func (portal *Portal) handleSingleEvent(ctx context.Context, rawEvt any, doneCallback func(res EventHandlingResult)) {
	log := zerolog.Ctx(ctx)
	var res EventHandlingResult
	var panicErr error
	defer func() {
		doneCallback(res)
	}()
	if evt, ok := rawEvt.(*portalRemoteEvent); ok {
		if _, ok := evt.evt.(RemoteEventFinalizer); ok {
			defer func() {
				finalRes := res
				if panicErr != nil {
					finalRes = EventHandlingResultFailed.WithError(panicErr)
				}
				finalizeRemoteEvent(ctx, portal, evt.evt, finalRes)
			}()
		}
	}
	defer func() {
		if v := recover(); v != nil {
			err := exerrors.RecoverToError(v)
			panicErr = err
			stack := debug.Stack()
			log.Err(err).
				Bytes(zerolog.ErrorStackFieldName, stack).
				Msg("Event handling panicked")
			switch evt := rawEvt.(type) {
			case *portalMatrixEvent:
				if evt.evt.ID != "" {
					go portal.sendErrorStatus(ctx, evt.evt, ErrPanicInEventHandler)
				}
			case *portalCreateEvent:
				evt.cb(fmt.Errorf("portal creation panicked"))
			}
			portal.Bridge.TrackAnalytics("", "Bridge Event Handler Panic", map[string]any{
				"error":        err.Error(),
				"stack":        string(stack),
				"handler_type": fmt.Sprintf("%T", rawEvt),
			})
		}
	}()
	switch evt := rawEvt.(type) {
	case *portalMatrixEvent:
		isStateRequest := evt.evt.Type == event.BeeperSendState
		if isStateRequest {
			if err := portal.unwrapBeeperSendState(ctx, evt.evt); err != nil {
				portal.sendErrorStatus(ctx, evt.evt, err)
				return
			}
		}
		res = portal.handleMatrixEvent(ctx, evt.sender, evt.evt, isStateRequest)
		if portal.backgroundCtx.Err() != nil {
			return
		}
		if res.SendMSS {
			if res.Error != nil {
				portal.sendErrorStatus(ctx, evt.evt, res.Error)
			} else {
				portal.sendSuccessStatus(ctx, evt.evt, 0, "", nil)
			}
		}
		if !isStateRequest && res.Error != nil && evt.evt.StateKey != nil {
			portal.revertRoomMeta(ctx, evt.evt)
		}
		if isStateRequest && res.Success && !res.Ignored && !res.SkipStateEcho {
			portal.sendRoomMeta(
				ctx,
				evt.sender.DoublePuppet(ctx),
				time.UnixMilli(evt.evt.Timestamp),
				evt.evt.Type,
				evt.evt.GetStateKey(),
				evt.evt.Content.Parsed,
				false,
				evt.evt.Content.Raw,
			)
		}
	case *portalRemoteEvent:
		res = portal.handleRemoteEvent(ctx, evt.source, evt.evtType, evt.evt)
	case *portalCreateEvent:
		err := portal.createMatrixRoomInLoop(evt.ctx, evt.source, evt.info, nil, false)
		res.Success = err == nil
		evt.cb(err)
	default:
		panic(fmt.Errorf("illegal type %T in eventLoop", evt))
	}
}

func (portal *Portal) unwrapBeeperSendState(ctx context.Context, evt *event.Event) error {
	if !portal.Bridge.Config.EnableSendStateRequests {
		return fmt.Errorf("send state requests are not enabled")
	}
	content, ok := evt.Content.Parsed.(*event.BeeperSendStateEventContent)
	if !ok {
		return fmt.Errorf("%w: %T", ErrUnexpectedParsedContentType, evt.Content.Parsed)
	}
	evt.Content = content.Content
	evt.StateKey = &content.StateKey
	evt.Type = event.Type{Type: content.Type, Class: event.StateEventType}
	_ = evt.Content.ParseRaw(evt.Type)
	mx, ok := portal.Bridge.Matrix.(MatrixConnectorWithArbitraryRoomState)
	if !ok {
		return fmt.Errorf("matrix connector doesn't support fetching state")
	}
	prevEvt, err := mx.GetStateEvent(ctx, portal.MXID, evt.Type, evt.GetStateKey())
	if err != nil && !errors.Is(err, mautrix.MNotFound) {
		return fmt.Errorf("failed to get prev event: %w", err)
	} else if prevEvt != nil {
		evt.Unsigned.PrevContent = &prevEvt.Content
		evt.Unsigned.PrevSender = prevEvt.Sender
	}
	return nil
}

func (portal *Portal) FindPreferredLogin(ctx context.Context, user *User, allowRelay bool) (*UserLogin, *database.UserPortal, error) {
	if portal.Receiver != "" {
		login, err := portal.Bridge.GetExistingUserLoginByID(ctx, portal.Receiver)
		if err != nil {
			return nil, nil, err
		}
		if login == nil {
			return nil, nil, fmt.Errorf("%w (receiver login is nil)", ErrNotLoggedIn)
		} else if !login.Client.IsLoggedIn() {
			return login, nil, fmt.Errorf("%w (receiver login is not logged in)", ErrNotLoggedIn)
		} else if login.UserMXID != user.MXID {
			if allowRelay && portal.Relay != nil {
				return nil, nil, nil
			}
			return login, nil, fmt.Errorf("%w (relay not set and receiver login is owned by %s, not %s)", ErrNotLoggedIn, login.UserMXID, user.MXID)
		}
		up, err := portal.Bridge.DB.UserPortal.Get(ctx, login.UserLogin, portal.PortalKey)
		return login, up, err
	}
	logins, err := portal.Bridge.DB.UserPortal.GetAllForUserInPortal(ctx, user.MXID, portal.PortalKey)
	if err != nil {
		return nil, nil, err
	}
	portal.Bridge.cacheLock.Lock()
	defer portal.Bridge.cacheLock.Unlock()
	for _, up := range logins {
		login, ok := user.logins[up.LoginID]
		if ok && login.Client != nil && login.Client.IsLoggedIn() {
			return login, up, nil
		}
	}
	if !allowRelay {
		if len(logins) > 0 {
			return nil, nil, fmt.Errorf("%w (no logins found that are in portal)", ErrNotLoggedIn)
		} else if portal.Relay != nil {
			return nil, nil, fmt.Errorf("%w (relay not allowed for this event)", ErrNotLoggedIn)
		}
		return nil, nil, ErrNotLoggedIn
	}
	// Portal has relay, use it
	if portal.Relay != nil {
		return nil, nil, nil
	}
	var firstLogin *UserLogin
	for _, login := range user.logins {
		firstLogin = login
		break
	}
	if firstLogin != nil && firstLogin.Client.IsLoggedIn() {
		zerolog.Ctx(ctx).Warn().
			Str("chosen_login_id", string(firstLogin.ID)).
			Msg("No usable user portal rows found, returning random login")
		return firstLogin, nil, nil
	} else {
		return firstLogin, nil, fmt.Errorf("%w (no usable logins found)", ErrNotLoggedIn)
	}
}

func (portal *Portal) waitForReceiverLogin(ctx context.Context, login *UserLogin) bool {
	wait := portal.Bridge.Config.SendReconnectWait
	if wait <= 0 || login == nil || login.Client == nil {
		return false
	}
	switch login.BridgeState.GetPrev().StateEvent {
	case status.StateBadCredentials, status.StateLoggedOut, status.StateUnconfigured:
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		if login.Client.IsLoggedIn() {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-ticker.C:
		}
	}
}

func (portal *Portal) sendSuccessStatus(ctx context.Context, evt *event.Event, streamOrder int64, newEventID id.EventID, disappear *database.DisappearingSetting) {
	info := StatusEventInfoFromEvent(evt)
	info.StreamOrder = streamOrder
	if newEventID != evt.ID {
		info.NewEventID = newEventID
	}
	ms := &MessageStatus{Status: event.MessageStatusSuccess}
	if disappear != nil {
		ms.DisappearingTimer = disappear.ToEventContent()
	}
	portal.Bridge.Matrix.SendMessageStatus(ctx, ms, info)
}

func (portal *Portal) sendErrorStatus(ctx context.Context, evt *event.Event, err error) {
	status := WrapErrorInStatus(err)
	if status.Status == "" {
		status.Status = event.MessageStatusRetriable
	}
	if status.ErrorReason == "" {
		status.ErrorReason = event.MessageStatusGenericError
	}
	if status.InternalError == nil {
		status.InternalError = err
	}
	portal.Bridge.Matrix.SendMessageStatus(ctx, &status, StatusEventInfoFromEvent(evt))
}

func (portal *Portal) checkConfusableName(ctx context.Context, userID id.UserID, name string) bool {
	conn, ok := portal.Bridge.Matrix.(MatrixConnectorWithNameDisambiguation)
	if !ok {
		return false
	}
	confusableWith, err := conn.IsConfusableName(ctx, portal.MXID, userID, name)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to check if name is confusable")
		return true
	}
	for _, confusable := range confusableWith {
		// Don't disambiguate names that only conflict with ghosts of this bridge
		if !portal.Bridge.IsGhostMXID(confusable) {
			return true
		}
	}
	return false
}

var fakePerMessageProfileEventType = event.Type{Class: event.StateEventType, Type: "m.per_message_profile"}

func (portal *Portal) handleMatrixEvent(ctx context.Context, sender *User, evt *event.Event, isStateRequest bool) EventHandlingResult {
	log := zerolog.Ctx(ctx)
	if evt.Mautrix.EventSource&event.SourceEphemeral != 0 {
		switch evt.Type {
		case event.EphemeralEventReceipt:
			return portal.handleMatrixReceipts(ctx, evt)
		case event.EphemeralEventTyping:
			return portal.handleMatrixTyping(ctx, evt)
		default:
			return EventHandlingResultIgnored
		}
	}
	if evt.Type == event.StateTombstone && !isStateRequest {
		// Tombstones aren't bridged so they don't need a login
		return portal.handleMatrixTombstone(ctx, evt)
	}
	login, userPortal, err := portal.FindPreferredLogin(ctx, sender, true)
	if errors.Is(err, ErrNotLoggedIn) && portal.waitForReceiverLogin(ctx, login) {
		log.Debug().Msg("Receiver login reconnected while waiting, retrying event")
		login, userPortal, err = portal.FindPreferredLogin(ctx, sender, true)
	}
	if err != nil {
		log.Err(err).Msg("Failed to get user login to handle Matrix event")
		if errors.Is(err, ErrNotLoggedIn) {
			shouldSendNotice := evt.Type == event.EventMessage && evt.Content.AsMessage().MsgType != event.MsgNotice
			msg := fmt.Sprintf("You're %s", err)
			if login != nil && login.UserMXID == sender.MXID {
				if prevState := login.BridgeState.GetPrev(); prevState.StateEvent == status.StateBadCredentials && prevState.Message != "" {
					msg = prevState.Message
				}
			}
			return EventHandlingResultFailed.WithMSSError(WrapErrorInStatus(err).
				WithMessage(msg).
				WithIsCertain(true).
				WithSendNotice(shouldSendNotice))
		} else {
			return EventHandlingResultFailed.WithMSSError(
				WrapErrorInStatus(err).WithMessage("Failed to get login to handle event").WithIsCertain(true).WithSendNotice(true),
			)
		}
	}
	var origSender *OrigSender
	if login == nil {
		if isStateRequest {
			return EventHandlingResultFailed.WithMSSError(ErrCantRelayStateRequest)
		} else if evt.Type.IsAccountData() {
			return EventHandlingResultFailed.WithMSSError(ErrCantRelayAccountData)
		}
		login = portal.Relay
		origSender = &OrigSender{
			User:          sender,
			UserID:        sender.MXID,
			Distinguisher: portal.Bridge.Config.Relay.GetUserDistinguisher(sender.MXID),
		}
		log.UpdateContext(func(c zerolog.Context) zerolog.Context {
			return c.Bool("is_relay", true)
		})

		memberInfo, err := portal.Bridge.Matrix.GetMemberInfo(ctx, portal.MXID, sender.MXID)
		if err != nil {
			log.Warn().Err(err).Msg("Failed to get member info for user being relayed")
		} else if memberInfo != nil {
			origSender.MemberEventContent = *memberInfo
			if memberInfo.Displayname == "" {
				origSender.DisambiguatedName = sender.MXID.String()
			} else if origSender.RequiresDisambiguation = portal.checkConfusableName(ctx, sender.MXID, memberInfo.Displayname); origSender.RequiresDisambiguation {
				origSender.DisambiguatedName = fmt.Sprintf("%s (%s)", memberInfo.Displayname, sender.MXID)
			} else {
				origSender.DisambiguatedName = memberInfo.Displayname
			}
		} else {
			origSender.DisambiguatedName = sender.MXID.String()
		}
		msg := evt.Content.AsMessage()
		if msg != nil && msg.BeeperPerMessageProfile != nil && msg.BeeperPerMessageProfile.Displayname != "" {
			pmp := msg.BeeperPerMessageProfile
			origSender.PerMessageProfile = *pmp
			roomPLs, err := portal.Bridge.Matrix.GetPowerLevels(ctx, portal.MXID)
			if err != nil {
				log.Warn().Err(err).Msg("Failed to get power levels to check relay profile")
			}
			if roomPLs != nil &&
				roomPLs.GetUserLevel(sender.MXID) >= roomPLs.GetEventLevel(fakePerMessageProfileEventType) &&
				!portal.checkConfusableName(ctx, sender.MXID, pmp.Displayname) {
				origSender.DisambiguatedName = pmp.Displayname
				origSender.RequiresDisambiguation = false
			} else {
				origSender.DisambiguatedName = fmt.Sprintf("%s via %s", pmp.Displayname, origSender.DisambiguatedName)
			}
		}

		origSender.FormattedName = portal.Bridge.Config.Relay.FormatName(origSender)
	}
	// Copy logger because many of the handlers will use UpdateContext
	ctx = log.With().Str("login_id", string(login.ID)).Logger().WithContext(ctx)

	if origSender == nil && portal.Bridge.Network.GetCapabilities().ImplicitReadReceipts && !evt.Type.IsAccountData() && evt.Type != event.StateMember {
		rrLog := log.With().Str("subaction", "implicit read receipt").Logger()
		rrCtx := rrLog.WithContext(ctx)
		rrLog.Debug().Msg("Sending implicit read receipt for event")
		evtTS := time.UnixMilli(evt.Timestamp)
		portal.callReadReceiptHandler(rrCtx, login, nil, &MatrixReadReceipt{
			Portal:   portal,
			EventID:  evt.ID,
			Implicit: true,
			ReadUpTo: evtTS,
			Receipt:  event.ReadReceipt{Timestamp: evtTS},
		}, userPortal)
	}

	switch evt.Type {
	case event.EventMessage, event.EventSticker,
		event.EventUnstablePollStart, event.EventUnstablePollResponse,
		event.EventMSC4391BotCommandInvocation:
		return portal.handleMatrixMessage(ctx, login, origSender, evt)
	case event.EventReaction:
		if origSender != nil {
			log.Debug().Msg("Ignoring reaction event from relayed user")
			return EventHandlingResultIgnored.WithMSSError(ErrIgnoringReactionFromRelayedUser)
		}
		return portal.handleMatrixReaction(ctx, login, evt)
	case event.EventRedaction:
		return portal.handleMatrixRedaction(ctx, login, origSender, evt)
	case event.StateRoomName:
		return handleMatrixRoomMeta(portal, ctx, login, origSender, evt, isStateRequest, RoomNameHandlingNetworkAPI.HandleMatrixRoomName)
	case event.StateTopic:
		return handleMatrixRoomMeta(portal, ctx, login, origSender, evt, isStateRequest, RoomTopicHandlingNetworkAPI.HandleMatrixRoomTopic)
	case event.StateRoomAvatar:
		return handleMatrixRoomMeta(portal, ctx, login, origSender, evt, isStateRequest, RoomAvatarHandlingNetworkAPI.HandleMatrixRoomAvatar)
	case event.StateBeeperDisappearingTimer:
		return handleMatrixRoomMeta(portal, ctx, login, origSender, evt, isStateRequest, DisappearTimerChangingNetworkAPI.HandleMatrixDisappearingTimer)
	case event.StateEncryption:
		// TODO?
		return EventHandlingResultIgnored
	case event.AccountDataMarkedUnread:
		return handleMatrixAccountData(portal, ctx, login, evt, MarkedUnreadHandlingNetworkAPI.HandleMarkedUnread)
	case event.AccountDataRoomTags:
		return handleMatrixAccountData(portal, ctx, login, evt, TagHandlingNetworkAPI.HandleRoomTag)
	case event.AccountDataBeeperMute:
		return handleMatrixAccountData(portal, ctx, login, evt, MuteHandlingNetworkAPI.HandleMute)
	case event.StateMember:
		return portal.handleMatrixMembership(ctx, login, origSender, evt, isStateRequest)
	case event.StatePowerLevels:
		return portal.handleMatrixPowerLevels(ctx, login, origSender, evt, isStateRequest)
	case event.BeeperDeleteChat:
		return portal.handleMatrixDeleteChat(ctx, login, origSender, evt)
	case event.BeeperBlockUser:
		return portal.handleMatrixBlockUser(ctx, login, origSender, evt)
	case event.BeeperAcceptMessageRequest:
		return portal.handleMatrixAcceptMessageRequest(ctx, login, origSender, evt)
	default:
		if isStateRequest {
			return EventHandlingResultIgnored.WithMSSError(fmt.Errorf("%w of type %s", ErrRoomMetadataNotSupported, evt.Type))
		}
		return EventHandlingResultIgnored
	}
}

func (portal *Portal) handleMatrixReceipts(ctx context.Context, evt *event.Event) EventHandlingResult {
	content, ok := evt.Content.Parsed.(*event.ReceiptEventContent)
	if !ok {
		return EventHandlingResultFailed.WithError(fmt.Errorf("%w: %T", ErrUnexpectedParsedContentType, evt.Content.Parsed))
	}
	for evtID, receipts := range *content {
		readReceipts, ok := receipts[event.ReceiptTypeRead]
		if !ok {
			continue
		}
		for userID, receipt := range readReceipts {
			sender, err := portal.Bridge.GetUserByMXID(ctx, userID)
			if err != nil {
				zerolog.Ctx(ctx).Err(err).Msg("Failed to get user to handle read receipt")
				return EventHandlingResultFailed.WithError(err)
			}
			portal.handleMatrixReadReceipt(ctx, sender, evtID, receipt)
		}
	}
	// TODO actual status
	return EventHandlingResultSuccess
}

func (portal *Portal) handleMatrixReadReceipt(ctx context.Context, user *User, eventID id.EventID, receipt event.ReadReceipt) {
	log := zerolog.Ctx(ctx).With().
		Stringer("event_id", eventID).
		Stringer("user_id", user.MXID).
		Stringer("receipt_ts", receipt.Timestamp).
		Stringer("thread_id", receipt.ThreadID).
		Logger()
	login, userPortal, err := portal.FindPreferredLogin(ctx, user, false)
	if err != nil {
		if !errors.Is(err, ErrNotLoggedIn) {
			log.Err(err).Msg("Failed to get preferred login for user")
		}
		return
	} else if login == nil {
		return
	}
	rrClient, ok := login.Client.(ReadReceiptHandlingNetworkAPI)
	if !ok {
		return
	}
	log.UpdateContext(func(c zerolog.Context) zerolog.Context {
		return c.Str("user_login_id", string(login.ID))
	})
	evt := &MatrixReadReceipt{
		Portal:  portal,
		EventID: eventID,
		Receipt: receipt,
	}
	evt.ExactMessage, err = portal.Bridge.DB.Message.GetPartByMXID(ctx, eventID)
	if err != nil {
		log.Err(err).Msg("Failed to get exact message from database")
		evt.ReadUpTo = receipt.Timestamp
	} else if evt.ExactMessage != nil {
		log.UpdateContext(func(c zerolog.Context) zerolog.Context {
			return c.Str("exact_message_id", string(evt.ExactMessage.ID)).Time("exact_message_ts", evt.ExactMessage.Timestamp)
		})
		evt.ReadUpTo = evt.ExactMessage.Timestamp
	} else {
		evt.ReadUpTo = receipt.Timestamp
	}
	portal.callReadReceiptHandler(ctx, login, rrClient, evt, userPortal)
}

func (portal *Portal) callReadReceiptHandler(
	ctx context.Context,
	login *UserLogin,
	rrClient ReadReceiptHandlingNetworkAPI,
	evt *MatrixReadReceipt,
	userPortal *database.UserPortal,
) {
	if rrClient == nil {
		var ok bool
		rrClient, ok = login.Client.(ReadReceiptHandlingNetworkAPI)
		if !ok {
			return
		}
	}
	if userPortal != nil {
		evt.LastRead = userPortal.LastRead
	}
	err := rrClient.HandleMatrixReadReceipt(ctx, evt)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to handle read receipt")
		return
	}
	if !evt.Receipt.IsThread() {
		portal.saveLastRead(ctx, login, evt.ReadUpTo)
		portal.startDisappearingAfterRead(ctx, login, evt.ReadUpTo, evt.Receipt.Timestamp, true)
	}
}

func (portal *Portal) saveLastRead(ctx context.Context, login *UserLogin, ts time.Time) {
	err := portal.Bridge.DB.UserPortal.UpdateLastRead(ctx, login.UserLogin, portal.PortalKey, ts)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to save last read timestamp")
	}
}

func (portal *Portal) startDisappearingAfterRead(ctx context.Context, source *UserLogin, readUpTo, timestamp time.Time, fromMe bool) {
	if fromMe {
		portal.Bridge.DisappearLoop.StartAllBefore(ctx, portal.MXID, readUpTo)
	}
	if timestamp.IsZero() {
		timestamp = time.Now()
	}
	if portal.RoomType == database.RoomTypeDM && portal.OtherUserID != "" {
		portal.Bridge.DisappearLoop.StartAllBeforeFrom(ctx, portal.MXID, readUpTo, timestamp, portal.OtherUserID, fromMe)
		return
	}
	if portal.RoomType != database.RoomTypeDefault && portal.RoomType != database.RoomTypeGroupDM {
		return
	}
	api, ok := source.Client.(NetworkAPIWithUserID)
	if !ok {
		return
	}
	userID := api.GetUserID()
	if userID == "" {
		return
	}
	portal.Bridge.DisappearLoop.StartAllBeforeFrom(ctx, portal.MXID, readUpTo, timestamp, userID, !fromMe)
}

func (portal *Portal) handleMatrixTyping(ctx context.Context, evt *event.Event) EventHandlingResult {
	content, ok := evt.Content.Parsed.(*event.TypingEventContent)
	if !ok {
		return EventHandlingResultFailed.WithError(fmt.Errorf("%w: %T", ErrUnexpectedParsedContentType, evt.Content.Parsed))
	}
	portal.currentlyTypingLock.Lock()
	defer portal.currentlyTypingLock.Unlock()
	slices.Sort(content.UserIDs)
	stoppedTyping, startedTyping := exslices.SortedDiff(portal.currentlyTyping, content.UserIDs, func(a, b id.UserID) int {
		return strings.Compare(string(a), string(b))
	})
	portal.sendTypings(ctx, stoppedTyping, false)
	portal.sendTypings(ctx, startedTyping, true)
	portal.currentlyTyping = content.UserIDs
	portal.lastMatrixTyping = time.Now()
	if len(portal.currentlyTypingLogins) > 0 && !portal.typingUpdaterRunning && portal.Bridge.Network.GetCapabilities().TypingRepeatInterval > 0 {
		portal.typingUpdaterRunning = true
		go portal.periodicTypingUpdater()
	}
	// TODO actual status
	return EventHandlingResultSuccess
}

func (portal *Portal) sendTypings(ctx context.Context, userIDs []id.UserID, typing bool) {
	for _, userID := range userIDs {
		login, ok := portal.currentlyTypingLogins[userID]
		if !ok && !typing {
			continue
		} else if !ok {
			user, err := portal.Bridge.GetUserByMXID(ctx, userID)
			if err != nil {
				zerolog.Ctx(ctx).Err(err).Stringer("user_id", userID).Msg("Failed to get user to send typing event")
				continue
			} else if user == nil {
				continue
			}
			login, _, err = portal.FindPreferredLogin(ctx, user, false)
			if err != nil {
				if !errors.Is(err, ErrNotLoggedIn) {
					zerolog.Ctx(ctx).Err(err).Stringer("user_id", userID).Msg("Failed to get user login to send typing event")
				}
				continue
			} else if login == nil {
				continue
			} else if _, ok = login.Client.(TypingHandlingNetworkAPI); !ok {
				continue
			}
			portal.currentlyTypingLogins[userID] = login
		}
		if !typing {
			delete(portal.currentlyTypingLogins, userID)
		}
		typingAPI, ok := login.Client.(TypingHandlingNetworkAPI)
		if !ok {
			continue
		}
		err := typingAPI.HandleMatrixTyping(ctx, &MatrixTyping{
			Portal:   portal,
			IsTyping: typing,
			Type:     TypingTypeText,
		})
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Stringer("user_id", userID).Msg("Failed to bridge Matrix typing event")
		} else {
			zerolog.Ctx(ctx).Debug().
				Stringer("user_id", userID).
				Bool("typing", typing).
				Msg("Sent typing event")
		}
	}
}

const typingRepeatTimeout = 5 * time.Minute

func (portal *Portal) periodicTypingUpdater() {
	log := portal.Log.With().Str("component", "typing updater").Logger()
	ctx := log.WithContext(portal.backgroundCtx)
	ticker := time.NewTicker(portal.Bridge.Network.GetCapabilities().TypingRepeatInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
		case <-ctx.Done():
			portal.currentlyTypingLock.Lock()
			portal.typingUpdaterRunning = false
			portal.currentlyTypingLock.Unlock()
			return
		}
		portal.currentlyTypingLock.Lock()
		if len(portal.currentlyTypingLogins) == 0 || time.Since(portal.lastMatrixTyping) > typingRepeatTimeout {
			portal.typingUpdaterRunning = false
			portal.currentlyTypingLock.Unlock()
			return
		}
		for _, userID := range portal.currentlyTyping {
			login, ok := portal.currentlyTypingLogins[userID]
			if !ok {
				continue
			}
			typingAPI, ok := login.Client.(TypingHandlingNetworkAPI)
			if !ok {
				continue
			}
			err := typingAPI.HandleMatrixTyping(ctx, &MatrixTyping{
				Portal:   portal,
				IsTyping: true,
				Type:     TypingTypeText,
			})
			if err != nil {
				log.Err(err).Stringer("user_id", userID).Msg("Failed to repeat Matrix typing event")
			} else {
				log.Debug().
					Stringer("user_id", userID).
					Bool("typing", true).
					Msg("Sent repeated typing event")
			}
		}
		portal.currentlyTypingLock.Unlock()
	}
}

func (portal *Portal) checkMessageContentCaps(caps *event.RoomFeatures, content *event.MessageEventContent) error {
	switch content.MsgType {
	case event.MsgText, event.MsgNotice, event.MsgEmote:
		// No checks for now, message length is safer to check after conversion inside connector
	case event.MsgLocation:
		if caps.LocationMessage.Reject() {
			return ErrLocationMessagesNotAllowed
		}
	case event.MsgImage, event.MsgAudio, event.MsgVideo, event.MsgFile, event.CapMsgSticker:
		capMsgType := content.GetCapMsgType()
		feat, ok := caps.File[capMsgType]
		if !ok {
			return ErrUnsupportedMessageType
		}
		if content.MsgType != event.CapMsgSticker &&
			content.FileName != "" &&
			content.Body != content.FileName &&
			feat.Caption.Reject() {
			return ErrCaptionsNotAllowed
		}
		if content.Info != nil {
			dur := time.Duration(content.Info.Duration) * time.Millisecond
			if feat.MaxDuration != nil && dur > feat.MaxDuration.Duration {
				if capMsgType == event.CapMsgVoice {
					return fmt.Errorf("%w: %s supports voice messages up to %s long", ErrVoiceMessageDurationTooLong, portal.Bridge.Network.GetName().DisplayName, exfmt.Duration(feat.MaxDuration.Duration))
				}
				return fmt.Errorf("%w: %s is longer than the maximum of %s", ErrMediaDurationTooLong, exfmt.Duration(dur), exfmt.Duration(feat.MaxDuration.Duration))
			}
			if feat.MaxSize != 0 && int64(content.Info.Size) > feat.MaxSize {
				return fmt.Errorf("%w: %.1f MiB is larger than the maximum of %.1f MiB", ErrMediaTooLarge, float64(content.Info.Size)/1024/1024, float64(feat.MaxSize)/1024/1024)
			}
			if content.Info.MimeType != "" && feat.GetMimeSupport(content.Info.MimeType).Reject() {
				return fmt.Errorf("%w (%s in %s)", ErrUnsupportedMediaType, content.Info.MimeType, capMsgType)
			}
		}
		if !feat.SupportsViewLimitedType(content.BeeperViewLimited) {
			return ErrUnsupportedViewLimitedType
		}
		fallthrough
	default:
	}
	return nil
}

func (portal *Portal) parseInputTransactionID(origSender *OrigSender, evt *event.Event) networkid.RawTransactionID {
	if origSender != nil || !strings.HasPrefix(evt.ID.String(), database.NetworkTxnMXIDPrefix) {
		return ""
	}
	return networkid.RawTransactionID(strings.TrimPrefix(evt.ID.String(), database.NetworkTxnMXIDPrefix))
}

func (portal *Portal) checkCommandInvocation(
	ctx context.Context,
	evtType event.Type,
	content *event.MessageEventContent,
) (*database.Message, *EventHandlingResult) {
	if content == nil || (content.MSC4391BotCommand == nil && content.MSC4604ButtonPress == nil) {
		if evtType == event.EventMSC4391BotCommandInvocation {
			return nil, new(EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: no command invocation in content", ErrUnexpectedParsedContentType)))
		}
		return nil, nil
	}
	var isForUs bool
	invalidContent := func(err error) (*database.Message, *EventHandlingResult) {
		if isForUs {
			return nil, new(EventHandlingResultFailed.WithMSSError(err))
		} else if evtType == event.EventMSC4391BotCommandInvocation {
			return nil, new(EventHandlingResultIgnored)
		}
		content.MSC4604ButtonPress = nil
		content.MSC4391BotCommand = nil
		return nil, nil
	}
	if content.Mentions == nil || len(content.Mentions.UserIDs) != 1 || content.MSC4391BotCommand == nil {
		return invalidContent(nil)
	}
	targetUser := content.Mentions.UserIDs[0]
	isForUs = targetUser == portal.Bridge.Bot.GetMXID() || portal.Bridge.IsGhostMXID(targetUser)

	var buttonPress *database.Message
	var err error
	log := zerolog.Ctx(ctx)
	if content.MSC4604ButtonPress != nil {
		buttonPress, err = portal.Bridge.DB.Message.GetPartByMXID(ctx, content.MSC4604ButtonPress.EventID)
		if err != nil {
			log.Err(err).Msg("Failed to get button press target message from database")
			return invalidContent(fmt.Errorf("%w: failed to get button press target message: %w", ErrDatabaseError, err))
		} else if buttonPress == nil {
			return invalidContent(ErrButtonPressTargetNotFound)
		}
		isForUs = isForUs || (buttonPress.IsDoublePuppeted && targetUser == buttonPress.SenderMXID)
		if buttonPress.Room != portal.PortalKey {
			return invalidContent(fmt.Errorf("%w: button press target message is in a different portal", ErrButtonPressTargetNotFound))
		}
	}
	if !isForUs {
		return invalidContent(nil)
	}
	return buttonPress, nil
}

func (portal *Portal) handleMatrixMessage(ctx context.Context, sender *UserLogin, origSender *OrigSender, evt *event.Event) EventHandlingResult {
	log := zerolog.Ctx(ctx)
	var relatesTo *event.RelatesTo
	var msgContent *event.MessageEventContent
	var pollContent *event.PollStartEventContent
	var pollResponseContent *event.PollResponseEventContent
	var ok bool
	if evt.Type == event.EventUnstablePollStart {
		pollContent, ok = evt.Content.Parsed.(*event.PollStartEventContent)
		relatesTo = pollContent.RelatesTo
	} else if evt.Type == event.EventUnstablePollResponse {
		pollResponseContent, ok = evt.Content.Parsed.(*event.PollResponseEventContent)
		relatesTo = &pollResponseContent.RelatesTo
	} else if evt.Type == event.EventMSC4391BotCommandInvocation {
		var cmdContent *event.MSC4391CommandInvokeContent
		cmdContent, ok = evt.Content.Parsed.(*event.MSC4391CommandInvokeContent)
		msgContent = cmdContent.ToMessage()
		relatesTo = cmdContent.RelatesTo
	} else {
		msgContent, ok = evt.Content.Parsed.(*event.MessageEventContent)
		relatesTo = msgContent.RelatesTo
		if evt.Type == event.EventSticker {
			msgContent.MsgType = event.CapMsgSticker
		}
		if msgContent.MsgType == event.MsgNotice && !portal.Bridge.Config.BridgeNotices {
			return EventHandlingResultIgnored.WithMSSError(ErrIgnoringMNotice)
		}
	}
	if !ok {
		log.Error().Type("content_type", evt.Content.Parsed).Msg("Unexpected parsed content type")
		return EventHandlingResultFailed.
			WithMSSError(fmt.Errorf("%w: %T", ErrUnexpectedParsedContentType, evt.Content.Parsed))
	}
	caps := sender.Client.GetCapabilities(ctx, portal)

	if relatesTo.GetReplaceID() != "" {
		if msgContent == nil {
			log.Warn().Msg("Ignoring edit of poll")
			return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w of polls", ErrEditsNotSupported))
		} else if msgContent.MSC4391BotCommand != nil || msgContent.MSC4604ButtonPress != nil {
			log.Warn().Msg("Ignoring edit of command invocation")
			return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w of command invocations", ErrEditsNotSupported))
		}
		return portal.handleMatrixEdit(ctx, sender, origSender, evt, msgContent, caps)
	}
	var err error
	if origSender != nil {
		if msgContent == nil {
			log.Debug().Msg("Ignoring poll event from relayed user")
			return EventHandlingResultIgnored.WithMSSError(ErrIgnoringPollFromRelayedUser)
		}
		if !caps.PerMessageProfileRelay {
			if evt.Type == event.EventSticker {
				msgContent.MsgType = event.MsgImage
				evt.Type = event.EventMessage
			}
			msgContent, err = portal.Bridge.Config.Relay.FormatMessage(msgContent, origSender)
			if err != nil {
				log.Err(err).Msg("Failed to format message for relaying")
				return EventHandlingResultFailed.WithMSSError(err)
			}
		}
	}
	if msgContent != nil {
		if err = portal.checkMessageContentCaps(caps, msgContent); err != nil {
			return EventHandlingResultFailed.WithMSSError(err)
		}
	} else if pollResponseContent != nil || pollContent != nil {
		if _, ok = sender.Client.(PollHandlingNetworkAPI); !ok {
			log.Debug().Msg("Ignoring poll event as network connector doesn't implement PollHandlingNetworkAPI")
			return EventHandlingResultIgnored.WithMSSError(ErrPollsNotSupported)
		}
	} else {
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: nil content", ErrUnexpectedParsedContentType))
	}

	buttonPress, res := portal.checkCommandInvocation(ctx, evt.Type, msgContent)
	if res != nil {
		return *res
	}
	if msgContent != nil && msgContent.MSC4391BotCommand != nil && origSender != nil {
		log.Debug().Msg("Ignoring command invocation from relayed user")
		return EventHandlingResultIgnored.WithMSSError(ErrIgnoringButtonFromRelayedUser)
	}
	var threadRoot, replyTo, voteTo *database.Message
	if evt.Type == event.EventUnstablePollResponse {
		voteTo, err = portal.Bridge.DB.Message.GetPartByMXID(ctx, relatesTo.GetReferenceID())
		if err != nil {
			log.Err(err).Msg("Failed to get poll target message from database")
			return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: failed to get poll message: %w", ErrDatabaseError, err))
		} else if voteTo == nil {
			log.Warn().Stringer("vote_to_id", relatesTo.GetReferenceID()).Msg("Poll target message not found")
			return EventHandlingResultFailed.WithMSSError(ErrUnknownPoll)
		}
	}
	var replyToID id.EventID
	threadRootID := relatesTo.GetThreadParent()
	if caps.Thread.Partial() {
		replyToID = relatesTo.GetNonFallbackReplyTo()
		if threadRootID != "" {
			threadRoot, err = portal.Bridge.DB.Message.GetPartByMXID(ctx, threadRootID)
			if err != nil {
				log.Err(err).Msg("Failed to get thread root message from database")
			} else if threadRoot == nil {
				log.Warn().Stringer("thread_root_id", threadRootID).Msg("Thread root message not found")
			}
		}
	} else {
		replyToID = relatesTo.GetReplyTo()
	}
	if replyToID != "" && (caps.Reply.Partial() || caps.Thread.Partial()) {
		replyTo, err = portal.Bridge.DB.Message.GetPartByMXID(ctx, replyToID)
		if err != nil {
			log.Err(err).Msg("Failed to get reply target message from database")
		} else if replyTo == nil {
			log.Warn().Stringer("reply_to_id", replyToID).Msg("Reply target message not found")
		} else {
			// Support replying to threads from non-thread-capable clients.
			// The fallback happens if the message is not a Matrix thread and either
			// * the replied-to message is in a thread, or
			// * the network only supports threads (assume the user wants to start a new thread)
			if caps.Thread.Partial() && threadRoot == nil && (replyTo.ThreadRoot != "" || !caps.Reply.Partial()) {
				threadRootRemoteID := replyTo.ThreadRoot
				if threadRootRemoteID == "" {
					threadRootRemoteID = replyTo.ID
				}
				threadRoot, err = portal.Bridge.DB.Message.GetFirstThreadMessage(ctx, portal.PortalKey, threadRootRemoteID)
				if err != nil {
					log.Err(err).Msg("Failed to get thread root message from database (via reply fallback)")
				}
			}
			if !caps.Reply.Partial() {
				replyTo = nil
			}
		}
	}
	var messageTimer *event.BeeperDisappearingTimer
	if msgContent != nil {
		messageTimer = msgContent.BeeperDisappearingTimer
	}
	if messageTimer != nil && *portal.Disappear.ToEventContent() != *messageTimer {
		log.Warn().
			Any("event_timer", messageTimer).
			Any("portal_timer", portal.Disappear.ToEventContent()).
			Msg("Mismatching disappearing timer in event")
	}

	wrappedMsgEvt := &MatrixMessage{
		MatrixEventBase: MatrixEventBase[*event.MessageEventContent]{
			Event:      evt,
			Content:    msgContent,
			OrigSender: origSender,
			Portal:     portal,

			InputTransactionID: portal.parseInputTransactionID(origSender, evt),
		},
		ThreadRoot:  threadRoot,
		ReplyTo:     replyTo,
		ButtonPress: buttonPress,
	}
	if portal.Bridge.Config.DeduplicateMatrixMessages {
		if part, err := portal.Bridge.DB.Message.GetPartByTxnID(ctx, portal.Receiver, evt.ID, wrappedMsgEvt.InputTransactionID); err != nil {
			log.Err(err).Msg("Failed to check db if message is already sent")
		} else if part != nil {
			log.Debug().
				Stringer("message_mxid", part.MXID).
				Stringer("input_event_id", evt.ID).
				Msg("Message already sent, ignoring")
			portal.sendSuccessStatus(ctx, evt, 0, part.MXID, nil)
			return EventHandlingResultIgnored.WithEventID(part.MXID)
		}
	}

	err = portal.autoAcceptMessageRequest(ctx, evt, sender, origSender, caps)
	if err != nil {
		log.Warn().Err(err).Msg("Failed to auto-accept message request on message")
		// TODO stop processing?
	}

	var resp *MatrixMessageResponse
	if msgContent != nil {
		if msgContent.MSC4391BotCommand != nil {
			invoker, ok := sender.Client.(CommandHandlingNetworkAPI)
			if !ok {
				return EventHandlingResultIgnored.WithMSSError(ErrCommandsNotSupported)
			}
			resp, err = invoker.HandleMatrixCommandInvocation(ctx, wrappedMsgEvt)
		} else {
			resp, err = sender.Client.HandleMatrixMessage(ctx, wrappedMsgEvt)
		}
	} else if pollContent != nil {
		pollEvt := &MatrixPollStart{
			MatrixMessage: *wrappedMsgEvt,
			Content:       pollContent,
		}
		resp, err = sender.Client.(PollHandlingNetworkAPI).HandleMatrixPollStart(ctx, pollEvt)
		wrappedMsgEvt.pendingSaves = pollEvt.pendingSaves
	} else if pollResponseContent != nil {
		voteEvt := &MatrixPollVote{
			MatrixMessage: *wrappedMsgEvt,
			VoteTo:        voteTo,
			Content:       pollResponseContent,
		}
		resp, err = sender.Client.(PollHandlingNetworkAPI).HandleMatrixPollVote(ctx, voteEvt)
		wrappedMsgEvt.pendingSaves = voteEvt.pendingSaves
	} else {
		log.Error().Msg("Failed to handle Matrix message: all contents are nil?")
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("all contents are nil"))
	}
	if err != nil {
		log.Err(err).Msg("Failed to handle Matrix message")
		if WrapErrorInStatus(err).Status != event.MessageStatusPending {
			portal.outgoingMessagesLock.Lock()
			for _, save := range wrappedMsgEvt.pendingSaves {
				save.timeouted = true
			}
			portal.outgoingMessagesLock.Unlock()
		}
		return EventHandlingResultFailed.WithMSSError(err)
	}
	message := wrappedMsgEvt.fillDBMessage(resp.DB)
	if resp.Pending {
		portal.outgoingMessagesLock.Lock()
		for _, save := range wrappedMsgEvt.pendingSaves {
			save.ackedAt = time.Now()
		}
		portal.outgoingMessagesLock.Unlock()
	} else {
		if resp.DB == nil {
			if evt.Type != event.EventMSC4391BotCommandInvocation {
				log.Error().Msg("Network connector didn't return a message to save")
			}
		} else {
			if portal.Bridge.Config.OutgoingMessageReID {
				message.MXID = portal.Bridge.Matrix.GenerateDeterministicEventID(portal.MXID, portal.PortalKey, message.ID, message.PartID)
			}
			// Hack to ensure the ghost row exists
			// TODO move to better place (like login)
			portal.Bridge.GetGhostByID(ctx, message.SenderID)
			err = portal.Bridge.DB.Message.Insert(ctx, message)
			if err != nil {
				log.Err(err).Msg("Failed to save message to database")
			} else if resp.PostSave != nil {
				resp.PostSave(ctx, message)
			}
			if resp.RemovePending != "" {
				portal.outgoingMessagesLock.Lock()
				delete(portal.outgoingMessages, resp.RemovePending)
				portal.outgoingMessagesLock.Unlock()
			}
		}
		portal.sendSuccessStatus(ctx, evt, resp.StreamOrder, message.MXID, resp.Disappear)
	}
	ds := portal.Disappear
	if messageTimer != nil {
		ds = database.DisappearingSettingFromEvent(messageTimer)
	}
	if resp.Disappear != nil {
		ds = *resp.Disappear
	}
	if !resp.Pending {
		portal.scheduleOutgoingDisappearingMessage(ctx, message, ds)
	}
	if resp.Pending {
		// Not exactly queued, but not finished either
		return EventHandlingResultQueued
	}
	return EventHandlingResultSuccess.WithEventID(message.MXID).WithStreamOrder(resp.StreamOrder)
}

func (portal *Portal) scheduleOutgoingDisappearingMessage(ctx context.Context, message *database.Message, ds database.DisappearingSetting) {
	if ds.Type == event.DisappearingTypeNone {
		return
	}
	if ds.Type != event.DisappearingTypeAfterReadByRecipient && ds.DisappearAt.IsZero() {
		ds = ds.StartingAt(message.Timestamp)
	}
	portal.Bridge.DisappearLoop.Add(ctx, &database.DisappearingMessage{
		RoomID:              portal.MXID,
		EventID:             message.MXID,
		Timestamp:           message.Timestamp,
		DisappearingSetting: ds,
	})
}

// AddPendingToIgnore adds a transaction ID that should be ignored if encountered as a new message.
//
// This should be used when the network connector will return the real message ID from HandleMatrixMessage.
// The [MatrixMessageResponse] should include RemovePending with the transaction ID sto remove it from the lit
// after saving to database.
//
// See also: [MatrixMessage.AddPendingToSave]
func (evt *MatrixMessage) AddPendingToIgnore(txnID networkid.TransactionID) {
	evt.Portal.outgoingMessagesLock.Lock()
	evt.Portal.outgoingMessages[txnID] = &outgoingMessage{
		ignore: true,
	}
	evt.Portal.outgoingMessagesLock.Unlock()
}

// AddPendingToSave adds a transaction ID that should be processed and pointed at the existing event if encountered.
//
// This should be used when the network connector returns `Pending: true` from HandleMatrixMessage,
// i.e. when the network connector does not know the message ID at the end of the handler.
// The [MatrixMessageResponse] should set Pending to true to prevent saving the returned message to the database.
//
// The provided function will be called when the message is encountered.
func (evt *MatrixMessage) AddPendingToSave(message *database.Message, txnID networkid.TransactionID, handleEcho RemoteEchoHandler) {
	pending := &outgoingMessage{
		db:               evt.fillDBMessage(message),
		evt:              evt.Event,
		handle:           handleEcho,
		disappearSetting: evt.Portal.Disappear,
	}
	if evt.Content != nil && evt.Content.BeeperDisappearingTimer != nil {
		pending.disappearSetting = database.DisappearingSettingFromEvent(evt.Content.BeeperDisappearingTimer)
	}
	timeoutCfg := evt.Portal.Bridge.Network.GetCapabilities().OutgoingMessageTimeouts
	evt.Portal.outgoingMessagesLock.Lock()
	evt.Portal.outgoingMessages[txnID] = pending
	evt.pendingSaves = append(evt.pendingSaves, pending)
	if timeoutCfg != nil && !evt.Portal.outgoingTimeoutLoopRunning {
		evt.Portal.outgoingTimeoutLoopRunning = true
		go evt.Portal.pendingMessageTimeoutLoop(evt.Portal.Log.WithContext(evt.Portal.backgroundCtx), timeoutCfg)
	}
	evt.Portal.outgoingMessagesLock.Unlock()
}

// RemovePending removes a transaction ID from the list of pending messages.
// This should only be called if sending the message fails.
func (evt *MatrixMessage) RemovePending(txnID networkid.TransactionID) {
	evt.Portal.outgoingMessagesLock.Lock()
	pendingSave := evt.Portal.outgoingMessages[txnID]
	if pendingSave != nil {
		evt.pendingSaves = slices.DeleteFunc(evt.pendingSaves, func(save *outgoingMessage) bool {
			return save == pendingSave
		})
	}
	delete(evt.Portal.outgoingMessages, txnID)
	evt.Portal.outgoingMessagesLock.Unlock()
}

type AsyncMessageResponse struct{}

// DoAsync runs a message handling task in the background.
// It's only meant for things like command/button handling, which won't result in a real message.
func (evt *MatrixMessage) DoAsync(ctx context.Context, task func(context.Context) (*AsyncMessageResponse, error)) (*MatrixMessageResponse, error) {
	go func(ctx context.Context) {
		defer func() {
			v := recover()
			if v != nil {
				zerolog.Ctx(ctx).
					Err(exerrors.RecoverToError(v)).
					Bytes(zerolog.ErrorStackFieldName, debug.Stack()).
					Msg("Async message handler panicked")
				evt.Portal.sendErrorStatus(ctx, evt.Event, ErrPanicInEventHandler)
			}
		}()
		_, err := task(ctx)
		if err != nil {
			evt.Portal.sendErrorStatus(ctx, evt.Event, err)
		} else {
			evt.Portal.sendSuccessStatus(ctx, evt.Event, 0, evt.Event.ID, nil)
		}
	}(zerolog.Ctx(ctx).WithContext(evt.Portal.backgroundCtx))
	return &MatrixMessageResponse{Pending: true}, nil
}

func (evt *MatrixMessage) fillDBMessage(message *database.Message) *database.Message {
	if message == nil {
		message = &database.Message{}
	}
	if message.MXID == "" {
		message.MXID = evt.Event.ID
	}
	if message.Room.ID == "" {
		message.Room = evt.Portal.PortalKey
	}
	if message.Timestamp.IsZero() {
		message.Timestamp = time.UnixMilli(evt.Event.Timestamp)
	}
	if message.ReplyTo.MessageID == "" && evt.ReplyTo != nil {
		message.ReplyTo.MessageID = evt.ReplyTo.ID
		message.ReplyTo.PartID = &evt.ReplyTo.PartID
	}
	if message.ThreadRoot == "" && evt.ThreadRoot != nil {
		message.ThreadRoot = evt.ThreadRoot.ID
		if evt.ThreadRoot.ThreadRoot != "" {
			message.ThreadRoot = evt.ThreadRoot.ThreadRoot
		}
	}
	if message.SenderMXID == "" {
		message.SenderMXID = evt.Event.Sender
	}
	if message.SendTxnID == "" {
		message.SendTxnID = evt.InputTransactionID
	}
	return message
}

func (portal *Portal) pendingMessageTimeoutLoop(ctx context.Context, cfg *OutgoingTimeoutConfig) {
	ticker := time.NewTicker(cfg.CheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if !portal.checkPendingMessages(ctx, cfg) {
				return
			}
		case <-ctx.Done():
			return
		}
	}
}

func (portal *Portal) isOutgoingMessagePending(mxid id.EventID) bool {
	portal.outgoingMessagesLock.Lock()
	defer portal.outgoingMessagesLock.Unlock()
	for _, msg := range portal.outgoingMessages {
		if msg.evt != nil && msg.evt.ID == mxid {
			return true
		}
	}
	return false
}

func (portal *Portal) checkPendingMessages(ctx context.Context, cfg *OutgoingTimeoutConfig) (stillPending bool) {
	if login := portal.Bridge.GetCachedUserLoginByID(portal.Receiver); login != nil {
		if suppressor, ok := login.Client.(OutgoingTimeoutSuppressingNetworkAPI); ok && suppressor.SuppressOutgoingTimeouts() {
			return true
		}
	}
	portal.outgoingMessagesLock.Lock()
	defer portal.outgoingMessagesLock.Unlock()
	for _, msg := range portal.outgoingMessages {
		if msg.evt != nil && !msg.timeouted {
			if cfg.NoEchoTimeout > 0 && !msg.ackedAt.IsZero() && time.Since(msg.ackedAt) > cfg.NoEchoTimeout {
				msg.timeouted = true
				portal.sendErrorStatus(ctx, msg.evt, ErrRemoteEchoTimeout.WithMessage(cfg.NoEchoMessage))
			} else if cfg.NoAckTimeout > 0 && time.Since(msg.db.Timestamp) > cfg.NoAckTimeout {
				msg.timeouted = true
				portal.sendErrorStatus(ctx, msg.evt, ErrRemoteAckTimeout.WithMessage(cfg.NoAckMessage))
			} else {
				stillPending = true
			}
		}
	}
	if !stillPending {
		portal.outgoingTimeoutLoopRunning = false
	}
	return
}

func (portal *Portal) handleMatrixEdit(
	ctx context.Context,
	sender *UserLogin,
	origSender *OrigSender,
	evt *event.Event,
	content *event.MessageEventContent,
	caps *event.RoomFeatures,
) EventHandlingResult {
	log := zerolog.Ctx(ctx)
	editTargetID := content.RelatesTo.GetReplaceID()
	log.UpdateContext(func(c zerolog.Context) zerolog.Context {
		return c.Stringer("edit_target_mxid", editTargetID)
	})
	if content.NewContent != nil {
		content = content.NewContent
		if evt.Type == event.EventSticker {
			content.MsgType = event.CapMsgSticker
		}
	}
	if origSender != nil && !caps.PerMessageProfileRelay {
		if evt.Type == event.EventSticker {
			content.MsgType = event.MsgImage
			evt.Type = event.EventMessage
		}
		var err error
		content, err = portal.Bridge.Config.Relay.FormatMessage(content, origSender)
		if err != nil {
			log.Err(err).Msg("Failed to format message for relaying")
			return EventHandlingResultFailed.WithMSSError(err)
		}
	}

	editingAPI, ok := sender.Client.(EditHandlingNetworkAPI)
	if !ok {
		log.Debug().Msg("Ignoring edit as network connector doesn't implement EditHandlingNetworkAPI")
		return EventHandlingResultIgnored.WithMSSError(ErrEditsNotSupported)
	} else if !caps.Edit.Partial() {
		log.Debug().Msg("Ignoring edit as room doesn't support edits")
		return EventHandlingResultIgnored.WithMSSError(ErrEditsNotSupportedInPortal)
	} else if err := portal.checkMessageContentCaps(caps, content); err != nil {
		return EventHandlingResultFailed.WithMSSError(err)
	}
	editTarget, err := portal.Bridge.DB.Message.GetPartByMXID(ctx, editTargetID)
	if err != nil {
		log.Err(err).Msg("Failed to get edit target message from database")
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: failed to get edit target: %w", ErrDatabaseError, err))
	} else if editTarget == nil {
		log.Warn().Msg("Edit target message not found in database")
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("edit %w", ErrTargetMessageNotFound))
	} else if origSender != nil && origSender.UserID != editTarget.SenderMXID {
		return EventHandlingResultFailed.WithMSSError(ErrEditFromNonSender)
	} else if caps.EditMaxAge != nil && caps.EditMaxAge.Duration > 0 && time.Since(editTarget.Timestamp) > caps.EditMaxAge.Duration {
		return EventHandlingResultFailed.WithMSSError(ErrEditTargetTooOld)
	} else if caps.EditMaxCount > 0 && editTarget.EditCount >= caps.EditMaxCount {
		return EventHandlingResultFailed.WithMSSError(ErrEditTargetTooManyEdits)
	}
	log.UpdateContext(func(c zerolog.Context) zerolog.Context {
		return c.Str("edit_target_remote_id", string(editTarget.ID))
	})
	prevEditCount := editTarget.EditCount
	err = editingAPI.HandleMatrixEdit(ctx, &MatrixEdit{
		MatrixEventBase: MatrixEventBase[*event.MessageEventContent]{
			Event:      evt,
			Content:    content,
			OrigSender: origSender,
			Portal:     portal,

			InputTransactionID: portal.parseInputTransactionID(origSender, evt),
		},
		EditTarget: editTarget,
	})
	if err != nil {
		log.Err(err).Msg("Failed to handle Matrix edit")
		return EventHandlingResultFailed.WithMSSError(err)
	}
	if editTarget.EditCount == prevEditCount {
		editTarget.EditCount++
	}
	err = portal.Bridge.DB.Message.Update(ctx, editTarget)
	if err != nil {
		log.Err(err).Msg("Failed to save message to database after editing")
	}
	// TODO allow returning stream order from HandleMatrixEdit
	portal.sendSuccessStatus(ctx, evt, 0, "", nil)
	return EventHandlingResultSuccess
}

func (portal *Portal) handleMatrixReaction(ctx context.Context, sender *UserLogin, evt *event.Event) (handleRes EventHandlingResult) {
	log := zerolog.Ctx(ctx)
	reactingAPI, ok := sender.Client.(ReactionHandlingNetworkAPI)
	if !ok {
		log.Debug().Msg("Ignoring reaction as network connector doesn't implement ReactionHandlingNetworkAPI")
		return EventHandlingResultIgnored.WithMSSError(ErrReactionsNotSupported)
	}
	content, ok := evt.Content.Parsed.(*event.ReactionEventContent)
	if !ok {
		log.Error().Type("content_type", evt.Content.Parsed).Msg("Unexpected parsed content type")
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: %T", ErrUnexpectedParsedContentType, evt.Content.Parsed))
	}
	log.UpdateContext(func(c zerolog.Context) zerolog.Context {
		return c.Stringer("reaction_target_mxid", content.RelatesTo.EventID)
	})
	reactionTarget, err := portal.Bridge.DB.Message.GetPartByMXID(ctx, content.RelatesTo.EventID)
	if err != nil {
		log.Err(err).Msg("Failed to get reaction target message from database")
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: failed to get reaction target: %w", ErrDatabaseError, err))
	} else if reactionTarget == nil {
		log.Warn().Msg("Reaction target message not found in database")
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("reaction %w", ErrTargetMessageNotFound))
	}
	caps := sender.Client.GetCapabilities(ctx, portal)
	err = portal.autoAcceptMessageRequest(ctx, evt, sender, nil, caps)
	if err != nil {
		log.Warn().Err(err).Msg("Failed to auto-accept message request on reaction")
		// TODO stop processing?
	}
	log.UpdateContext(func(c zerolog.Context) zerolog.Context {
		return c.Str("reaction_target_remote_id", string(reactionTarget.ID))
	})
	react := &MatrixReaction{
		MatrixEventBase: MatrixEventBase[*event.ReactionEventContent]{
			Event:   evt,
			Content: content,
			Portal:  portal,

			InputTransactionID: portal.parseInputTransactionID(nil, evt),
		},
		TargetMessage: reactionTarget,
	}
	preResp, err := reactingAPI.PreHandleMatrixReaction(ctx, react)
	if err != nil {
		log.Err(err).Msg("Failed to pre-handle Matrix reaction")
		return EventHandlingResultFailed.WithMSSError(err)
	}
	var deterministicID id.EventID
	if portal.Bridge.Config.OutgoingMessageReID {
		deterministicID = portal.Bridge.Matrix.GenerateReactionEventID(portal.MXID, reactionTarget, preResp.SenderID, preResp.EmojiID)
	}
	defer func() {
		// Do this in a defer so that it happens after any potential defer calls to removeOutdatedReaction
		if handleRes.Success {
			portal.sendSuccessStatus(ctx, evt, 0, deterministicID, nil)
		}
	}()
	removeOutdatedReaction := func(oldReact *database.Reaction, deleteDB bool) {
		if !handleRes.Success {
			return
		}
		_, err := portal.Bridge.Bot.SendMessage(ctx, portal.MXID, event.EventRedaction, &event.Content{
			Parsed: &event.RedactionEventContent{
				Redacts: oldReact.MXID,
			},
		}, nil)
		if err != nil {
			log.Err(err).Msg("Failed to remove old reaction")
		}
		if deleteDB {
			err = portal.Bridge.DB.Reaction.Delete(ctx, oldReact)
			if err != nil {
				log.Err(err).Msg("Failed to delete old reaction from database")
			}
		}
	}
	existing, err := portal.Bridge.DB.Reaction.GetByID(ctx, portal.Receiver, reactionTarget.ID, reactionTarget.PartID, preResp.SenderID, preResp.EmojiID)
	if err != nil {
		log.Err(err).Msg("Failed to check if reaction is a duplicate")
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: failed to check for existing reaction: %w", ErrDatabaseError, err))
	} else if existing != nil {
		if existing.EmojiID != "" || existing.Emoji == preResp.Emoji {
			updated := *existing
			updated.MXID = evt.ID
			if deterministicID != "" {
				updated.MXID = deterministicID
			}
			if existing.MXID == updated.MXID {
				log.Debug().Msg("Ignoring duplicate reaction")
				return EventHandlingResultIgnored.WithEventID(deterministicID)
			}
			log.Debug().Stringer("old_reaction_mxid", existing.MXID).Msg("Replacing duplicate reaction")
			updated.SenderMXID = evt.Sender
			err = portal.Bridge.DB.Reaction.Upsert(ctx, &updated)
			if err != nil {
				log.Err(err).Msg("Failed to save duplicate reaction to database")
				return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: failed to save duplicate reaction: %w", ErrDatabaseError, err))
			}
			defer removeOutdatedReaction(existing, false)
			return EventHandlingResultSuccess.WithEventID(deterministicID)
		}
		react.ReactionToOverride = existing
		defer removeOutdatedReaction(existing, false)
	}
	react.PreHandleResp = &preResp
	if preResp.MaxReactions > 0 {
		allReactions, err := portal.Bridge.DB.Reaction.GetAllToMessageBySender(ctx, portal.Receiver, reactionTarget.ID, preResp.SenderID)
		if err != nil {
			log.Err(err).Msg("Failed to get all reactions to message by sender")
			return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: failed to get previous reactions: %w", ErrDatabaseError, err))
		}
		if len(allReactions) < preResp.MaxReactions {
			react.ExistingReactionsToKeep = allReactions
		} else {
			// Keep n-1 previous reactions and remove the rest
			react.ExistingReactionsToKeep = allReactions[:preResp.MaxReactions-1]
			for _, oldReaction := range allReactions[preResp.MaxReactions-1:] {
				if existing != nil && oldReaction.EmojiID == existing.EmojiID {
					// Don't double-delete on networks that only allow one emoji
					continue
				}
				// Intentionally defer in a loop, there won't be that many items,
				// and we want all of them to be done after this function completes successfully
				//goland:noinspection GoDeferInLoop
				defer removeOutdatedReaction(oldReaction, true)
			}
		}
	}
	dbReaction, err := reactingAPI.HandleMatrixReaction(ctx, react)
	if err != nil {
		log.Err(err).Msg("Failed to handle Matrix reaction")
		return EventHandlingResultFailed.WithMSSError(err)
	}
	if dbReaction == nil {
		dbReaction = &database.Reaction{}
	}
	// Fill all fields that are known to allow omitting them in connector code
	if dbReaction.Room.ID == "" {
		dbReaction.Room = portal.PortalKey
	}
	if dbReaction.MessageID == "" {
		dbReaction.MessageID = reactionTarget.ID
		dbReaction.MessagePartID = reactionTarget.PartID
	}
	if deterministicID != "" {
		dbReaction.MXID = deterministicID
	} else if dbReaction.MXID == "" {
		dbReaction.MXID = evt.ID
	}
	if dbReaction.Timestamp.IsZero() {
		dbReaction.Timestamp = time.UnixMilli(evt.Timestamp)
	}
	if preResp.EmojiID == "" && dbReaction.EmojiID == "" {
		if dbReaction.Emoji == "" {
			dbReaction.Emoji = preResp.Emoji
		}
	} else if dbReaction.EmojiID == "" {
		dbReaction.EmojiID = preResp.EmojiID
	}
	if dbReaction.SenderID == "" {
		dbReaction.SenderID = preResp.SenderID
	}
	if dbReaction.SenderMXID == "" {
		dbReaction.SenderMXID = evt.Sender
	}
	err = portal.Bridge.DB.Reaction.Upsert(ctx, dbReaction)
	if err != nil {
		log.Err(err).Msg("Failed to save reaction to database")
	}
	return EventHandlingResultSuccess.WithEventID(deterministicID)
}

func handleMatrixRoomMeta[APIType any, ContentType any](
	portal *Portal,
	ctx context.Context,
	sender *UserLogin,
	origSender *OrigSender,
	evt *event.Event,
	isStateRequest bool,
	fn func(APIType, context.Context, *MatrixRoomMeta[ContentType]) (bool, error),
) EventHandlingResult {
	if evt.StateKey == nil || *evt.StateKey != "" {
		return EventHandlingResultFailed.WithMSSError(ErrInvalidStateKey)
	}
	//caps := sender.Client.GetCapabilities(ctx, portal)
	//if stateCap, ok := caps.State[evt.Type.Type]; !ok || stateCap.Level <= event.CapLevelUnsupported {
	//	return EventHandlingResultIgnored.WithMSSError(fmt.Errorf("%s %w", evt.Type.Type, ErrRoomMetadataNotAllowed))
	//}
	api, ok := sender.Client.(APIType)
	if !ok {
		return EventHandlingResultIgnored.WithMSSError(fmt.Errorf("%w of type %s", ErrRoomMetadataNotSupported, evt.Type))
	}
	log := zerolog.Ctx(ctx)
	content, ok := evt.Content.Parsed.(ContentType)
	if !ok {
		log.Error().Type("content_type", evt.Content.Parsed).Msg("Unexpected parsed content type")
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: %T", ErrUnexpectedParsedContentType, evt.Content.Parsed))
	}
	switch typedContent := evt.Content.Parsed.(type) {
	case *event.RoomNameEventContent:
		if typedContent.Name == portal.Name {
			portal.sendSuccessStatus(ctx, evt, 0, "", nil)
			return EventHandlingResultIgnored
		}
	case *event.TopicEventContent:
		if typedContent.Topic == portal.Topic {
			portal.sendSuccessStatus(ctx, evt, 0, "", nil)
			return EventHandlingResultIgnored
		}
	case *event.RoomAvatarEventContent:
		if typedContent.URL == portal.AvatarMXC {
			portal.sendSuccessStatus(ctx, evt, 0, "", nil)
			return EventHandlingResultIgnored
		}
	case *event.BeeperDisappearingTimer:
		if typedContent.Type == event.DisappearingTypeNone || typedContent.Timer.Duration <= 0 {
			typedContent.Type = event.DisappearingTypeNone
			typedContent.Timer.Duration = 0
		}
		if typedContent.Type == portal.Disappear.Type && typedContent.Timer.Duration == portal.Disappear.Timer {
			portal.sendSuccessStatus(ctx, evt, 0, "", nil)
			return EventHandlingResultIgnored
		}
		if !sender.Client.GetCapabilities(ctx, portal).DisappearingTimer.Supports(typedContent) {
			return EventHandlingResultFailed.WithMSSError(ErrDisappearingTimerUnsupported)
		}
	}
	var prevContent ContentType
	if evt.Unsigned.PrevContent != nil {
		_ = evt.Unsigned.PrevContent.ParseRaw(evt.Type)
		prevContent, _ = evt.Unsigned.PrevContent.Parsed.(ContentType)
	}

	changed, err := fn(api, ctx, &MatrixRoomMeta[ContentType]{
		MatrixEventBase: MatrixEventBase[ContentType]{
			Event:      evt,
			Content:    content,
			Portal:     portal,
			OrigSender: origSender,

			InputTransactionID: portal.parseInputTransactionID(origSender, evt),
		},
		IsStateRequest: isStateRequest,
		PrevContent:    prevContent,
	})
	if err != nil {
		log.Err(err).Msg("Failed to handle Matrix room metadata")
		return EventHandlingResultFailed.WithMSSError(err)
	}
	if changed {
		if evt.Type != event.StateBeeperDisappearingTimer {
			portal.UpdateBridgeInfo(ctx)
		}
		err = portal.Save(ctx)
		if err != nil {
			log.Err(err).Msg("Failed to save portal after updating room metadata")
		}
	}
	return EventHandlingResultSuccess.WithMSS()
}

func handleMatrixAccountData[APIType any, ContentType any](
	portal *Portal, ctx context.Context, sender *UserLogin, evt *event.Event,
	fn func(APIType, context.Context, *MatrixRoomMeta[ContentType]) error,
) EventHandlingResult {
	api, ok := sender.Client.(APIType)
	if !ok {
		return EventHandlingResultIgnored
	}
	log := zerolog.Ctx(ctx)
	content, ok := evt.Content.Parsed.(ContentType)
	if !ok {
		log.Error().Type("content_type", evt.Content.Parsed).Msg("Unexpected parsed content type")
		return EventHandlingResultFailed.WithError(fmt.Errorf("%w: %T", ErrUnexpectedParsedContentType, evt.Content.Parsed))
	}
	var prevContent ContentType
	if evt.Unsigned.PrevContent != nil {
		_ = evt.Unsigned.PrevContent.ParseRaw(evt.Type)
		prevContent, _ = evt.Unsigned.PrevContent.Parsed.(ContentType)
	}

	err := fn(api, ctx, &MatrixRoomMeta[ContentType]{
		MatrixEventBase: MatrixEventBase[ContentType]{
			Event:   evt,
			Content: content,
			Portal:  portal,
		},
		PrevContent: prevContent,
	})
	if err != nil {
		log.Err(err).Msg("Failed to handle Matrix room account data")
		return EventHandlingResultFailed.WithError(err)
	}
	return EventHandlingResultSuccess
}

func (portal *Portal) getTargetUser(ctx context.Context, userID id.UserID) (GhostOrUserLogin, error) {
	if targetGhost, err := portal.Bridge.GetGhostByMXID(ctx, userID); err != nil {
		return nil, fmt.Errorf("failed to get ghost: %w", err)
	} else if targetGhost != nil {
		return targetGhost, nil
	} else if targetUser, err := portal.Bridge.GetUserByMXID(ctx, userID); err != nil {
		return nil, fmt.Errorf("failed to get user: %w", err)
	} else if targetUserLogin, _, err := portal.FindPreferredLogin(ctx, targetUser, false); err != nil {
		return nil, fmt.Errorf("failed to find preferred login: %w", err)
	} else if targetUserLogin != nil {
		return targetUserLogin, nil
	} else {
		// Return raw nil as a separate case to ensure a typed nil isn't returned
		return nil, nil
	}
}

func (portal *Portal) handleMatrixAcceptMessageRequest(
	ctx context.Context,
	sender *UserLogin,
	origSender *OrigSender,
	evt *event.Event,
) EventHandlingResult {
	if origSender != nil {
		return EventHandlingResultFailed.WithMSSError(ErrIgnoringAcceptRequestRelayedUser)
	}
	log := zerolog.Ctx(ctx)
	content, ok := evt.Content.Parsed.(*event.BeeperAcceptMessageRequestEventContent)
	if !ok {
		log.Error().Type("content_type", evt.Content.Parsed).Msg("Unexpected parsed content type")
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: %T", ErrUnexpectedParsedContentType, evt.Content.Parsed))
	}
	api, ok := sender.Client.(MessageRequestAcceptingNetworkAPI)
	if !ok {
		return EventHandlingResultIgnored.WithMSSError(ErrAcceptMessageRequestNotSupported)
	}
	err := api.HandleMatrixAcceptMessageRequest(ctx, &MatrixAcceptMessageRequest{
		Event:   evt,
		Content: content,
		Portal:  portal,
	})
	if err != nil {
		log.Err(err).Msg("Failed to handle Matrix accept message request")
		return EventHandlingResultFailed.WithMSSError(err)
	}
	if portal.MessageRequest {
		portal.MessageRequest = false
		portal.UpdateBridgeInfo(ctx)
		err = portal.Save(ctx)
		if err != nil {
			log.Err(err).Msg("Failed to save portal after accepting message request")
		}
	}
	return EventHandlingResultSuccess.WithMSS()
}

func (portal *Portal) autoAcceptMessageRequest(
	ctx context.Context, evt *event.Event, sender *UserLogin, origSender *OrigSender, caps *event.RoomFeatures,
) error {
	if !portal.MessageRequest || caps.MessageRequest == nil || caps.MessageRequest.AcceptWithMessage == event.CapLevelFullySupported {
		return nil
	}
	mran, ok := sender.Client.(MessageRequestAcceptingNetworkAPI)
	if !ok {
		return nil
	}
	err := mran.HandleMatrixAcceptMessageRequest(ctx, &MatrixAcceptMessageRequest{
		Event: evt,
		Content: &event.BeeperAcceptMessageRequestEventContent{
			IsImplicit: true,
		},
		Portal:     portal,
		OrigSender: origSender,
	})
	if err != nil {
		return err
	}
	if portal.MessageRequest {
		portal.MessageRequest = false
		portal.UpdateBridgeInfo(ctx)
		err = portal.Save(ctx)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to save portal after accepting message request")
		}
	}
	return nil
}

func (portal *Portal) handleMatrixBlockUser(
	ctx context.Context,
	sender *UserLogin,
	origSender *OrigSender,
	evt *event.Event,
) EventHandlingResult {
	if origSender != nil {
		return EventHandlingResultFailed.WithMSSError(ErrIgnoringBlockUserRelayedUser)
	}
	log := zerolog.Ctx(ctx)
	content, ok := evt.Content.Parsed.(*event.BeeperBlockUserEventContent)
	if !ok {
		log.Error().Type("content_type", evt.Content.Parsed).Msg("Unexpected parsed content type")
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: %T", ErrUnexpectedParsedContentType, evt.Content.Parsed))
	}
	api, ok := sender.Client.(UserBlockingNetworkAPI)
	if !ok {
		return EventHandlingResultIgnored.WithMSSError(ErrBlockUserNotSupported)
	} else if portal.RoomType != database.RoomTypeDM {
		return EventHandlingResultFailed.WithMSSError(ErrNonDMBlockUser)
	}
	err := api.HandleMatrixBlockUser(ctx, &MatrixBlockUser{
		Event:   evt,
		Content: content,
		Portal:  portal,
	})
	if err != nil {
		log.Err(err).Msg("Failed to handle Matrix block user event")
		return EventHandlingResultFailed.WithMSSError(err)
	}

	if portal.UserBlocked != content.Block {
		portal.UserBlocked = content.Block
		portal.UpdateBridgeInfo(ctx)
		err = portal.Save(ctx)
		if err != nil {
			log.Err(err).Msg("Failed to save portal after block event")
		}
	}
	return EventHandlingResultSuccess.WithMSS()
}

func (portal *Portal) handleMatrixDeleteChat(
	ctx context.Context,
	sender *UserLogin,
	origSender *OrigSender,
	evt *event.Event,
) EventHandlingResult {
	if origSender != nil {
		return EventHandlingResultFailed.WithMSSError(ErrIgnoringDeleteChatRelayedUser)
	}
	log := zerolog.Ctx(ctx)
	content, ok := evt.Content.Parsed.(*event.BeeperChatDeleteEventContent)
	if !ok {
		log.Error().Type("content_type", evt.Content.Parsed).Msg("Unexpected parsed content type")
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: %T", ErrUnexpectedParsedContentType, evt.Content.Parsed))
	}
	api, ok := sender.Client.(DeleteChatHandlingNetworkAPI)
	if !ok {
		return EventHandlingResultIgnored.WithMSSError(ErrDeleteChatNotSupported)
	}
	err := api.HandleMatrixDeleteChat(ctx, &MatrixDeleteChat{
		Event:   evt,
		Content: content,
		Portal:  portal,
	})
	if err != nil {
		log.Err(err).Msg("Failed to handle Matrix chat delete")
		return EventHandlingResultFailed.WithMSSError(err)
	}
	if portal.Receiver == "" {
		_, others, err := portal.findOtherLogins(ctx, sender)
		if err != nil {
			log.Err(err).Msg("Failed to check if portal has other logins")
			return EventHandlingResultFailed.WithError(err)
		} else if len(others) > 0 {
			log.Debug().Msg("Not deleting portal after chat delete as other logins are present")
			return EventHandlingResultSuccess
		}
	}
	err = portal.Delete(ctx)
	if err != nil {
		log.Err(err).Msg("Failed to delete portal from database")
		return EventHandlingResultFailed.WithMSSError(err)
	}
	// The event context has likely been canceled by delete, so use a background context for the delete call
	noCancelCtx := log.WithContext(portal.Bridge.BackgroundCtx)
	err = portal.Bridge.Bot.DeleteRoom(noCancelCtx, portal.MXID, false)
	if err != nil {
		log.Err(err).Msg("Failed to delete Matrix room")
		return EventHandlingResultFailed.WithMSSError(err)
	}
	// No MSS here as the portal was deleted
	return EventHandlingResultSuccess
}

func (portal *Portal) handleMatrixMembership(
	ctx context.Context,
	sender *UserLogin,
	origSender *OrigSender,
	evt *event.Event,
	isStateRequest bool,
) EventHandlingResult {
	if evt.StateKey == nil {
		return EventHandlingResultFailed.WithMSSError(ErrInvalidStateKey)
	}
	log := zerolog.Ctx(ctx)
	content, ok := evt.Content.Parsed.(*event.MemberEventContent)
	if !ok {
		log.Error().Type("content_type", evt.Content.Parsed).Msg("Unexpected parsed content type")
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: %T", ErrUnexpectedParsedContentType, evt.Content.Parsed))
	}
	prevContent := &event.MemberEventContent{Membership: event.MembershipLeave}
	if evt.Unsigned.PrevContent != nil {
		_ = evt.Unsigned.PrevContent.ParseRaw(evt.Type)
		prevContent, _ = evt.Unsigned.PrevContent.Parsed.(*event.MemberEventContent)
	}
	log.UpdateContext(func(c zerolog.Context) zerolog.Context {
		return c.
			Str("membership", string(content.Membership)).
			Str("prev_membership", string(prevContent.Membership)).
			Str("target_user_id", evt.GetStateKey())
	})
	targetMXID := id.UserID(*evt.StateKey)
	membershipChangeType := MembershipChangeType{
		From:   prevContent.Membership,
		To:     content.Membership,
		IsSelf: evt.Sender == targetMXID,
	}
	if membershipChangeType.IsSelf && membershipChangeType.To == event.MembershipLeave {
		sender.inPortalCache.Remove(portal.PortalKey)
		if !portal.Bridge.Config.BridgeMatrixLeave {
			log.Debug().Str("prev_membership", string(membershipChangeType.From)).Msg("Dropping leave event")
			return EventHandlingResultSuccess
		}
	}
	api, ok := sender.Client.(MembershipHandlingNetworkAPI)
	if !ok {
		return EventHandlingResultIgnored.WithMSSError(ErrMembershipNotSupported)
	}
	target, err := portal.getTargetUser(ctx, targetMXID)
	if err != nil {
		log.Err(err).Msg("Failed to get member event target")
		return EventHandlingResultFailed.WithMSSError(err)
	}
	targetGhost, _ := target.(*Ghost)
	membershipChange := &MatrixMembershipChange{
		MatrixRoomMeta: MatrixRoomMeta[*event.MemberEventContent]{
			MatrixEventBase: MatrixEventBase[*event.MemberEventContent]{
				Event:      evt,
				Content:    content,
				Portal:     portal,
				OrigSender: origSender,

				InputTransactionID: portal.parseInputTransactionID(origSender, evt),
			},
			IsStateRequest: isStateRequest,
			PrevContent:    prevContent,
		},
		Target: target,
		Type:   membershipChangeType,
	}
	res, err := api.HandleMatrixMembership(ctx, membershipChange)
	if err != nil {
		log.Err(err).Msg("Failed to handle Matrix membership change")
		return EventHandlingResultFailed.WithMSSError(err)
	}
	didRedirectInvite := membershipChangeType == Invite &&
		targetGhost != nil &&
		res != nil &&
		res.RedirectTo != "" &&
		res.RedirectTo != targetGhost.ID
	if didRedirectInvite {
		log.Debug().
			Str("orig_id", string(targetGhost.ID)).
			Str("redirect_id", string(res.RedirectTo)).
			Msg("Invite was redirected to different ghost")
		var redirectGhost *Ghost
		redirectGhost, err = portal.Bridge.GetGhostByID(ctx, res.RedirectTo)
		if err != nil {
			log.Err(err).Msg("Failed to get redirect target ghost")
			return EventHandlingResultFailed.WithError(err)
		}
		if !isStateRequest {
			portal.sendRoomMeta(
				ctx,
				sender.User.DoublePuppet(ctx),
				time.UnixMilli(evt.Timestamp),
				event.StateMember,
				evt.GetStateKey(),
				&event.MemberEventContent{
					Membership: event.MembershipLeave,
					Reason:     fmt.Sprintf("Invite redirected to %s", res.RedirectTo),
				},
				true,
				nil,
			)
		}
		portal.sendRoomMeta(
			ctx,
			sender.User.DoublePuppet(ctx),
			time.UnixMilli(evt.Timestamp),
			event.StateMember,
			redirectGhost.Intent.GetMXID().String(),
			content,
			false,
			nil,
		)
	}
	return EventHandlingResultSuccess.WithMSS().WithSkipStateEcho(didRedirectInvite || (res != nil && res.SkipStateEcho))
}

func makePLChange(old, new int, newIsSet bool) *SinglePowerLevelChange {
	if old == new {
		return nil
	}
	return &SinglePowerLevelChange{OrigLevel: old, NewLevel: new, NewIsSet: newIsSet}
}

func getUniqueKeys[Key comparable, Value any](maps ...map[Key]Value) map[Key]struct{} {
	unique := make(map[Key]struct{})
	for _, m := range maps {
		for k := range m {
			unique[k] = struct{}{}
		}
	}
	return unique
}

func (portal *Portal) handleMatrixPowerLevels(
	ctx context.Context,
	sender *UserLogin,
	origSender *OrigSender,
	evt *event.Event,
	isStateRequest bool,
) EventHandlingResult {
	if evt.StateKey == nil || *evt.StateKey != "" {
		return EventHandlingResultFailed.WithMSSError(ErrInvalidStateKey)
	}
	log := zerolog.Ctx(ctx)
	content, ok := evt.Content.Parsed.(*event.PowerLevelsEventContent)
	if !ok {
		log.Error().Type("content_type", evt.Content.Parsed).Msg("Unexpected parsed content type")
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: %T", ErrUnexpectedParsedContentType, evt.Content.Parsed))
	}
	if content.CreateEvent == nil {
		ars, ok := portal.Bridge.Matrix.(MatrixConnectorWithArbitraryRoomState)
		if ok {
			var err error
			content.CreateEvent, err = ars.GetStateEvent(ctx, portal.MXID, event.StateCreate, "")
			if err != nil {
				return EventHandlingResultFailed.WithMSSError(fmt.Errorf("failed to get create event for power levels: %w", err))
			}
		}
	}
	api, ok := sender.Client.(PowerLevelHandlingNetworkAPI)
	if !ok {
		return EventHandlingResultIgnored.WithMSSError(ErrPowerLevelsNotSupported)
	}
	prevContent := &event.PowerLevelsEventContent{}
	if evt.Unsigned.PrevContent != nil {
		_ = evt.Unsigned.PrevContent.ParseRaw(evt.Type)
		prevContent, _ = evt.Unsigned.PrevContent.Parsed.(*event.PowerLevelsEventContent)
		prevContent.CreateEvent = content.CreateEvent
	}

	plChange := &MatrixPowerLevelChange{
		MatrixRoomMeta: MatrixRoomMeta[*event.PowerLevelsEventContent]{
			MatrixEventBase: MatrixEventBase[*event.PowerLevelsEventContent]{
				Event:      evt,
				Content:    content,
				Portal:     portal,
				OrigSender: origSender,

				InputTransactionID: portal.parseInputTransactionID(origSender, evt),
			},
			IsStateRequest: isStateRequest,
			PrevContent:    prevContent,
		},
		Users:         make(map[id.UserID]*UserPowerLevelChange),
		Events:        make(map[string]*SinglePowerLevelChange),
		UsersDefault:  makePLChange(prevContent.UsersDefault, content.UsersDefault, true),
		EventsDefault: makePLChange(prevContent.EventsDefault, content.EventsDefault, true),
		StateDefault:  makePLChange(prevContent.StateDefault(), content.StateDefault(), content.StateDefaultPtr != nil),
		Invite:        makePLChange(prevContent.Invite(), content.Invite(), content.InvitePtr != nil),
		Kick:          makePLChange(prevContent.Kick(), content.Kick(), content.KickPtr != nil),
		Ban:           makePLChange(prevContent.Ban(), content.Ban(), content.BanPtr != nil),
		Redact:        makePLChange(prevContent.Redact(), content.Redact(), content.RedactPtr != nil),
	}
	for eventType := range getUniqueKeys(content.Events, prevContent.Events) {
		newLevel, hasNewLevel := content.Events[eventType]
		if !hasNewLevel {
			// TODO this doesn't handle state events properly
			newLevel = content.EventsDefault
		}
		if change := makePLChange(prevContent.Events[eventType], newLevel, hasNewLevel); change != nil {
			plChange.Events[eventType] = change
		}
	}
	for user := range getUniqueKeys(content.Users, prevContent.Users) {
		_, hasNewLevel := content.Users[user]
		change := makePLChange(prevContent.GetUserLevel(user), content.GetUserLevel(user), hasNewLevel)
		if change == nil {
			continue
		}
		target, err := portal.getTargetUser(ctx, user)
		if err != nil {
			log.Err(err).Stringer("target_user_id", user).Msg("Failed to get user for power level change")
		} else {
			plChange.Users[user] = &UserPowerLevelChange{
				Target:                 target,
				SinglePowerLevelChange: *change,
			}
		}
	}
	_, err := api.HandleMatrixPowerLevels(ctx, plChange)
	if err != nil {
		log.Err(err).Msg("Failed to handle Matrix power level change")
		return EventHandlingResultFailed.WithMSSError(err)
	}
	return EventHandlingResultSuccess.WithMSS()
}

func (portal *Portal) handleMatrixTombstone(ctx context.Context, evt *event.Event) EventHandlingResult {
	if evt.StateKey == nil || *evt.StateKey != "" || portal.MXID != evt.RoomID {
		return EventHandlingResultIgnored
	}
	log := *zerolog.Ctx(ctx)
	sentByBridge := evt.Sender == portal.Bridge.Bot.GetMXID() || portal.Bridge.IsGhostMXID(evt.Sender)
	var senderUser *User
	var err error
	if !sentByBridge {
		senderUser, err = portal.Bridge.GetUserByMXID(ctx, evt.Sender)
		if err != nil {
			log.Err(err).Msg("Failed to get tombstone sender user")
			return EventHandlingResultFailed.WithError(err)
		}
	}
	content, ok := evt.Content.Parsed.(*event.TombstoneEventContent)
	if !ok {
		log.Error().Type("content_type", evt.Content.Parsed).Msg("Unexpected parsed content type")
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: %T", ErrUnexpectedParsedContentType, evt.Content.Parsed))
	}
	log = log.With().
		Stringer("replacement_room", content.ReplacementRoom).
		Logger()
	if content.ReplacementRoom == "" {
		log.Info().Msg("Received tombstone with no replacement room, cleaning up portal")
		oldRoomID := portal.MXID
		err := portal.RemoveMXID(ctx)
		if err != nil {
			log.Err(err).Msg("Failed to remove portal MXID")
			return EventHandlingResultFailed.WithMSSError(err)
		}
		err = portal.Bridge.Bot.DeleteRoom(ctx, oldRoomID, true)
		if err != nil {
			log.Err(err).Msg("Failed to clean up Matrix room")
			return EventHandlingResultFailed.WithError(err)
		}
		return EventHandlingResultSuccess
	}
	existingMemberEvt, err := portal.Bridge.Matrix.GetMemberInfo(ctx, content.ReplacementRoom, portal.Bridge.Bot.GetMXID())
	if err != nil {
		log.Err(err).Msg("Failed to get member info of bot in replacement room")
		return EventHandlingResultFailed.WithError(err)
	}
	leaveOnError := func() {
		if existingMemberEvt != nil && existingMemberEvt.Membership == event.MembershipJoin {
			return
		}
		log.Debug().Msg("Leaving replacement room with bot after tombstone validation failed")
		_, err = portal.Bridge.Bot.SendState(
			ctx,
			content.ReplacementRoom,
			event.StateMember,
			portal.Bridge.Bot.GetMXID().String(),
			&event.Content{
				Parsed: &event.MemberEventContent{
					Membership: event.MembershipLeave,
					Reason:     fmt.Sprintf("Failed to validate tombstone sent by %s from %s", evt.Sender, evt.RoomID),
				},
			},
			time.Time{},
		)
		if err != nil {
			log.Err(err).Msg("Failed to leave replacement room after tombstone validation failed")
		}
	}
	var via []string
	if senderHS := evt.Sender.Homeserver(); senderHS != "" {
		via = []string{senderHS}
	}
	err = portal.Bridge.Bot.EnsureJoined(ctx, content.ReplacementRoom, EnsureJoinedParams{Via: via})
	if err != nil {
		log.Err(err).Msg("Failed to join replacement room from tombstone")
		return EventHandlingResultFailed.WithError(err)
	}
	if !sentByBridge && !senderUser.Permissions.Admin {
		powers, err := portal.Bridge.Matrix.GetPowerLevels(ctx, content.ReplacementRoom)
		if err != nil {
			log.Err(err).Msg("Failed to get power levels in replacement room")
			leaveOnError()
			return EventHandlingResultFailed.WithError(err)
		}
		if powers.GetUserLevel(evt.Sender) < powers.Invite() {
			log.Warn().Msg("Tombstone sender doesn't have enough power to invite the bot to the replacement room")
			leaveOnError()
			return EventHandlingResultIgnored
		}
	}
	err = portal.UpdateMatrixRoomID(ctx, content.ReplacementRoom, UpdateMatrixRoomIDParams{
		DeleteOldRoom: true,
		FetchInfoVia:  senderUser,
	})
	if errors.Is(err, ErrTargetRoomIsPortal) {
		return EventHandlingResultIgnored
	} else if err != nil {
		return EventHandlingResultFailed.WithError(err)
	}
	return EventHandlingResultSuccess
}

var ErrTargetRoomIsPortal = errors.New("target room is already a portal")
var ErrRoomAlreadyExists = errors.New("this portal already has a room")

type UpdateMatrixRoomIDParams struct {
	SyncDBMetadata     func()
	FailIfMXIDSet      bool
	OverwriteOldPortal bool
	TombstoneOldRoom   bool
	DeleteOldRoom      bool

	RoomCreateAlreadyLocked bool

	FetchInfoVia   *User
	ChatInfo       *ChatInfo
	ChatInfoSource *UserLogin
}

func (portal *Portal) UpdateMatrixRoomID(
	ctx context.Context,
	newRoomID id.RoomID,
	params UpdateMatrixRoomIDParams,
) error {
	if !params.RoomCreateAlreadyLocked {
		portal.roomCreateLock.Lock()
		defer portal.roomCreateLock.Unlock()
	}
	oldRoom := portal.MXID
	if oldRoom == newRoomID {
		return nil
	} else if oldRoom != "" && params.FailIfMXIDSet {
		return ErrRoomAlreadyExists
	}
	err := portal.Bridge.DB.UserPortal.MarkAllNotInSpace(ctx, portal.PortalKey)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to update in_space flag for user portals before updating portal MXID")
	}
	portal.removeInPortalCache(ctx, false)
	log := zerolog.Ctx(ctx)
	portal.Bridge.cacheLock.Lock()
	// Wrap unlock in a sync.OnceFunc because we want to both defer it to catch early returns
	// and unlock it before return if nothing goes wrong.
	unlockCacheLock := sync.OnceFunc(portal.Bridge.cacheLock.Unlock)
	defer unlockCacheLock()
	existingPortal, alreadyExists := portal.Bridge.portalsByMXID[newRoomID]
	if !alreadyExists {
		dbPortal, err := portal.Bridge.DB.Portal.GetByMXID(ctx, newRoomID)
		if err != nil {
			return fmt.Errorf("failed to check if replacement room is a portal: %w", err)
		}
		existingPortal, err = portal.Bridge.loadPortalWithCacheCheck(ctx, dbPortal)
		if err != nil {
			return fmt.Errorf("failed to load existing portal for replacement room: %w", err)
		}
		alreadyExists = existingPortal != nil
	}
	if alreadyExists && !params.OverwriteOldPortal {
		log.Warn().Msg("Replacement room is already a portal, ignoring")
		return ErrTargetRoomIsPortal
	} else if alreadyExists {
		log.Debug().Msg("Replacement room is already a portal, overwriting")
		err = existingPortal.removeMXID(ctx, true)
		if err != nil {
			return fmt.Errorf("failed to clear mxid of existing portal: %w", err)
		}
	}
	portal.MXID = newRoomID
	portal.RoomCreated.Set()
	portal.Bridge.portalsByMXID[portal.MXID] = portal
	if oldRoom != "" && portal.Bridge.portalsByMXID[oldRoom] == portal {
		delete(portal.Bridge.portalsByMXID, oldRoom)
	}
	portal.NameSet = false
	portal.AvatarSet = false
	portal.TopicSet = false
	portal.InSpace = false
	portal.CapState = database.CapabilityState{}
	if params.SyncDBMetadata != nil {
		params.SyncDBMetadata()
	}
	unlockCacheLock()
	portal.updateLogger()

	err = portal.Save(ctx)
	if err != nil {
		log.Err(err).Msg("Failed to save portal in UpdateMatrixRoomID")
		return err
	}
	log.Info().Msg("Successfully followed tombstone and updated portal MXID")
	err = portal.Bridge.DB.UserPortal.MarkAllNotInSpace(ctx, portal.PortalKey)
	if err != nil {
		log.Err(err).Msg("Failed to update in_space flag for user portals after updating portal MXID")
	}
	go portal.addToUserSpaces(ctx)
	if params.FetchInfoVia != nil {
		go portal.updateInfoAfterTombstone(ctx, params.FetchInfoVia)
	} else if params.ChatInfo != nil {
		go portal.UpdateInfo(ctx, params.ChatInfo, params.ChatInfoSource, nil, time.Time{})
	} else if params.ChatInfoSource != nil {
		portal.UpdateCapabilities(ctx, params.ChatInfoSource, true)
		portal.UpdateBridgeInfo(ctx)
	}
	go func() {
		// TODO this might become unnecessary if UpdateInfo starts taking care of it
		_, err = portal.Bridge.Bot.SendState(ctx, portal.MXID, event.StateElementFunctionalMembers, "", &event.Content{
			Parsed: &event.ElementFunctionalMembersContent{
				ServiceMembers: []id.UserID{portal.Bridge.Bot.GetMXID()},
			},
		}, time.Time{})
		if err != nil {
			if err != nil {
				log.Warn().Err(err).Msg("Failed to set service members in new room")
			}
		}
	}()
	if params.TombstoneOldRoom && oldRoom != "" {
		_, err = portal.Bridge.Bot.SendState(ctx, oldRoom, event.StateTombstone, "", &event.Content{
			Parsed: &event.TombstoneEventContent{
				Body:            "Room has been replaced.",
				ReplacementRoom: newRoomID,
			},
		}, time.Now())
		if err != nil {
			log.Err(err).Msg("Failed to send tombstone event to old room")
		}
	}
	if params.DeleteOldRoom && oldRoom != "" {
		go func() {
			err = portal.Bridge.Bot.DeleteRoom(ctx, oldRoom, true)
			if err != nil {
				log.Err(err).Msg("Failed to clean up old Matrix room after updating portal MXID")
			}
		}()
	}
	return nil
}

func (portal *Portal) updateInfoAfterTombstone(ctx context.Context, senderUser *User) {
	log := zerolog.Ctx(ctx)
	logins, err := portal.Bridge.GetUserLoginsInPortal(ctx, portal.PortalKey)
	if err != nil {
		log.Err(err).Msg("Failed to get user logins in portal to sync info")
		return
	}
	var preferredLogin *UserLogin
	for _, login := range logins {
		if !login.Client.IsLoggedIn() {
			continue
		} else if preferredLogin == nil {
			preferredLogin = login
		} else if senderUser != nil && login.User == senderUser {
			preferredLogin = login
		}
	}
	if preferredLogin == nil {
		log.Warn().Msg("No logins found to sync info")
		return
	}
	info, err := preferredLogin.Client.GetChatInfo(ctx, portal)
	if err != nil {
		log.Err(err).Msg("Failed to get chat info")
		return
	}
	log.Info().
		Str("info_source_login", string(preferredLogin.ID)).
		Msg("Fetched info to update portal after tombstone")
	portal.UpdateInfo(ctx, info, preferredLogin, nil, time.Time{})
}

func (portal *Portal) handleMatrixRedaction(
	ctx context.Context, sender *UserLogin, origSender *OrigSender, evt *event.Event,
) EventHandlingResult {
	log := zerolog.Ctx(ctx)
	content, ok := evt.Content.Parsed.(*event.RedactionEventContent)
	if !ok {
		log.Error().Type("content_type", evt.Content.Parsed).Msg("Unexpected parsed content type")
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: %T", ErrUnexpectedParsedContentType, evt.Content.Parsed))
	}
	if evt.Redacts != "" && content.Redacts != evt.Redacts {
		content.Redacts = evt.Redacts
	}
	log.UpdateContext(func(c zerolog.Context) zerolog.Context {
		return c.Stringer("redaction_target_mxid", content.Redacts)
	})
	deletingAPI, deleteOK := sender.Client.(RedactionHandlingNetworkAPI)
	reactingAPI, reactOK := sender.Client.(ReactionHandlingNetworkAPI)
	var redactionTargetReaction *database.Reaction
	redactionTargetMsg, err := portal.Bridge.DB.Message.GetPartByMXID(ctx, content.Redacts)
	if err != nil {
		log.Err(err).Msg("Failed to get redaction target message from database")
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: failed to get redaction target message: %w", ErrDatabaseError, err))
	} else if redactionTargetMsg != nil {
		if !deleteOK {
			log.Debug().Msg("Ignoring message redaction event as network connector doesn't implement RedactionHandlingNetworkAPI")
			return EventHandlingResultIgnored.WithMSSError(ErrRedactionsNotSupported)
		}
		err = deletingAPI.HandleMatrixMessageRemove(ctx, &MatrixMessageRemove{
			MatrixEventBase: MatrixEventBase[*event.RedactionEventContent]{
				Event:      evt,
				Content:    content,
				Portal:     portal,
				OrigSender: origSender,

				InputTransactionID: portal.parseInputTransactionID(origSender, evt),
			},
			TargetMessage: redactionTargetMsg,
		})
	} else if redactionTargetReaction, err = portal.Bridge.DB.Reaction.GetByMXID(ctx, content.Redacts); err != nil {
		log.Err(err).Msg("Failed to get redaction target reaction from database")
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("%w: failed to get redaction target message reaction: %w", ErrDatabaseError, err))
	} else if redactionTargetReaction != nil {
		if !reactOK {
			log.Debug().Msg("Ignoring reaction redaction event as network connector doesn't implement ReactionHandlingNetworkAPI")
			return EventHandlingResultIgnored.WithMSSError(ErrReactionsNotSupported)
		}
		// TODO ignore if sender doesn't match?
		err = reactingAPI.HandleMatrixReactionRemove(ctx, &MatrixReactionRemove{
			MatrixEventBase: MatrixEventBase[*event.RedactionEventContent]{
				Event:      evt,
				Content:    content,
				Portal:     portal,
				OrigSender: origSender,

				InputTransactionID: portal.parseInputTransactionID(origSender, evt),
			},
			TargetReaction: redactionTargetReaction,
		})
	} else if portal.isOutgoingMessagePending(content.Redacts) {
		log.Debug().Msg("Redaction target message is still pending")
		return EventHandlingResultFailed.WithMSSError(fmt.Errorf("redaction %w", ErrTargetMessagePending))
	} else {
		log.Debug().Msg("Redaction target message not found in database")
		return EventHandlingResultIgnored.WithMSS()
	}
	if err != nil {
		log.Err(err).Msg("Failed to handle Matrix redaction")
		return EventHandlingResultFailed.WithMSSError(err)
	}
	if redactionTargetMsg != nil {
		err = portal.Bridge.DB.Message.Delete(ctx, redactionTargetMsg.RowID)
	} else if redactionTargetReaction != nil {
		err = portal.Bridge.DB.Reaction.Delete(ctx, redactionTargetReaction)
	}
	if err != nil {
		log.Err(err).Msg("Failed to delete redacted event from database")
	}
	if redactionTargetMsg != nil && portal.Bridge.Network.GetCapabilities().DeleteAllParts {
		parts, err := portal.Bridge.DB.Message.GetAllPartsByID(ctx, redactionTargetMsg.Room.Receiver, redactionTargetMsg.ID)
		if err != nil {
			log.Err(err).Msg("Failed to get all parts of redacted message from database")
		} else if len(parts) > 0 {
			intent, _ := portal.getIntentForMXID(ctx, evt.Sender)
			if intent == nil {
				intent = portal.Bridge.Bot
			}
			res := portal.redactMessageParts(ctx, parts, intent, time.UnixMilli(evt.Timestamp), "", content.DontRenderPlaceholder)
			if res.Success {
				err = portal.Bridge.DB.Message.DeleteAllParts(ctx, redactionTargetMsg.Room.Receiver, redactionTargetMsg.ID)
				if err != nil {
					log.Err(err).Msg("Failed to delete all parts of redacted message from database")
				}
			}
		}
	}
	return EventHandlingResultSuccess.WithMSS()
}

func (portal *Portal) handleRemoteEvent(ctx context.Context, source *UserLogin, evtType RemoteEventType, evt RemoteEvent) (res EventHandlingResult) {
	log := zerolog.Ctx(ctx)
	if source.deleted.Load() {
		log.Debug().Msg("Dropping event from deleted login")
		return EventHandlingResultIgnored
	}
	if portal.MXID == "" && evtType != RemoteEventChatDelete {
		mcp, ok := evt.(RemoteEventThatMayCreatePortal)
		if !ok || !mcp.ShouldCreatePortal() || !portal.Bridge.Config.PortalCreateFilter.ShouldAllow(source.ID, portal.PortalKey) {
			if infoChange, ok := evt.(RemoteChatInfoChange); ok && evtType == RemoteEventChatInfoChange && portal.ParentKey.ID != "" && portal.updateParentWithoutRoom(ctx, source, infoChange) {
				return portal.callPostHandler(ctx, evt, EventHandlingResultSuccess)
			}
			log.Debug().Msg("Dropping event as portal doesn't exist")
			return EventHandlingResultIgnored
		}
		infoProvider, ok := mcp.(RemoteChatResyncWithInfo)
		var info *ChatInfo
		var err error
		if ok {
			info, err = infoProvider.GetChatInfo(ctx, portal)
			if err != nil {
				log.Err(err).Msg("Failed to get chat info for portal creation from chat resync event")
			}
		}
		bundleProvider, ok := evt.(RemoteChatResyncBackfillBundle)
		var bundle any
		if ok {
			bundle = bundleProvider.GetBundledBackfillData()
		}
		err = portal.createMatrixRoomInLoop(ctx, source, info, bundle, evtType == RemoteEventChatResync)
		if err != nil {
			log.Err(err).Msg("Failed to create portal to handle event")
			return portal.callPostHandler(ctx, evt, EventHandlingResultFailed.WithError(err))
		}
		if evtType == RemoteEventChatResync {
			log.Debug().Msg("Not handling chat resync event further as portal was created by it")
			return portal.callPostHandler(ctx, evt, EventHandlingResultSuccess)
		}
	}

	if preHandler, ok := evt.(RemotePreHandlerWithResult); ok {
		resPtr := preHandler.PreHandleWithResult(ctx, portal)
		if resPtr != nil {
			return *resPtr
		}
	} else if oldPreHandler, ok := evt.(RemotePreHandler); ok {
		oldPreHandler.PreHandle(ctx, portal)
	}
	log.Debug().Msg("Handling remote event")
	switch evtType {
	case RemoteEventUnknown:
		log.Debug().Msg("Ignoring remote event with type unknown")
		res = EventHandlingResultIgnored
	case RemoteEventMessage, RemoteEventMessageUpsert:
		res = portal.handleRemoteMessage(ctx, source, evt.(RemoteMessage))
	case RemoteEventEdit:
		res = portal.handleRemoteEdit(ctx, source, evt.(RemoteEdit))
	case RemoteEventReaction:
		res = portal.handleRemoteReaction(ctx, source, evt.(RemoteReaction))
	case RemoteEventReactionRemove:
		res = portal.handleRemoteReactionRemove(ctx, source, evt.(RemoteReactionRemove))
	case RemoteEventReactionSync:
		res = portal.handleRemoteReactionSync(ctx, source, evt.(RemoteReactionSync))
	case RemoteEventMessageRemove:
		res = portal.handleRemoteMessageRemove(ctx, source, evt.(RemoteMessageRemove))
	case RemoteEventReadReceipt:
		res = portal.handleRemoteReadReceipt(ctx, source, evt.(RemoteReadReceipt))
	case RemoteEventMarkUnread:
		res = portal.handleRemoteMarkUnread(ctx, source, evt.(RemoteMarkUnread))
	case RemoteEventDeliveryReceipt:
		res = portal.handleRemoteDeliveryReceipt(ctx, source, evt.(RemoteDeliveryReceipt))
	case RemoteEventTyping:
		res = portal.handleRemoteTyping(ctx, source, evt.(RemoteTyping))
	case RemoteEventChatInfoChange:
		res = portal.handleRemoteChatInfoChange(ctx, source, evt.(RemoteChatInfoChange))
	case RemoteEventChatResync:
		res = portal.handleRemoteChatResync(ctx, source, evt.(RemoteChatResync))
	case RemoteEventChatDelete:
		res = portal.handleRemoteChatDelete(ctx, source, evt.(RemoteChatDelete))
	case RemoteEventBackfill:
		res = portal.HandleRemoteBackfill(ctx, source, evt.(RemoteBackfill))
	default:
		log.Warn().Msg("Got remote event with unknown type")
	}
	return portal.callPostHandler(ctx, evt, res)
}

func (portal *Portal) callPostHandler(ctx context.Context, evt RemoteEvent, res EventHandlingResult) EventHandlingResult {
	postHandlerWithRes, ok := evt.(RemotePostHandlerWithResult)
	if ok {
		return postHandlerWithRes.PostHandleWithResult(ctx, portal, res)
	}
	postHandler, ok := evt.(RemotePostHandler)
	if ok {
		postHandler.PostHandle(ctx, portal)
	}
	return res
}

func (portal *Portal) ensureFunctionalMember(ctx context.Context, ghost *Ghost) {
	if !ghost.IsBot || portal.RoomType != database.RoomTypeDM || portal.OtherUserID == ghost.ID || portal.MXID == "" {
		return
	}
	ars, ok := portal.Bridge.Matrix.(MatrixConnectorWithArbitraryRoomState)
	if !ok {
		return
	}
	portal.functionalMembersLock.Lock()
	defer portal.functionalMembersLock.Unlock()
	var functionalMembers *event.ElementFunctionalMembersContent
	if portal.functionalMembersCache != nil {
		functionalMembers = portal.functionalMembersCache
	} else {
		evt, err := ars.GetStateEvent(ctx, portal.MXID, event.StateElementFunctionalMembers, "")
		if err != nil && !errors.Is(err, mautrix.MNotFound) {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to get functional members state event")
			return
		}
		functionalMembers = &event.ElementFunctionalMembersContent{}
		if evt != nil {
			evtContent, ok := evt.Content.Parsed.(*event.ElementFunctionalMembersContent)
			if ok && evtContent != nil {
				functionalMembers = evtContent
			}
		}
	}
	// TODO what about non-double-puppeted user ghosts?
	functionalMembers.Add(portal.Bridge.Bot.GetMXID())
	if functionalMembers.Add(ghost.Intent.GetMXID()) {
		_, err := portal.Bridge.Bot.SendState(ctx, portal.MXID, event.StateElementFunctionalMembers, "", &event.Content{
			Parsed: functionalMembers,
		}, time.Time{})
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to update functional members state event")
			return
		}
	}
}

func (portal *Portal) getIntentAndUserMXIDFor(ctx context.Context, sender EventSender, source *UserLogin, otherLogins []*UserLogin, evtType RemoteEventType) (intent MatrixAPI, extraUserID id.UserID, err error) {
	var ghost *Ghost
	if !sender.IsFromMe && sender.ForceDMUser && portal.OtherUserID != "" && sender.Sender != portal.OtherUserID {
		zerolog.Ctx(ctx).Warn().
			Str("original_id", string(sender.Sender)).
			Str("default_other_user", string(portal.OtherUserID)).
			Msg("Overriding event sender with primary other user in DM portal")
		// Ensure the ghost row exists anyway to prevent foreign key errors when saving messages
		// TODO it'd probably be better to override the sender in the saved message, but that's more effort
		_, err = portal.Bridge.GetGhostByID(ctx, sender.Sender)
		if err != nil {
			zerolog.Ctx(ctx).Warn().Err(err).Msg("Failed to get ghost with original user ID")
			return
		}
		sender.Sender = portal.OtherUserID
	}
	if sender.Sender != "" {
		ghost, err = portal.Bridge.GetGhostByID(ctx, sender.Sender)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to get ghost for message sender")
			return
		}
		ghost.UpdateInfoIfNecessary(ctx, source, evtType)
		portal.ensureFunctionalMember(ctx, ghost)
	}
	if sender.IsFromMe {
		intent = source.User.DoublePuppet(ctx)
		if intent != nil {
			return
		}
		extraUserID = source.UserMXID
	} else if sender.SenderLogin != "" && portal.Receiver == "" {
		senderLogin := portal.Bridge.GetCachedUserLoginByID(sender.SenderLogin)
		if senderLogin != nil {
			intent = senderLogin.User.DoublePuppet(ctx)
			if intent != nil {
				return
			}
			extraUserID = senderLogin.UserMXID
		}
	}
	if sender.Sender != "" && portal.Receiver == "" && otherLogins != nil {
		for _, login := range otherLogins {
			if login.Client.IsThisUser(ctx, sender.Sender) {
				intent = login.User.DoublePuppet(ctx)
				if intent != nil {
					return
				}
				extraUserID = login.UserMXID
			}
		}
	}
	if ghost != nil {
		intent = ghost.Intent
	}
	return
}

func (portal *Portal) GetIntentFor(ctx context.Context, sender EventSender, source *UserLogin, evtType RemoteEventType) (MatrixAPI, bool) {
	intent, _, err := portal.getIntentAndUserMXIDFor(ctx, sender, source, nil, evtType)
	if err != nil {
		return nil, false
	}
	if sender.Sender == "" {
		// TODO this is very hacky - we should either insert an empty ghost row automatically
		//      (and not fetch it at runtime) or make the message sender column nullable.
		portal.Bridge.GetGhostByID(ctx, "")
	}
	if intent == nil {
		intent = portal.Bridge.Bot
		if intent == nil {
			panic(fmt.Errorf("bridge bot is nil"))
		}
	}
	return intent, true
}

func (portal *Portal) getRelationMeta(
	ctx context.Context,
	source *UserLogin,
	currentMsgID networkid.MessageID,
	currentMsg *ConvertedMessage,
	isBatchSend bool,
) (replyTo, threadRoot, prevThreadEvent *database.Message) {
	log := zerolog.Ctx(ctx)
	var err error
	if currentMsg.ReplyTo != nil {
		replyTo, err = getTargetMessageWithAltID[database.Message](ctx, source, currentMsg.ReplyTo.MessageID, nil, func(targetMsg networkid.MessageID) (*database.Message, error) {
			msg, err := portal.Bridge.DB.Message.GetFirstOrSpecificPartByID(ctx, portal.Receiver, networkid.MessageOptionalPartID{
				MessageID: targetMsg,
				PartID:    currentMsg.ReplyTo.PartID,
			})
			if msg != nil && msg.HasFakeMXID() {
				log.Debug().
					Str("target_message_id", string(targetMsg)).
					Str("target_part_id", string(msg.PartID)).
					Msg("Ignoring reply target with fake event ID")
				return nil, err
			}
			return msg, err
		})
		if err != nil {
			log.Err(err).Msg("Failed to get reply target message from database")
		} else if replyTo == nil {
			if isBatchSend || portal.Bridge.Config.OutgoingMessageReID {
				// This is somewhat evil
				replyTo = &database.Message{
					ID:       currentMsg.ReplyTo.MessageID,
					PartID:   ptr.Val(currentMsg.ReplyTo.PartID),
					MXID:     portal.Bridge.Matrix.GenerateDeterministicEventID(portal.MXID, portal.PortalKey, currentMsg.ReplyTo.MessageID, ptr.Val(currentMsg.ReplyTo.PartID)),
					Room:     currentMsg.ReplyToRoom,
					SenderID: currentMsg.ReplyToUser,
				}
				if currentMsg.ReplyToLogin != "" && (portal.Receiver == "" || portal.Receiver == currentMsg.ReplyToLogin) {
					userLogin, err := portal.Bridge.GetExistingUserLoginByID(ctx, currentMsg.ReplyToLogin)
					if err != nil {
						log.Err(err).
							Str("reply_to_login", string(currentMsg.ReplyToLogin)).
							Msg("Failed to get reply target user login")
					} else if userLogin != nil {
						replyTo.SenderMXID = userLogin.UserMXID
					}
				} else {
					ghost, err := portal.Bridge.GetGhostByID(ctx, currentMsg.ReplyToUser)
					if err != nil {
						log.Err(err).
							Str("reply_to_user_id", string(currentMsg.ReplyToUser)).
							Msg("Failed to get reply target ghost")
					} else {
						replyTo.SenderMXID = ghost.Intent.GetMXID()
					}
				}
			} else {
				log.Warn().Any("reply_to", *currentMsg.ReplyTo).Msg("Reply target message not found in database")
			}
		}
	}
	if currentMsg.ThreadRoot != nil && *currentMsg.ThreadRoot != currentMsgID {
		threadRoot, err = portal.Bridge.DB.Message.GetFirstThreadMessage(ctx, portal.PortalKey, *currentMsg.ThreadRoot)
		if err != nil {
			log.Err(err).Msg("Failed to get thread root message from database")
		} else if threadRoot == nil {
			if isBatchSend || portal.Bridge.Config.OutgoingMessageReID {
				threadRoot = &database.Message{
					MXID: portal.Bridge.Matrix.GenerateDeterministicEventID(portal.MXID, portal.PortalKey, *currentMsg.ThreadRoot, ""),
				}
			} else {
				log.Warn().Str("thread_root", string(*currentMsg.ThreadRoot)).Msg("Thread root message not found in database")
			}
		} else if prevThreadEvent, err = portal.Bridge.DB.Message.GetLastThreadMessage(ctx, portal.PortalKey, *currentMsg.ThreadRoot); err != nil {
			log.Err(err).Msg("Failed to get last thread message from database")
		}
		if prevThreadEvent == nil {
			prevThreadEvent = ptr.Clone(threadRoot)
		}
	}
	return
}

func (portal *Portal) applyRelationMeta(ctx context.Context, content *event.MessageEventContent, replyTo, threadRoot, prevThreadEvent *database.Message) {
	if content.Mentions == nil {
		content.Mentions = &event.Mentions{}
	}
	if threadRoot != nil && prevThreadEvent != nil {
		content.GetRelatesTo().SetThread(threadRoot.MXID, prevThreadEvent.MXID)
	}
	if replyTo != nil {
		crossRoom := !replyTo.Room.IsEmpty() && replyTo.Room != portal.PortalKey
		if !crossRoom || portal.Bridge.Config.CrossRoomReplies {
			content.GetRelatesTo().SetReplyTo(replyTo.MXID)
		}
		if crossRoom && portal.Bridge.Config.CrossRoomReplies {
			targetPortal, err := portal.Bridge.GetExistingPortalByKey(ctx, replyTo.Room)
			if err != nil {
				zerolog.Ctx(ctx).Err(err).
					Object("target_portal_key", replyTo.Room).
					Msg("Failed to get cross-room reply portal")
			} else if targetPortal == nil || targetPortal.MXID == "" {
				zerolog.Ctx(ctx).Warn().
					Object("target_portal_key", replyTo.Room).
					Msg("Cross-room reply portal not found")
			} else {
				content.RelatesTo.InReplyTo.UnstableRoomID = targetPortal.MXID
			}
		}
		content.Mentions.Add(replyTo.SenderMXID)
	}
}

func (portal *Portal) sendRemoteEventToMatrix(
	ctx context.Context,
	source *UserLogin,
	intent MatrixAPI,
	eventType event.Type,
	content *event.Content,
	extra *MatrixSendExtra,
) (*mautrix.RespSendEvent, error) {
	portal.cutOffLongMessage(ctx, content)
	retryContent := *content
	resp, err := intent.SendMessage(ctx, portal.MXID, eventType, content, extra)
	if err == nil || source == nil {
		return resp, err
	}
	handler, ok := source.Client.(MatrixSendErrorHandlingNetworkAPI)
	if !ok || !handler.HandleMatrixSendError(ctx, &MatrixSendError{
		Portal:    portal,
		Intent:    intent,
		EventType: eventType,
		Err:       err,
	}) {
		return resp, err
	}
	zerolog.Ctx(ctx).Debug().AnErr("original_error", err).Msg("Retrying Matrix send after network connector handled error")
	return intent.SendMessage(ctx, portal.MXID, eventType, &retryContent, extra)
}

func jsonSize(val any) int {
	data, err := canonicaljson.Marshal(val)
	if err != nil {
		return 0
	}
	return len(data)
}

func messageContentSize(content *event.Content, msg *event.MessageEventContent) int {
	// Mentions are counted twice, because encryption.plaintext_mentions copies them outside the ciphertext
	return jsonSize(content) + jsonSize(msg.Mentions)
}

func truncateMessageText(text string, maxLen int, isHTML bool) string {
	if maxLen <= 0 {
		return ""
	} else if len(text) <= maxLen {
		return text
	}
	for maxLen > 0 && !utf8.RuneStart(text[maxLen]) {
		maxLen--
	}
	text = text[:maxLen]
	if isHTML {
		lastTagEnd := strings.LastIndexByte(text, '>')
		if idx := strings.LastIndexByte(text, '<'); idx > lastTagEnd {
			text = text[:idx]
		} else if idx = strings.LastIndexByte(text, '&'); idx > lastTagEnd && idx > strings.LastIndexByte(text, ';') {
			text = text[:idx]
		}
	}
	return text
}

func cutOffMessageText(text string, excess int, suffix string, isHTML bool) string {
	return truncateMessageText(text, len(text)-excess-jsonSize(suffix), isHTML) + suffix
}

func (portal *Portal) cutOffLongMessage(ctx context.Context, content *event.Content) {
	msg, ok := content.Parsed.(*event.MessageEventContent)
	if !ok {
		return
	}
	limit := 48000
	if limiter, ok := portal.Bridge.Matrix.(MatrixConnectorWithEventSizeLimit); ok {
		limit = limiter.GetEventSizeLimit(ctx, portal.MXID)
	}
	origSize := messageContentSize(content, msg)
	if origSize <= limit {
		return
	}
	textContent := msg
	if msg.NewContent != nil {
		textContent = msg.NewContent
	} else if msg.MSC4553Forwarded != nil {
		msg.MinimizeForwardedFallback()
		if newSize := messageContentSize(content, msg); newSize <= limit {
			zerolog.Ctx(ctx).Debug().
				Int("original_size", origSize).
				Int("new_size", newSize).
				Msg("Cut off forwarded message fallback header to fit within event size limit")
			return
		}
		textContent = msg.MSC4553Forwarded.Content
	}
	for _, mentions := range []*event.Mentions{msg.Mentions, textContent.Mentions} {
		if mentions != nil {
			mentions.UserIDs = slices.DeleteFunc(mentions.UserIDs, portal.Bridge.IsGhostMXID)
		}
	}
	if textContent.FormattedBody != "" && len(textContent.Body) > 500 {
		textContent.Body = truncateMessageText(textContent.Body, 500, false) + "[...]"
	}
	previews := len(textContent.BeeperLinkPreviews) + len(textContent.LinkPreviews)
	for len(textContent.BeeperLinkPreviews) > 0 && messageContentSize(content, msg) > limit {
		textContent.BeeperLinkPreviews = textContent.BeeperLinkPreviews[:len(textContent.BeeperLinkPreviews)-1]
	}
	for len(textContent.LinkPreviews) > 0 && messageContentSize(content, msg) > limit {
		textContent.LinkPreviews = textContent.LinkPreviews[:len(textContent.LinkPreviews)-1]
	}
	if excess := messageContentSize(content, msg) - limit; excess > 0 {
		if textContent.FormattedBody != "" {
			textContent.FormattedBody = cutOffMessageText(textContent.FormattedBody, excess, "<br><em>[long message cut off]</em>", true)
		} else {
			textContent.Body = cutOffMessageText(textContent.Body, excess, "\n\n[long message cut off]", false)
		}
	}
	newSize := messageContentSize(content, msg)
	evt := zerolog.Ctx(ctx).Warn().
		Int("original_size", origSize).
		Int("new_size", newSize).
		Int("dropped_link_previews", previews-len(textContent.BeeperLinkPreviews)-len(textContent.LinkPreviews))
	if newSize > limit {
		evt = evt.
			Int("limit", limit).
			Int("body_size", len(textContent.Body)).
			Int("formatted_body_size", len(textContent.FormattedBody)).
			Int("link_previews_size", jsonSize(msg.BeeperLinkPreviews)).
			Int("mentions_size", jsonSize(msg.Mentions)).
			Int("extra_size", jsonSize(content.Raw)).
			Bool("is_edit", msg.NewContent != nil)
		if msg.NewContent != nil {
			evt = evt.
				Int("outer_body_size", len(msg.Body)).
				Int("outer_formatted_body_size", len(msg.FormattedBody)).
				Int("new_content_link_previews_size", jsonSize(msg.NewContent.BeeperLinkPreviews)).
				Int("new_content_mentions_size", jsonSize(msg.NewContent.Mentions))
		}
	}
	evt.Msg("Cut off message content that was too large for a Matrix event")
}

func (portal *Portal) addPowerLevelContext(ctx context.Context, evt *zerolog.Event, sender id.UserID, evtType event.Type) {
	pl, err := portal.Bridge.Matrix.GetPowerLevels(ctx, portal.MXID)
	if err != nil {
		evt.AnErr("power_levels_error", err)
	}
	if pl == nil {
		return
	}
	evt.Bool("power_levels_partial", err != nil).
		Int("sender_power_level", pl.GetUserLevel(sender)).
		Int("users_default", pl.UsersDefault).
		Int("events_default", pl.EventsDefault).
		Int("required_power_level", pl.GetEventLevel(evtType)).
		Int("encrypted_power_level", pl.GetEventLevel(event.EventEncrypted))
}

func (portal *Portal) sendConvertedMessage(
	ctx context.Context,
	source *UserLogin,
	id networkid.MessageID,
	intent MatrixAPI,
	senderID networkid.UserID,
	converted *ConvertedMessage,
	ts time.Time,
	streamOrder int64,
	logContext func(*zerolog.Event) *zerolog.Event,
	save bool,
) ([]*database.Message, EventHandlingResult) {
	if logContext == nil {
		logContext = func(e *zerolog.Event) *zerolog.Event {
			return e
		}
	}
	log := zerolog.Ctx(ctx)
	replyTo, threadRoot, prevThreadEvent := portal.getRelationMeta(
		ctx, source, id, converted, false,
	)
	output := make([]*database.Message, 0, len(converted.Parts))
	var errorList []error
	for i, part := range converted.Parts {
		if ctx.Err() != nil {
			errorList = append(errorList, ctx.Err())
			break
		}
		portal.applyRelationMeta(ctx, part.Content, replyTo, threadRoot, prevThreadEvent)
		part.Content.BeeperDisappearingTimer = converted.Disappear.ToEventContent()
		dbMessage := &database.Message{
			ID:               id,
			PartID:           part.ID,
			Room:             portal.PortalKey,
			SenderID:         senderID,
			SenderMXID:       intent.GetMXID(),
			Timestamp:        ts,
			ThreadRoot:       ptr.Val(converted.ThreadRoot),
			ReplyTo:          ptr.Val(converted.ReplyTo),
			Metadata:         part.DBMetadata,
			IsDoublePuppeted: intent.IsDoublePuppet(),
		}
		if part.DontBridge {
			dbMessage.SetFakeMXID()
			logContext(log.Debug()).
				Stringer("event_id", dbMessage.MXID).
				Str("part_id", string(part.ID)).
				Msg("Not bridging message part with DontBridge flag to Matrix")
		} else {
			resp, err := portal.sendRemoteEventToMatrix(ctx, source, intent, part.Type, &event.Content{
				Parsed: part.Content,
				Raw:    part.Extra,
			}, &MatrixSendExtra{
				Timestamp:   ts,
				MessageMeta: dbMessage,
				StreamOrder: streamOrder,
				PartIndex:   i,
			})
			if err != nil {
				logEvt := logContext(log.Err(err)).Str("part_id", string(part.ID))
				if errors.Is(err, mautrix.MForbidden) {
					portal.addPowerLevelContext(ctx, logEvt, intent.GetMXID(), part.Type)
				}
				logEvt.Msg("Failed to send message part to Matrix")
				errorList = append(errorList, fmt.Errorf("failed to send message part to Matrix: %w", err))
				continue
			}
			logContext(log.Debug()).
				Stringer("event_id", resp.EventID).
				Str("part_id", string(part.ID)).
				Msg("Sent message part to Matrix")
			dbMessage.MXID = resp.EventID
		}
		if save {
			err := portal.Bridge.DB.Message.Insert(ctx, dbMessage)
			if err != nil {
				logContext(log.Err(err)).Str("part_id", string(part.ID)).Msg("Failed to save message part to database")
				errorList = append(errorList, fmt.Errorf("%w: failed to save message part to database: %w", ErrDatabaseError, err))
			}
		}
		if converted.Disappear.Type != event.DisappearingTypeNone && !dbMessage.HasFakeMXID() {
			if converted.Disappear.Type == event.DisappearingTypeAfterSend && converted.Disappear.DisappearAt.IsZero() {
				converted.Disappear.DisappearAt = dbMessage.Timestamp.Add(converted.Disappear.Timer)
			}
			portal.Bridge.DisappearLoop.Add(ctx, &database.DisappearingMessage{
				RoomID:              portal.MXID,
				EventID:             dbMessage.MXID,
				Timestamp:           dbMessage.Timestamp,
				DisappearingSetting: converted.Disappear,
			})
		}
		if prevThreadEvent != nil && !dbMessage.HasFakeMXID() {
			prevThreadEvent = dbMessage
		}
		output = append(output, dbMessage)
	}
	if len(errorList) > 0 {
		return output, EventHandlingResultFailed.WithError(errors.Join(errorList...))
	}
	return output, EventHandlingResultSuccess
}

func (portal *Portal) checkPendingMessage(ctx context.Context, evt RemoteMessage) (bool, *database.Message) {
	evtWithTxn, ok := evt.(RemoteMessageWithTransactionID)
	if !ok {
		return false, nil
	}
	txnID := evtWithTxn.GetTransactionID()
	if txnID == "" {
		return false, nil
	}
	portal.outgoingMessagesLock.Lock()
	defer portal.outgoingMessagesLock.Unlock()
	pending, ok := portal.outgoingMessages[txnID]
	if !ok {
		return false, nil
	} else if pending.ignore {
		return true, nil
	}
	delete(portal.outgoingMessages, txnID)
	pending.db.ID = evt.GetID()
	if pending.db.SenderID == "" {
		pending.db.SenderID = evt.GetSender().Sender
	}
	evtWithTimestamp, ok := evt.(RemoteEventWithTimestamp)
	if ok {
		ts := evtWithTimestamp.GetTimestamp()
		if !ts.IsZero() {
			pending.db.Timestamp = ts
		}
	}
	var statusErr error
	saveMessage := true
	if pending.handle != nil {
		saveMessage, statusErr = pending.handle(evt, pending.db)
	}
	if saveMessage {
		if portal.Bridge.Config.OutgoingMessageReID {
			pending.db.MXID = portal.Bridge.Matrix.GenerateDeterministicEventID(portal.MXID, portal.PortalKey, pending.db.ID, pending.db.PartID)
		}
		// Hack to ensure the ghost row exists
		// TODO move to better place (like login)
		portal.Bridge.GetGhostByID(ctx, pending.db.SenderID)
		err := portal.Bridge.DB.Message.Insert(ctx, pending.db)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to save message to database after receiving remote echo")
		} else {
			portal.scheduleOutgoingDisappearingMessage(ctx, pending.db, pending.disappearSetting)
		}
	}
	if !errors.Is(statusErr, ErrNoStatus) {
		if statusErr != nil {
			portal.sendErrorStatus(ctx, pending.evt, statusErr)
		} else {
			portal.sendSuccessStatus(ctx, pending.evt, getStreamOrder(evt), pending.evt.ID, nil)
		}
	}
	zerolog.Ctx(ctx).Debug().Stringer("event_id", pending.evt.ID).Msg("Received remote echo for message")
	return true, pending.db
}

func (portal *Portal) handleRemoteUpsert(ctx context.Context, source *UserLogin, evt RemoteMessageUpsert, existing []*database.Message) (handleRes EventHandlingResult, continueHandling bool) {
	log := zerolog.Ctx(ctx)
	intent, ok := portal.GetIntentFor(ctx, evt.GetSender(), source, RemoteEventMessageUpsert)
	if !ok {
		return
	}
	res, err := evt.HandleExisting(ctx, portal, intent, existing)
	if err != nil {
		log.Err(err).Msg("Failed to handle existing message in upsert event after receiving remote echo")
	} else {
		handleRes = EventHandlingResultSuccess
	}
	if res.SaveParts {
		for _, part := range existing {
			err = portal.Bridge.DB.Message.Update(ctx, part)
			if err != nil {
				log.Err(err).Str("part_id", string(part.PartID)).Msg("Failed to update message part in database")
				handleRes = EventHandlingResultFailed.WithError(err)
			}
		}
	}
	if len(res.SubEvents) > 0 {
		for _, subEvt := range res.SubEvents {
			subType := subEvt.GetType()
			log := portal.Log.With().
				Str("source_id", string(source.ID)).
				Str("action", "handle remote subevent").
				Stringer("bridge_evt_type", subType).
				Logger()
			subRes := portal.handleRemoteEvent(log.WithContext(ctx), source, subType, subEvt)
			if !subRes.Success {
				handleRes.Success = false
			}
		}
	}
	continueHandling = res.ContinueMessageHandling
	return
}

func (portal *Portal) handleRemoteMessage(ctx context.Context, source *UserLogin, evt RemoteMessage) (res EventHandlingResult) {
	log := zerolog.Ctx(ctx)
	upsertEvt, isUpsert := evt.(RemoteMessageUpsert)
	isUpsert = isUpsert && evt.GetType() == RemoteEventMessageUpsert
	if wasPending, dbMessage := portal.checkPendingMessage(ctx, evt); wasPending {
		if isUpsert && dbMessage != nil {
			res, _ = portal.handleRemoteUpsert(ctx, source, upsertEvt, []*database.Message{dbMessage})
		} else {
			res = EventHandlingResultIgnored
		}
		return
	}
	existing, err := portal.Bridge.DB.Message.GetAllPartsByID(ctx, portal.Receiver, evt.GetID())
	if err != nil {
		log.Err(err).Msg("Failed to check if message is a duplicate")
	} else if len(existing) > 0 {
		if isUpsert {
			var continueHandling bool
			res, continueHandling = portal.handleRemoteUpsert(ctx, source, upsertEvt, existing)
			if continueHandling {
				log.Debug().Msg("Upsert handler said to continue message handling normally")
			} else {
				return res
			}
		} else {
			log.Debug().Stringer("existing_mxid", existing[0].MXID).Msg("Ignoring duplicate message")
			return EventHandlingResultIgnored
		}
	}
	intent, ok := portal.GetIntentFor(ctx, evt.GetSender(), source, RemoteEventMessage)
	if !ok {
		return EventHandlingResultFailed.WithError(ErrFailedToGetIntent)
	}
	ts := getEventTS(evt)
	converted, err := evt.ConvertMessage(ctx, portal, intent)
	if err != nil {
		if errors.Is(err, ErrIgnoringRemoteEvent) {
			log.Debug().Err(err).Msg("Remote message handling was cancelled by convert function")
			return EventHandlingResultIgnored
		} else {
			log.Err(err).Msg("Failed to convert remote message")
			portal.sendRemoteErrorNotice(ctx, intent, err, ts, "message")
			return EventHandlingResultFailed.WithError(err)
		}
	}
	_, res = portal.sendConvertedMessage(ctx, source, evt.GetID(), intent, evt.GetSender().Sender, converted, ts, getStreamOrder(evt), nil, true)
	if portal.currentlyTypingGhosts.Pop(intent.GetMXID()) {
		err = intent.MarkTyping(ctx, portal.MXID, TypingTypeText, 0)
		if err != nil {
			log.Warn().Err(err).Msg("Failed to send stop typing event after bridging message")
		}
	}
	return
}

func (portal *Portal) sendRemoteErrorNotice(ctx context.Context, intent MatrixAPI, err error, ts time.Time, evtTypeName string) {
	resp, sendErr := intent.SendMessage(ctx, portal.MXID, event.EventMessage, &event.Content{
		Parsed: &event.MessageEventContent{
			MsgType:  event.MsgNotice,
			Body:     fmt.Sprintf("An error occurred while processing an incoming %s", evtTypeName),
			Mentions: &event.Mentions{},
		},
		Raw: map[string]any{
			"fi.mau.bridge.internal_error": err.Error(),
		},
	}, &MatrixSendExtra{
		Timestamp: ts,
	})
	if sendErr != nil {
		zerolog.Ctx(ctx).Err(sendErr).Msg("Failed to send error notice after remote event handling failed")
	} else {
		zerolog.Ctx(ctx).Debug().Stringer("event_id", resp.EventID).Msg("Sent error notice after remote event handling failed")
	}
}

func (portal *Portal) handleRemoteEdit(ctx context.Context, source *UserLogin, evt RemoteEdit) EventHandlingResult {
	log := zerolog.Ctx(ctx)
	var existing []*database.Message
	if bundledEvt, ok := evt.(RemoteEventWithBundledParts); ok {
		existing = bundledEvt.GetTargetDBMessage()
	}
	bundled := existing != nil
	if !bundled {
		var err error
		existing, err = portal.getAllTargetMessageParts(ctx, source, evt)
		if err != nil {
			log.Err(err).Msg("Failed to get edit target message")
			return EventHandlingResultFailed.WithError(err)
		}
	}
	if len(existing) == 0 || (!bundled && existing[0].Room != portal.PortalKey) {
		log.Warn().Msg("Edit target message not found")
		return EventHandlingResultIgnored
	}
	var intent MatrixAPI
	if evt.GetSender().ForceEditOrigSender {
		var err error
		intent, err = portal.getIntentForMXID(ctx, existing[0].SenderMXID)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to get intent for edit message sender")
			return EventHandlingResultFailed.WithError(ErrFailedToGetIntent)
		} else if intent == nil {
			zerolog.Ctx(ctx).Debug().Msg("Intent not found for edit message")
			return EventHandlingResultFailed.WithError(ErrFailedToGetIntent)
		}
	} else {
		var ok bool
		intent, ok = portal.GetIntentFor(ctx, evt.GetSender(), source, RemoteEventEdit)
		if !ok {
			return EventHandlingResultFailed.WithError(ErrFailedToGetIntent)
		} else if intent.GetMXID() != existing[0].SenderMXID {
			log.Warn().
				Stringer("edit_sender_mxid", intent.GetMXID()).
				Stringer("original_sender_mxid", existing[0].SenderMXID).
				Msg("Not bridging edit: sender doesn't match original message sender")
			return EventHandlingResultIgnored
		}
	}
	ts := getEventTS(evt)
	converted, err := evt.ConvertEdit(ctx, portal, intent, existing)
	if errors.Is(err, ErrIgnoringRemoteEvent) {
		log.Debug().Err(err).Msg("Remote edit handling was cancelled by convert function")
		return EventHandlingResultIgnored
	} else if err != nil {
		log.Err(err).Msg("Failed to convert remote edit")
		portal.sendRemoteErrorNotice(ctx, intent, err, ts, "edit")
		return EventHandlingResultFailed.WithError(err)
	}
	res := portal.sendConvertedEdit(ctx, source, existing[0].ID, evt.GetSender().Sender, converted, intent, ts, getStreamOrder(evt))
	if portal.currentlyTypingGhosts.Pop(intent.GetMXID()) {
		err = intent.MarkTyping(ctx, portal.MXID, TypingTypeText, 0)
		if err != nil {
			log.Warn().Err(err).Msg("Failed to send stop typing event after bridging edit")
		}
	}
	return res
}

func (portal *Portal) sendConvertedEdit(
	ctx context.Context,
	source *UserLogin,
	targetID networkid.MessageID,
	senderID networkid.UserID,
	converted *ConvertedEdit,
	intent MatrixAPI,
	ts time.Time,
	streamOrder int64,
) EventHandlingResult {
	log := zerolog.Ctx(ctx)
	var errorList []error
	updatedParts := make([]*database.Message, 0, len(converted.ModifiedParts))
	for i, part := range converted.ModifiedParts {
		if part.Content.Mentions == nil {
			part.Content.Mentions = &event.Mentions{}
		}
		overrideMXID := true
		if part.Part.Room != portal.PortalKey {
			part.Part.Room = portal.PortalKey
		} else if !part.Part.HasFakeMXID() {
			part.Content.SetEdit(part.Part.MXID)
			overrideMXID = false
			if part.NewMentions != nil {
				part.Content.Mentions = part.NewMentions
			} else {
				part.Content.Mentions = &event.Mentions{}
			}
		}
		if part.TopLevelExtra == nil {
			part.TopLevelExtra = make(map[string]any)
		}
		if part.Extra != nil {
			part.TopLevelExtra["m.new_content"] = part.Extra
		}
		wrappedContent := &event.Content{
			Parsed: part.Content,
			Raw:    part.TopLevelExtra,
		}
		if !part.DontBridge {
			portal.cutOffLongMessage(ctx, wrappedContent)
			resp, err := intent.SendMessage(ctx, portal.MXID, part.Type, wrappedContent, &MatrixSendExtra{
				Timestamp:   ts,
				MessageMeta: part.Part,
				StreamOrder: streamOrder,
				PartIndex:   i,
			})
			if err != nil {
				log.Err(err).Stringer("part_mxid", part.Part.MXID).Msg("Failed to edit message part")
				errorList = append(errorList, fmt.Errorf("failed to edit message part: %w", err))
				continue
			} else {
				log.Debug().
					Stringer("event_id", resp.EventID).
					Str("part_id", string(part.Part.ID)).
					Msg("Sent message part edit to Matrix")
				if overrideMXID {
					part.Part.MXID = resp.EventID
				}
			}
		}
		updatedParts = append(updatedParts, part.Part)
	}
	deletedParts := make([]int64, 0, len(converted.DeletedParts))
	for _, part := range converted.DeletedParts {
		redactContent := &event.Content{
			Parsed: &event.RedactionEventContent{
				Redacts: part.MXID,
			},
		}
		resp, err := intent.SendMessage(ctx, portal.MXID, event.EventRedaction, redactContent, &MatrixSendExtra{
			Timestamp: ts,
		})
		if err != nil {
			log.Err(err).Stringer("part_mxid", part.MXID).Msg("Failed to redact message part deleted in edit")
			errorList = append(errorList, fmt.Errorf("failed to redact message part deleted in edit: %w", err))
		} else {
			log.Debug().
				Stringer("redaction_event_id", resp.EventID).
				Stringer("redacted_event_id", part.MXID).
				Str("part_id", string(part.ID)).
				Msg("Sent redaction of message part to Matrix")
		}
		deletedParts = append(deletedParts, part.RowID)
	}
	var addedParts []*database.Message
	if converted.AddedParts != nil {
		var res EventHandlingResult
		addedParts, res = portal.sendConvertedMessage(ctx, source, targetID, intent, senderID, converted.AddedParts, ts, streamOrder, nil, false)
		if !res.Success {
			errorList = append(errorList, res.Error)
		}
	}
	saveErr := portal.Bridge.DB.DoTxn(ctx, nil, func(ctx context.Context) error {
		for _, part := range updatedParts {
			err := portal.Bridge.DB.Message.Update(ctx, part)
			if err != nil {
				return fmt.Errorf("failed to update row %d (part %q) in database: %w", part.RowID, part.PartID, err)
			}
		}
		for _, rowID := range deletedParts {
			err := portal.Bridge.DB.Message.Delete(ctx, rowID)
			if err != nil {
				return fmt.Errorf("failed to delete row %d in database: %w", rowID, err)
			}
		}
		for _, part := range addedParts {
			err := portal.Bridge.DB.Message.Insert(ctx, part)
			if err != nil {
				return fmt.Errorf("failed to insert added part %q in database: %w", part.PartID, err)
			}
		}
		return nil
	})
	if saveErr != nil {
		errorList = append(errorList, fmt.Errorf("%w: %w", ErrDatabaseError, saveErr))
	}
	if len(errorList) > 0 {
		return EventHandlingResultFailed.WithError(errors.Join(errorList...))
	}
	return EventHandlingResultSuccess
}

func getTargetMessageWithAltID[V any, T *V | []*V](
	ctx context.Context,
	source *UserLogin,
	targetMsg networkid.MessageID,
	evt RemoteEventWithTargetMessage,
	getter func(targetMsg networkid.MessageID) (T, error),
) (T, error) {
	if targetMsg == "" {
		targetMsg = evt.GetTargetMessage()
	}
	res, err := getter(targetMsg)
	if err != nil || res != nil {
		return res, err
	}
	af, ok := source.Client.(AltTargetFindingNetworkAPI)
	if !ok {
		return nil, nil
	}
	alts, err := af.FindAltTargetMessage(ctx, targetMsg, evt)
	if err != nil {
		return nil, fmt.Errorf("failed to get alt target message IDs: %w", err)
	}
	for _, alt := range alts {
		res, err = getter(alt)
		if err != nil {
			return nil, err
		} else if res != nil {
			zerolog.Ctx(ctx).Debug().Str("alt_target_message_id", string(alt)).Msg("Found target message with alternate ID")
			return res, nil
		}
	}
	return nil, nil
}

func (portal *Portal) getTargetMessagePart(ctx context.Context, source *UserLogin, evt RemoteEventWithTargetMessage) (*database.Message, error) {
	return getTargetMessageWithAltID[database.Message](ctx, source, "", evt, func(targetMsg networkid.MessageID) (*database.Message, error) {
		if partTargeter, ok := evt.(RemoteEventWithTargetPart); ok {
			return portal.Bridge.DB.Message.GetPartByID(ctx, portal.Receiver, targetMsg, partTargeter.GetTargetMessagePart())
		}
		return portal.Bridge.DB.Message.GetFirstPartByID(ctx, portal.Receiver, targetMsg)
	})
}

func (portal *Portal) getAllTargetMessageParts(ctx context.Context, source *UserLogin, evt RemoteEventWithTargetMessage) ([]*database.Message, error) {
	return getTargetMessageWithAltID[database.Message](ctx, source, "", evt, func(targetMsg networkid.MessageID) ([]*database.Message, error) {
		return portal.Bridge.DB.Message.GetAllPartsByID(ctx, portal.Receiver, targetMsg)
	})
}

func (portal *Portal) getTargetReaction(ctx context.Context, source *UserLogin, evt RemoteReactionRemove) (*database.Reaction, error) {
	return getTargetMessageWithAltID[database.Reaction](ctx, source, "", evt, func(targetMsg networkid.MessageID) (*database.Reaction, error) {
		if partTargeter, ok := evt.(RemoteEventWithTargetPart); ok {
			return portal.Bridge.DB.Reaction.GetByID(ctx, portal.Receiver, targetMsg, partTargeter.GetTargetMessagePart(), evt.GetSender().Sender, evt.GetRemovedEmojiID())
		}
		return portal.Bridge.DB.Reaction.GetByIDWithoutMessagePart(ctx, portal.Receiver, targetMsg, evt.GetSender().Sender, evt.GetRemovedEmojiID())
	})
}

func getEventTS(evt RemoteEvent) time.Time {
	if tsProvider, ok := evt.(RemoteEventWithTimestamp); ok {
		return tsProvider.GetTimestamp()
	}
	return time.Now()
}

func getStreamOrder(evt RemoteEvent) int64 {
	if streamProvider, ok := evt.(RemoteEventWithStreamOrder); ok {
		return streamProvider.GetStreamOrder()
	}
	return 0
}

func (portal *Portal) handleRemoteReactionSync(ctx context.Context, source *UserLogin, evt RemoteReactionSync) EventHandlingResult {
	log := zerolog.Ctx(ctx)
	eventTS := getEventTS(evt)
	targetMessage, err := portal.getTargetMessagePart(ctx, source, evt)
	if err != nil {
		log.Err(err).Msg("Failed to get target message for reaction")
		return EventHandlingResultFailed.WithError(err)
	} else if targetMessage == nil || targetMessage.Room != portal.PortalKey {
		// TODO use deterministic event ID as target if applicable?
		log.Warn().Msg("Target message for reaction not found")
		return EventHandlingResultIgnored
	} else if targetMessage.HasFakeMXID() {
		log.Debug().Msg("Target message for reaction has fake mxid")
		return EventHandlingResultIgnored
	}
	var existingReactions []*database.Reaction
	if _, ok := evt.(RemoteEventWithTargetPart); ok {
		existingReactions, err = portal.Bridge.DB.Reaction.GetAllToMessagePart(ctx, portal.Receiver, targetMessage.ID, targetMessage.PartID)
	} else {
		existingReactions, err = portal.Bridge.DB.Reaction.GetAllToMessage(ctx, portal.Receiver, targetMessage.ID)
	}
	if err != nil {
		log.Err(err).Msg("Failed to get existing reactions for reaction sync")
		return EventHandlingResultFailed.WithError(err)
	}
	existing := make(map[networkid.UserID]map[networkid.EmojiID]*database.Reaction)
	for _, existingReaction := range existingReactions {
		if existing[existingReaction.SenderID] == nil {
			existing[existingReaction.SenderID] = make(map[networkid.EmojiID]*database.Reaction)
		}
		existing[existingReaction.SenderID][existingReaction.EmojiID] = existingReaction
	}

	doAddReaction := func(new *BackfillReaction, intent MatrixAPI) {
		if intent == nil {
			var ok bool
			intent, ok = portal.GetIntentFor(ctx, new.Sender, source, RemoteEventReactionSync)
			if !ok {
				return
			}
		}
		portal.sendConvertedReaction(
			ctx, source, new.Sender.Sender, intent, targetMessage, new.EmojiID, new.Emoji,
			new.Timestamp, new.DBMetadata, new.ExtraContent,
			func(z *zerolog.Event) *zerolog.Event {
				return z.
					Any("reaction_sender_id", new.Sender).
					Time("reaction_ts", new.Timestamp)
			},
		)
	}
	doRemoveReaction := func(old *database.Reaction, intent MatrixAPI, deleteRow bool) bool {
		if intent == nil && old.SenderMXID != "" {
			intent, err = portal.getIntentForMXID(ctx, old.SenderMXID)
			if err != nil {
				log.Err(err).
					Stringer("reaction_sender_mxid", old.SenderMXID).
					Msg("Failed to get intent for removing reaction")
			}
		}
		if intent == nil {
			log.Warn().
				Str("reaction_sender_id", string(old.SenderID)).
				Stringer("reaction_sender_mxid", old.SenderMXID).
				Msg("Didn't find intent for removing reaction, using bridge bot")
			intent = portal.Bridge.Bot
		}
		_, err = intent.SendMessage(ctx, portal.MXID, event.EventRedaction, &event.Content{
			Parsed: &event.RedactionEventContent{
				Redacts: old.MXID,
			},
		}, &MatrixSendExtra{Timestamp: eventTS})
		if err != nil {
			log.Err(err).Msg("Failed to redact old reaction")
			return false
		}
		if deleteRow {
			err = portal.Bridge.DB.Reaction.Delete(ctx, old)
			if err != nil {
				log.Err(err).Msg("Failed to delete old reaction row")
				return false
			}
		}
		return true
	}
	doOverwriteReaction := func(new *BackfillReaction, old *database.Reaction) {
		intent, ok := portal.GetIntentFor(ctx, new.Sender, source, RemoteEventReactionSync)
		if !ok {
			return
		}
		if doRemoveReaction(old, intent, false) {
			doAddReaction(new, intent)
		}
	}

	newData := evt.GetReactions()
	for userID, reactions := range newData.Users {
		existingUserReactions := existing[userID]
		delete(existing, userID)
		for _, reaction := range reactions.Reactions {
			if reaction.Timestamp.IsZero() {
				reaction.Timestamp = eventTS
			}
			existingReaction, ok := existingUserReactions[reaction.EmojiID]
			if ok {
				delete(existingUserReactions, reaction.EmojiID)
				if reaction.EmojiID != "" || reaction.Emoji == existingReaction.Emoji {
					continue
				}
				doOverwriteReaction(reaction, existingReaction)
			} else {
				doAddReaction(reaction, nil)
			}
		}
		totalReactionCount := len(existingUserReactions) + len(reactions.Reactions)
		if reactions.HasAllReactions {
			for _, existingReaction := range existingUserReactions {
				doRemoveReaction(existingReaction, nil, true)
			}
		} else if reactions.MaxCount > 0 && totalReactionCount > reactions.MaxCount {
			remainingReactionList := maps.Values(existingUserReactions)
			slices.SortFunc(remainingReactionList, func(a, b *database.Reaction) int {
				diff := a.Timestamp.Compare(b.Timestamp)
				if diff == 0 {
					return cmp.Compare(a.EmojiID, b.EmojiID)
				}
				return diff
			})
			numberToRemove := totalReactionCount - reactions.MaxCount
			for i := 0; i < numberToRemove && i < len(remainingReactionList); i++ {
				doRemoveReaction(remainingReactionList[i], nil, true)
			}
		}
	}
	if newData.HasAllUsers {
		for _, userReactions := range existing {
			for _, existingReaction := range userReactions {
				doRemoveReaction(existingReaction, nil, true)
			}
		}
	}
	return EventHandlingResultSuccess
}

func (portal *Portal) handleRemoteReaction(ctx context.Context, source *UserLogin, evt RemoteReaction) EventHandlingResult {
	log := zerolog.Ctx(ctx)
	targetMessage, err := portal.getTargetMessagePart(ctx, source, evt)
	if err != nil {
		log.Err(err).Msg("Failed to get target message for reaction")
		return EventHandlingResultFailed.WithError(err)
	} else if targetMessage == nil || targetMessage.Room != portal.PortalKey {
		// TODO use deterministic event ID as target if applicable?
		log.Warn().Msg("Target message for reaction not found")
		return EventHandlingResultIgnored
	} else if targetMessage.HasFakeMXID() {
		log.Debug().Msg("Target message for reaction has fake mxid")
		return EventHandlingResultIgnored
	}
	emoji, emojiID := evt.GetReactionEmoji()
	var existingReaction *database.Reaction
	if _, ok := evt.(RemoteEventWithTargetPart); ok {
		existingReaction, err = portal.Bridge.DB.Reaction.GetByID(ctx, portal.Receiver, targetMessage.ID, targetMessage.PartID, evt.GetSender().Sender, emojiID)
	} else {
		existingReaction, err = portal.Bridge.DB.Reaction.GetByIDWithoutMessagePart(ctx, portal.Receiver, targetMessage.ID, evt.GetSender().Sender, emojiID)
	}
	if err != nil {
		log.Err(err).Msg("Failed to check if reaction is a duplicate")
		return EventHandlingResultFailed.WithError(err)
	} else if existingReaction != nil && (emojiID != "" || existingReaction.Emoji == emoji) {
		log.Debug().Msg("Ignoring duplicate reaction")
		return EventHandlingResultIgnored
	}
	ts := getEventTS(evt)
	intent, ok := portal.GetIntentFor(ctx, evt.GetSender(), source, RemoteEventReaction)
	if !ok {
		return EventHandlingResultFailed.WithError(ErrFailedToGetIntent)
	}
	var extra map[string]any
	if extraContentProvider, ok := evt.(RemoteReactionWithExtraContent); ok {
		extra = extraContentProvider.GetReactionExtraContent()
	}
	var dbMetadata any
	if metaProvider, ok := evt.(RemoteReactionWithMeta); ok {
		dbMetadata = metaProvider.GetReactionDBMetadata()
	}
	if existingReaction != nil {
		_, err = intent.SendMessage(ctx, portal.MXID, event.EventRedaction, &event.Content{
			Parsed: &event.RedactionEventContent{
				Redacts: existingReaction.MXID,
			},
		}, &MatrixSendExtra{Timestamp: ts})
		if err != nil {
			log.Err(err).Msg("Failed to redact old reaction")
		} else if existingReaction.MessagePartID != targetMessage.PartID {
			err = portal.Bridge.DB.Reaction.Delete(ctx, existingReaction)
			if err != nil {
				log.Err(err).Msg("Failed to delete old reaction from database")
			}
		}
	}
	return portal.sendConvertedReaction(ctx, source, evt.GetSender().Sender, intent, targetMessage, emojiID, emoji, ts, dbMetadata, extra, nil)
}

func (portal *Portal) sendConvertedReaction(
	ctx context.Context, source *UserLogin, senderID networkid.UserID, intent MatrixAPI, targetMessage *database.Message,
	emojiID networkid.EmojiID, emoji string, ts time.Time, dbMetadata any, extraContent map[string]any,
	logContext func(*zerolog.Event) *zerolog.Event,
) EventHandlingResult {
	if logContext == nil {
		logContext = func(e *zerolog.Event) *zerolog.Event {
			return e
		}
	}
	log := zerolog.Ctx(ctx)
	dbReaction := &database.Reaction{
		Room:          portal.PortalKey,
		MessageID:     targetMessage.ID,
		MessagePartID: targetMessage.PartID,
		SenderID:      senderID,
		SenderMXID:    intent.GetMXID(),
		EmojiID:       emojiID,
		Timestamp:     ts,
		Metadata:      dbMetadata,
	}
	if emojiID == "" {
		dbReaction.Emoji = emoji
	}
	resp, err := portal.sendRemoteEventToMatrix(ctx, source, intent, event.EventReaction, &event.Content{
		Parsed: &event.ReactionEventContent{
			RelatesTo: event.RelatesTo{
				Type:    event.RelAnnotation,
				EventID: targetMessage.MXID,
				Key:     variationselector.Add(emoji),
			},
		},
		Raw: extraContent,
	}, &MatrixSendExtra{
		Timestamp:    ts,
		ReactionMeta: dbReaction,
	})
	if err != nil {
		logContext(log.Err(err)).Msg("Failed to send reaction to Matrix")
		return EventHandlingResultFailed.WithError(err)
	}
	logContext(log.Debug()).
		Stringer("event_id", resp.EventID).
		Msg("Sent reaction to Matrix")
	dbReaction.MXID = resp.EventID
	err = portal.Bridge.DB.Reaction.Upsert(ctx, dbReaction)
	if err != nil {
		logContext(log.Err(err)).Msg("Failed to save reaction to database")
		return EventHandlingResultFailed.WithError(err)
	}
	return EventHandlingResultSuccess
}

func (portal *Portal) getIntentForMXID(ctx context.Context, userID id.UserID) (MatrixAPI, error) {
	if userID == "" {
		return nil, nil
	} else if userID == portal.Bridge.Bot.GetMXID() {
		return portal.Bridge.Bot, nil
	} else if ghost, err := portal.Bridge.GetGhostByMXID(ctx, userID); err != nil {
		return nil, fmt.Errorf("failed to get ghost: %w", err)
	} else if ghost != nil {
		return ghost.Intent, nil
	} else if user, err := portal.Bridge.GetExistingUserByMXID(ctx, userID); err != nil {
		return nil, fmt.Errorf("failed to get user: %w", err)
	} else if user != nil {
		return user.DoublePuppet(ctx), nil
	} else {
		return nil, nil
	}
}

func (portal *Portal) handleRemoteReactionRemove(ctx context.Context, source *UserLogin, evt RemoteReactionRemove) EventHandlingResult {
	log := zerolog.Ctx(ctx)
	targetReaction, err := portal.getTargetReaction(ctx, source, evt)
	if err != nil {
		log.Err(err).Msg("Failed to get target reaction for removal")
		return EventHandlingResultFailed.WithError(err)
	} else if targetReaction == nil || targetReaction.Room != portal.PortalKey {
		log.Warn().Msg("Target reaction not found")
		return EventHandlingResultIgnored
	}
	intent, err := portal.getIntentForMXID(ctx, targetReaction.SenderMXID)
	if err != nil {
		log.Err(err).Stringer("sender_mxid", targetReaction.SenderMXID).Msg("Failed to get intent for removing reaction")
	}
	if intent == nil {
		var ok bool
		intent, ok = portal.GetIntentFor(ctx, evt.GetSender(), source, RemoteEventReactionRemove)
		if !ok {
			return EventHandlingResultFailed.WithError(ErrFailedToGetIntent)
		}
	}
	ts := getEventTS(evt)
	_, err = intent.SendMessage(ctx, portal.MXID, event.EventRedaction, &event.Content{
		Parsed: &event.RedactionEventContent{
			Redacts: targetReaction.MXID,
		},
	}, &MatrixSendExtra{Timestamp: ts, ReactionMeta: targetReaction})
	if err != nil {
		log.Err(err).Stringer("reaction_mxid", targetReaction.MXID).Msg("Failed to redact reaction")
		return EventHandlingResultFailed.WithError(err)
	}
	err = portal.Bridge.DB.Reaction.Delete(ctx, targetReaction)
	if err != nil {
		log.Err(err).Msg("Failed to delete target reaction from database")
	}
	return EventHandlingResultSuccess
}

func (portal *Portal) handleRemoteMessageRemove(ctx context.Context, source *UserLogin, evt RemoteMessageRemove) EventHandlingResult {
	log := zerolog.Ctx(ctx)
	targetParts, err := portal.getAllTargetMessageParts(ctx, source, evt)
	if err != nil {
		log.Err(err).Msg("Failed to get target message for removal")
		return EventHandlingResultFailed.WithError(err)
	} else if len(targetParts) == 0 || targetParts[0].Room != portal.PortalKey {
		log.Debug().Msg("Target message not found")
		return EventHandlingResultIgnored
	}
	onlyForMeProvider, ok := evt.(RemoteDeleteOnlyForMe)
	onlyForMe := ok && onlyForMeProvider.DeleteOnlyForMe()
	if onlyForMe && portal.Receiver == "" {
		_, others, err := portal.findOtherLogins(ctx, source)
		if err != nil {
			log.Err(err).Msg("Failed to check if portal has other logins")
			return EventHandlingResultFailed.WithError(err)
		} else if len(others) > 0 {
			log.Debug().Msg("Ignoring delete for me event in portal with multiple logins")
			return EventHandlingResultIgnored
		}
	}

	intent, ok := portal.GetIntentFor(ctx, evt.GetSender(), source, RemoteEventMessageRemove)
	if !ok {
		return EventHandlingResultFailed.WithError(ErrFailedToGetIntent)
	}
	if intent == portal.Bridge.Bot && len(targetParts) > 0 && !onlyForMe {
		senderIntent, err := portal.getIntentForMXID(ctx, targetParts[0].SenderMXID)
		if err != nil {
			log.Err(err).Stringer("sender_mxid", targetParts[0].SenderMXID).Msg("Failed to get intent for removing message")
		} else if senderIntent != nil {
			intent = senderIntent
		}
	}
	dontRenderPlaceholderProvider, ok := evt.(RemoteMessageRemoveWithoutPlaceholder)
	dontRenderPlaceholder := ok && dontRenderPlaceholderProvider.DontRenderPlaceholder()
	res := portal.redactMessageParts(ctx, targetParts, intent, getEventTS(evt), "", dontRenderPlaceholder)
	if !res.Success {
		return res
	}
	err = portal.Bridge.DB.Message.DeleteAllParts(ctx, portal.Receiver, targetParts[0].ID)
	if err != nil {
		log.Err(err).Msg("Failed to delete target message from database")
		return EventHandlingResultFailed.WithError(err)
	}
	return res
}

func (portal *Portal) redactMessageParts(
	ctx context.Context,
	parts []*database.Message,
	intent MatrixAPI,
	ts time.Time,
	reason string,
	dontRenderPlaceholder bool,
) EventHandlingResult {
	log := zerolog.Ctx(ctx)
	var errorList []error
	for _, part := range parts {
		if part.HasFakeMXID() {
			continue
		}
		resp, err := intent.SendMessage(ctx, portal.MXID, event.EventRedaction, &event.Content{
			Parsed: &event.RedactionEventContent{
				Redacts:               part.MXID,
				Reason:                reason,
				DontRenderPlaceholder: dontRenderPlaceholder,
			},
		}, &MatrixSendExtra{Timestamp: ts, MessageMeta: part})
		if err != nil {
			log.Err(err).Stringer("part_mxid", part.MXID).Msg("Failed to redact message part")
			errorList = append(errorList, err)
		} else {
			log.Debug().
				Stringer("redaction_event_id", resp.EventID).
				Stringer("redacted_event_id", part.MXID).
				Str("part_id", string(part.ID)).
				Msg("Sent redaction of message part to Matrix")
		}
	}
	if len(errorList) > 0 {
		return EventHandlingResultFailed.WithError(errors.Join(errorList...))
	}
	return EventHandlingResultSuccess
}

func (portal *Portal) handleRemoteReadReceipt(ctx context.Context, source *UserLogin, evt RemoteReadReceipt) EventHandlingResult {
	log := zerolog.Ctx(ctx)
	var err error
	var lastTarget *database.Message
	readUpTo := evt.GetReadUpTo()
	if lastTargetID := evt.GetLastReceiptTarget(); lastTargetID != "" {
		lastTarget, err = portal.Bridge.DB.Message.GetLastPartByID(ctx, portal.Receiver, lastTargetID)
		if err != nil {
			log.Err(err).Str("last_target_id", string(lastTargetID)).
				Msg("Failed to get last target message for read receipt")
			return EventHandlingResultFailed.WithError(err)
		} else if lastTarget == nil || lastTarget.Room != portal.PortalKey {
			log.Debug().Str("last_target_id", string(lastTargetID)).
				Msg("Last target message not found")
			lastTarget = nil
		} else if lastTarget.HasFakeMXID() {
			log.Debug().Str("last_target_id", string(lastTargetID)).
				Msg("Last target message is fake")
			if readUpTo.IsZero() {
				readUpTo = lastTarget.Timestamp
			}
			lastTarget = nil
		}
	}
	if lastTarget == nil {
		for _, targetID := range evt.GetReceiptTargets() {
			target, err := portal.Bridge.DB.Message.GetLastPartByID(ctx, portal.Receiver, targetID)
			if err != nil {
				log.Err(err).Str("target_id", string(targetID)).
					Msg("Failed to get target message for read receipt")
				return EventHandlingResultFailed.WithError(err)
			} else if target != nil && !target.HasFakeMXID() && target.Room == portal.PortalKey &&
				(lastTarget == nil || target.Timestamp.After(lastTarget.Timestamp)) {
				lastTarget = target
			}
		}
	}
	var threadRootID networkid.MessageID
	if threadProvider, ok := evt.(RemoteReadReceiptWithThread); ok {
		threadRootID = threadProvider.GetReceiptThread()
	}
	if lastTarget == nil && !readUpTo.IsZero() {
		if threadRootID != "" {
			lastTarget, err = portal.Bridge.DB.Message.GetLastNonFakePartAtOrBeforeTimeInThread(ctx, portal.PortalKey, threadRootID, readUpTo)
		} else {
			lastTarget, err = portal.Bridge.DB.Message.GetLastNonFakePartAtOrBeforeTime(ctx, portal.PortalKey, readUpTo)
		}
		if err != nil {
			log.Err(err).Time("read_up_to", readUpTo).Msg("Failed to get target message for read receipt")
		}
	}
	sender := evt.GetSender()
	intent, ok := portal.GetIntentFor(ctx, sender, source, RemoteEventReadReceipt)
	if !ok {
		return EventHandlingResultFailed.WithError(ErrFailedToGetIntent)
	}
	var threadRoot *database.Message
	var threadReadingIntent ThreadReadingMatrixAPI
	if threadRootID != "" {
		threadRoot, err = portal.Bridge.DB.Message.GetFirstThreadMessage(ctx, portal.PortalKey, threadRootID)
		if err != nil {
			log.Err(err).
				Str("thread_root_id", string(threadRootID)).
				Msg("Failed to get thread root message for read receipt")
			return EventHandlingResultFailed.WithError(err)
		} else if threadRoot == nil {
			log.Debug().
				Str("thread_root_id", string(threadRootID)).
				Msg("Thread root message not found")
		} else if threadRoot.HasFakeMXID() {
			log.Debug().
				Str("thread_root_id", string(threadRootID)).
				Msg("Thread root message is fake")
			threadRoot = nil
		}
		if threadRoot != nil {
			threadReadingIntent, _ = intent.(ThreadReadingMatrixAPI)
		}
	}
	sevt, evtOK := evt.(RemoteReadReceiptWithStreamOrder)
	soIntent, soIntentOK := intent.(StreamOrderReadingMatrixAPI)
	if lastTarget == nil && (!evtOK || !soIntentOK || sevt.GetReadUpToStreamOrder() == 0) {
		log.Warn().Msg("No target message found for read receipt")
		return EventHandlingResultIgnored
	}
	if lastTarget != nil {
		readUpTo = lastTarget.Timestamp
	} else if readUpTo.IsZero() {
		readUpTo = getEventTS(evt)
	}
	if sender.IsFromMe && threadReadingIntent == nil {
		portal.saveLastRead(ctx, source, readUpTo)
	}
	var addTargetLog func(evt *zerolog.Event) *zerolog.Event
	if lastTarget == nil {
		targetStreamOrder := sevt.GetReadUpToStreamOrder()
		addTargetLog = func(evt *zerolog.Event) *zerolog.Event {
			return evt.Int64("target_stream_order", targetStreamOrder)
		}
		err = soIntent.MarkStreamOrderRead(ctx, portal.MXID, targetStreamOrder, getEventTS(evt))
	} else {
		addTargetLog = func(evt *zerolog.Event) *zerolog.Event {
			return evt.Stringer("target_mxid", lastTarget.MXID)
		}
		if threadReadingIntent != nil {
			err = threadReadingIntent.MarkThreadRead(ctx, portal.MXID, lastTarget.MXID, getEventTS(evt), threadRoot.MXID)
		} else {
			err = intent.MarkRead(ctx, portal.MXID, lastTarget.MXID, getEventTS(evt))
		}
	}
	if err != nil {
		if !sender.IsFromMe && errors.Is(err, mautrix.MForbidden) {
			addTargetLog(log.Debug().Err(err)).Msg("Ignoring read receipt from user who isn't in the room")
			return EventHandlingResultIgnored
		}
		addTargetLog(log.Err(err)).Msg("Failed to bridge read receipt")
		return EventHandlingResultFailed.WithError(err)
	} else {
		addTargetLog(log.Debug()).Msg("Bridged read receipt")
	}
	portal.startDisappearingAfterRead(ctx, source, readUpTo, getEventTS(evt), sender.IsFromMe)
	return EventHandlingResultSuccess
}

func (portal *Portal) handleRemoteMarkUnread(ctx context.Context, source *UserLogin, evt RemoteMarkUnread) EventHandlingResult {
	if !evt.GetSender().IsFromMe {
		zerolog.Ctx(ctx).Warn().Msg("Ignoring mark unread event from non-self user")
		return EventHandlingResultIgnored
	}
	dp := source.User.DoublePuppet(ctx)
	if dp == nil {
		return EventHandlingResultIgnored
	}
	err := dp.MarkUnread(ctx, portal.MXID, evt.GetUnread())
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to bridge mark unread event")
		return EventHandlingResultFailed.WithError(err)
	}
	return EventHandlingResultSuccess
}

func (portal *Portal) handleRemoteDeliveryReceipt(ctx context.Context, source *UserLogin, evt RemoteDeliveryReceipt) EventHandlingResult {
	if portal.RoomType != database.RoomTypeDM || (evt.GetSender().Sender != portal.OtherUserID && portal.OtherUserID != "") {
		return EventHandlingResultIgnored
	}
	intent, ok := portal.GetIntentFor(ctx, evt.GetSender(), source, RemoteEventDeliveryReceipt)
	if !ok {
		return EventHandlingResultFailed.WithError(ErrFailedToGetIntent)
	}
	log := zerolog.Ctx(ctx)
	for _, target := range evt.GetReceiptTargets() {
		targetParts, err := portal.Bridge.DB.Message.GetAllPartsByID(ctx, portal.Receiver, target)
		if err != nil {
			log.Err(err).Str("target_id", string(target)).Msg("Failed to get target message for delivery receipt")
			return EventHandlingResultFailed.WithError(err)
		} else if len(targetParts) == 0 || targetParts[0].Room != portal.PortalKey {
			continue
		} else if _, sentByGhost := portal.Bridge.Matrix.ParseGhostMXID(targetParts[0].SenderMXID); sentByGhost {
			continue
		}
		for _, part := range targetParts {
			portal.Bridge.Matrix.SendMessageStatus(ctx, &MessageStatus{
				Status:      event.MessageStatusSuccess,
				DeliveredTo: []id.UserID{intent.GetMXID()},
			}, &MessageStatusEventInfo{
				RoomID:        portal.MXID,
				SourceEventID: part.MXID,
				Sender:        part.SenderMXID,

				IsSourceEventDoublePuppeted: part.IsDoublePuppeted,
			})
		}
	}
	return EventHandlingResultSuccess
}

func (portal *Portal) handleRemoteTyping(ctx context.Context, source *UserLogin, evt RemoteTyping) EventHandlingResult {
	var typingType TypingType
	if typedEvt, ok := evt.(RemoteTypingWithType); ok {
		typingType = typedEvt.GetTypingType()
	}
	intent, ok := portal.GetIntentFor(ctx, evt.GetSender(), source, RemoteEventTyping)
	if !ok {
		return EventHandlingResultFailed.WithError(ErrFailedToGetIntent)
	}
	timeout := evt.GetTimeout()
	err := intent.MarkTyping(ctx, portal.MXID, typingType, timeout)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to bridge typing event")
		return EventHandlingResultFailed.WithError(err)
	}
	if timeout == 0 {
		portal.currentlyTypingGhosts.Remove(intent.GetMXID())
	} else {
		portal.currentlyTypingGhosts.Add(intent.GetMXID())
	}
	return EventHandlingResultSuccess
}

func (portal *Portal) handleRemoteChatInfoChange(ctx context.Context, source *UserLogin, evt RemoteChatInfoChange) EventHandlingResult {
	info, err := evt.GetChatInfoChange(ctx, portal)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to get chat info change")
		return EventHandlingResultFailed.WithError(err)
	} else if info == nil {
		zerolog.Ctx(ctx).Debug().Msg("No chat info change received")
		return EventHandlingResultIgnored
	}
	portal.ProcessChatInfoChange(ctx, evt.GetSender(), source, info, getEventTS(evt))
	return EventHandlingResultSuccess
}

func (portal *Portal) handleRemoteChatResync(ctx context.Context, source *UserLogin, evt RemoteChatResync) EventHandlingResult {
	log := zerolog.Ctx(ctx)
	infoProvider, ok := evt.(RemoteChatResyncWithInfo)
	if ok {
		info, err := infoProvider.GetChatInfo(ctx, portal)
		if err != nil {
			log.Err(err).Msg("Failed to get chat info from resync event")
		} else if info != nil {
			portal.UpdateInfo(ctx, info, source, nil, time.Time{})
		} else {
			log.Debug().Msg("No chat info provided in resync event")
		}
	}
	backfillChecker, ok := evt.(RemoteChatResyncBackfill)
	if portal.Bridge.Config.Backfill.Enabled && ok && portal.RoomType != database.RoomTypeSpace {
		latestMessage, err := portal.Bridge.DB.Message.GetLastPartAtOrBeforeTime(ctx, portal.PortalKey, time.Now().Add(10*time.Second))
		if err != nil {
			log.Err(err).Msg("Failed to get last message in portal to check if backfill is necessary")
		} else if needsBackfill, err := backfillChecker.CheckNeedsBackfill(ctx, latestMessage); err != nil {
			log.Err(err).Msg("Failed to check if backfill is needed")
		} else if needsBackfill {
			bundleProvider, ok := evt.(RemoteChatResyncBackfillBundle)
			var bundle any
			if ok {
				bundle = bundleProvider.GetBundledBackfillData()
			}
			portal.doForwardBackfill(ctx, source, latestMessage, bundle)
		}
	}
	return EventHandlingResultSuccess
}

func (portal *Portal) findOtherLogins(ctx context.Context, source *UserLogin) (ownUP *database.UserPortal, others []*database.UserPortal, err error) {
	others, err = portal.Bridge.DB.UserPortal.GetAllInPortal(ctx, portal.PortalKey)
	if err != nil {
		return
	}
	others = slices.DeleteFunc(others, func(up *database.UserPortal) bool {
		if up.LoginID == source.ID {
			ownUP = up
			return true
		}
		return false
	})
	return
}

type childDeleteProxy struct {
	RemoteChatDeleteWithChildren
	child networkid.PortalKey
	done  func()
}

func (cdp *childDeleteProxy) AddLogContext(c zerolog.Context) zerolog.Context {
	return cdp.RemoteChatDeleteWithChildren.AddLogContext(c).Str("subaction", "delete children")
}
func (cdp *childDeleteProxy) GetPortalKey() networkid.PortalKey              { return cdp.child }
func (cdp *childDeleteProxy) ShouldCreatePortal() bool                       { return false }
func (cdp *childDeleteProxy) PreHandle(ctx context.Context, portal *Portal)  {}
func (cdp *childDeleteProxy) PostHandle(ctx context.Context, portal *Portal) {}
func (cdp *childDeleteProxy) Finalize(ctx context.Context, portal *Portal, res EventHandlingResult) {
	cdp.done()
}

func (portal *Portal) handleRemoteChatDelete(ctx context.Context, source *UserLogin, evt RemoteChatDelete) EventHandlingResult {
	log := zerolog.Ctx(ctx)
	if portal.Receiver == "" && evt.DeleteOnlyForMe() {
		ownUP, logins, err := portal.findOtherLogins(ctx, source)
		if err != nil {
			log.Err(err).Msg("Failed to check if portal has other logins")
			return EventHandlingResultFailed.WithError(err)
		}
		if len(logins) > 0 {
			log.Debug().Msg("Not deleting portal with other logins in remote chat delete event")
			if ownUP != nil {
				err = portal.Bridge.DB.UserPortal.Delete(ctx, ownUP)
				if err != nil {
					log.Err(err).Msg("Failed to delete own user portal row from database")
				} else {
					log.Debug().Msg("Deleted own user portal row from database")
				}
			}
			if portal.MXID == "" {
				return EventHandlingResultSuccess
			}
			_, err = portal.sendStateWithIntentOrBot(
				ctx,
				source.User.DoublePuppet(ctx),
				event.StateMember,
				source.UserMXID.String(),
				&event.Content{Parsed: &event.MemberEventContent{Membership: event.MembershipLeave}},
				getEventTS(evt),
			)
			if err != nil {
				log.Err(err).Msg("Failed to send leave state event for user after remote chat delete")
				return EventHandlingResultFailed.WithError(err)
			} else {
				log.Debug().Msg("Sent leave state event for user after remote chat delete")
				return EventHandlingResultSuccess
			}
		}
	}
	if childDeleter, ok := evt.(RemoteChatDeleteWithChildren); ok && childDeleter.DeleteChildren() {
		children, err := portal.Bridge.GetChildPortals(ctx, portal.PortalKey)
		if err != nil {
			log.Err(err).Msg("Failed to fetch children to delete")
			return EventHandlingResultFailed.WithError(err)
		}
		var hasOtherChildren bool
		if evt.DeleteOnlyForMe() {
			children = slices.DeleteFunc(children, func(child *Portal) bool {
				isOther := child.Receiver != "" && child.Receiver != source.ID
				hasOtherChildren = hasOtherChildren || isOther
				return isOther
			})
		}
		log.Debug().
			Int("portal_count", len(children)).
			Msg("Deleting child portals before remote chat delete")
		var wg sync.WaitGroup
		wg.Add(len(children))
		for _, child := range children {
			child.queueEvent(ctx, &portalRemoteEvent{
				evt: &childDeleteProxy{
					RemoteChatDeleteWithChildren: childDeleter,
					child:                        child.PortalKey,
					done:                         wg.Done,
				},
				source:  source,
				evtType: RemoteEventChatDelete,
			})
		}
		wg.Wait()
		log.Debug().Msg("Finished deleting child portals")
		if hasOtherChildren {
			log.Debug().Msg("Not deleting portal with children owned by other logins")
			return EventHandlingResultSuccess
		}
	}
	err := portal.Delete(ctx)
	if err != nil {
		log.Err(err).Msg("Failed to delete portal from database")
		return EventHandlingResultFailed.WithError(err)
	}
	if portal.MXID == "" {
		return EventHandlingResultSuccess
	}
	// The event context has likely been canceled by delete, so use a background context for the delete call
	noCancelCtx := log.WithContext(portal.Bridge.BackgroundCtx)
	err = portal.Bridge.Bot.DeleteRoom(noCancelCtx, portal.MXID, false)
	if err != nil {
		log.Err(err).Msg("Failed to delete Matrix room")
		return EventHandlingResultFailed.WithError(err)
	} else {
		log.Info().Msg("Deleted room after remote chat delete event")
		return EventHandlingResultSuccess
	}
}

func (portal *Portal) HandleRemoteBackfill(ctx context.Context, source *UserLogin, backfill RemoteBackfill) EventHandlingResult {
	if !portal.Bridge.Config.Backfill.Enabled || !portal.Bridge.Config.Backfill.Queue.AnyEnabled() {
		zerolog.Ctx(ctx).Debug().Msg("Ignoring async backfill event because backfill queue is disabled")
		return EventHandlingResultIgnored
	}
	data, err := backfill.GetBackfillData(ctx, portal)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to get backfill data")
		return EventHandlingResultFailed.WithError(err)
	}
	portal.Bridge.WakeupBackfillQueue(&ManualBackfill{Source: source, Portal: portal, Data: data})
	return EventHandlingResultSuccess
}

type ChatInfoChange struct {
	// The chat info that changed. Any fields that did not change can be left as nil.
	ChatInfo *ChatInfo
	// A list of member changes.
	// This list should only include changes, not the whole member list.
	// To resync the whole list, use the field inside ChatInfo.
	MemberChanges *ChatMemberList
}

func (portal *Portal) ProcessChatInfoChange(ctx context.Context, sender EventSender, source *UserLogin, change *ChatInfoChange, ts time.Time) {
	intent, ok := portal.GetIntentFor(ctx, sender, source, RemoteEventChatInfoChange)
	if !ok {
		return
	}
	if change.ChatInfo != nil {
		portal.UpdateInfo(ctx, change.ChatInfo, source, intent, ts)
	} else if source != nil {
		source.MarkInPortal(ctx, portal)
	}
	if change.MemberChanges != nil {
		err := portal.syncParticipants(ctx, change.MemberChanges, source, intent, ts)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to sync room members")
		}
	}
}

// Deprecated: Renamed to ChatInfo
type PortalInfo = ChatInfo

type ChatMember struct {
	EventSender
	Membership event.Membership
	// Per-room nickname for the user. Not yet used.
	Nickname *string
	// The power level to set for the user when syncing power levels.
	PowerLevel *int
	// Optional user info to sync the ghost user while updating membership.
	UserInfo *UserInfo
	// The user who sent the membership change (user who invited/kicked/banned this user).
	// Not yet used. Not applicable if Membership is join or knock.
	MemberSender EventSender
	// Extra fields to include in the member event.
	MemberEventExtra map[string]any
	// The expected previous membership. If this doesn't match, the change is ignored.
	PrevMembership event.Membership
}

type ChatMemberMap map[networkid.UserID]ChatMember

// Set adds the given entry to this map, overwriting any existing entry with the same Sender field.
func (cmm ChatMemberMap) Set(member ChatMember) ChatMemberMap {
	if member.Sender == "" && member.SenderLogin == "" && !member.IsFromMe {
		return cmm
	}
	cmm[member.Sender] = member
	return cmm
}

// Add adds the given entry to this map, but will ignore it if an entry with the same Sender field already exists.
// It returns true if the entry was added, false otherwise.
func (cmm ChatMemberMap) Add(member ChatMember) bool {
	if member.Sender == "" && member.SenderLogin == "" && !member.IsFromMe {
		return false
	}
	if _, exists := cmm[member.Sender]; exists {
		return false
	}
	cmm[member.Sender] = member
	return true
}

type ChatMemberList struct {
	// Whether this is the full member list.
	// If true, any extra members not listed here will be removed from the portal.
	IsFull bool
	// Should the bridge call IsThisUser for every member in the list?
	// This should be used when SenderLogin can't be filled accurately.
	CheckAllLogins bool
	// Should any changes have the `com.beeper.exclude_from_timeline` flag set by default?
	// This is recommended for syncs with non-real-time changes.
	// Real-time changes (e.g. a user joining) should not set this flag set.
	ExcludeChangesFromTimeline bool

	// The total number of members in the chat, regardless of how many of those members are included in MemberMap.
	TotalMemberCount int

	// For DM portals, the ID of the recipient user.
	// This field is optional and will be automatically filled from MemberMap if there are only 2 entries in the map.
	OtherUserID networkid.UserID

	// Deprecated: Use MemberMap instead to avoid duplicate entries
	Members     []ChatMember
	MemberMap   ChatMemberMap
	PowerLevels *PowerLevelOverrides
}

func (cml *ChatMemberList) memberListToMap(ctx context.Context) {
	if cml.Members == nil || cml.MemberMap != nil {
		return
	}
	cml.MemberMap = make(map[networkid.UserID]ChatMember, len(cml.Members))
	for _, member := range cml.Members {
		if _, alreadyExists := cml.MemberMap[member.Sender]; alreadyExists {
			zerolog.Ctx(ctx).Warn().Str("member_id", string(member.Sender)).Msg("Duplicate member in list")
		}
		cml.MemberMap[member.Sender] = member
	}
}

type PowerLevelOverrides struct {
	Events        map[event.Type]int
	UsersDefault  *int
	EventsDefault *int
	StateDefault  *int
	Invite        *int
	Kick          *int
	Ban           *int
	Redact        *int
	RoomMention   *int

	// Note: this should not be used for normal member power levels. Use the PowerLevel field in ChatMember instead.
	ExtraUsers map[id.UserID]int

	Custom func(*event.PowerLevelsEventContent) bool
}

// Deprecated: renamed to PowerLevelOverrides
type PowerLevelChanges = PowerLevelOverrides

func allowChange(newLevel *int, oldLevel, actorLevel int) bool {
	return newLevel != nil &&
		*newLevel <= actorLevel && oldLevel <= actorLevel &&
		oldLevel != *newLevel
}

func (plc *PowerLevelOverrides) SetEvent(evtType event.Type, level int) *PowerLevelOverrides {
	if plc.Events == nil {
		plc.Events = make(map[event.Type]int)
	}
	plc.Events[evtType] = level
	return plc
}

func (plc *PowerLevelOverrides) SetExtraUser(userID id.UserID, level int) *PowerLevelOverrides {
	if plc.ExtraUsers == nil {
		plc.ExtraUsers = make(map[id.UserID]int)
	}
	plc.ExtraUsers[userID] = level
	return plc
}

func (plc *PowerLevelOverrides) AddCustom(fn func(*event.PowerLevelsEventContent) bool) *PowerLevelOverrides {
	if plc.Custom == nil {
		plc.Custom = fn
		return plc
	}
	prev := plc.Custom
	plc.Custom = func(content *event.PowerLevelsEventContent) bool {
		return prev(content) || fn(content)
	}
	return plc
}

func (plc *PowerLevelOverrides) Apply(actor id.UserID, content *event.PowerLevelsEventContent) (changed bool) {
	if plc == nil || content == nil {
		return
	}
	var actorLevel int
	if actor != "" {
		actorLevel = content.GetUserLevel(actor)
	} else {
		actorLevel = (1 << 31) - 1
	}
	if allowChange(plc.UsersDefault, content.UsersDefault, actorLevel) {
		changed = true
		content.UsersDefault = *plc.UsersDefault
	}
	if allowChange(plc.EventsDefault, content.EventsDefault, actorLevel) {
		changed = true
		content.EventsDefault = *plc.EventsDefault
	}
	if allowChange(plc.StateDefault, content.StateDefault(), actorLevel) {
		changed = true
		content.StateDefaultPtr = plc.StateDefault
	}
	if allowChange(plc.Invite, content.Invite(), actorLevel) {
		changed = true
		content.InvitePtr = plc.Invite
	}
	if allowChange(plc.Kick, content.Kick(), actorLevel) {
		changed = true
		content.KickPtr = plc.Kick
	}
	if allowChange(plc.Ban, content.Ban(), actorLevel) {
		changed = true
		content.BanPtr = plc.Ban
	}
	if allowChange(plc.Redact, content.Redact(), actorLevel) {
		changed = true
		content.RedactPtr = plc.Redact
	}
	if allowChange(plc.RoomMention, content.Notifications.Room(), actorLevel) {
		changed = true
		if content.Notifications == nil {
			content.Notifications = &event.NotificationPowerLevels{}
		}
		content.Notifications.RoomPtr = plc.RoomMention
	}
	for evtType, level := range plc.Events {
		changed = content.EnsureEventLevelAs(actor, evtType, level) || changed
	}
	for userID, level := range plc.ExtraUsers {
		changed = content.EnsureUserLevelAs(actor, userID, level) || changed
	}
	if plc.Custom != nil {
		changed = plc.Custom(content) || changed
	}
	return changed
}

// DefaultChatName can be used to explicitly clear the name of a room
// and reset it to the default one based on members.
var DefaultChatName = new("")

type ChatInfo struct {
	Name   *string
	Topic  *string
	Avatar *Avatar

	Members  *ChatMemberList
	JoinRule *event.JoinRulesEventContent

	Type      *database.RoomType
	Disappear *database.DisappearingSetting
	ParentID  *networkid.PortalID

	UserLocal      *UserLocalPortalInfo
	MessageRequest *bool
	UserBlocked    *bool
	CanBackfill    bool

	ExcludeChangesFromTimeline bool

	ExtraUpdates ExtraUpdater[*Portal]
}

type ExtraUpdater[T any] func(context.Context, T) bool

func MergeExtraUpdaters[T any](funcs ...ExtraUpdater[T]) ExtraUpdater[T] {
	funcs = slices.DeleteFunc(funcs, func(f ExtraUpdater[T]) bool {
		return f == nil
	})
	if len(funcs) == 0 {
		return nil
	} else if len(funcs) == 1 {
		return funcs[0]
	}
	return func(ctx context.Context, p T) bool {
		changed := false
		for _, f := range funcs {
			changed = f(ctx, p) || changed
		}
		return changed
	}
}

var Unmuted = time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)

type UserLocalPortalInfo struct {
	// To signal an indefinite mute, use [event.MutedForever] as the value here.
	// To unmute, set any time before now, e.g. [bridgev2.Unmuted].
	MutedUntil   *time.Time
	Tag          *event.RoomTag
	DoneOnCreate bool
}

func (portal *Portal) updateName(
	ctx context.Context, name string, sender MatrixAPI, ts time.Time, excludeFromTimeline bool,
) bool {
	if portal.Name == name && (portal.NameSet || portal.MXID == "") {
		return false
	}
	portal.Name = name
	portal.NameSet = portal.sendRoomMeta(
		ctx, sender, ts, event.StateRoomName, "", &event.RoomNameEventContent{Name: name}, excludeFromTimeline, nil,
	)
	return true
}

func (portal *Portal) updateTopic(
	ctx context.Context, topic string, sender MatrixAPI, ts time.Time, excludeFromTimeline bool,
) bool {
	if portal.Topic == topic && (portal.TopicSet || portal.MXID == "") {
		return false
	}
	portal.Topic = topic
	portal.TopicSet = portal.sendRoomMeta(
		ctx, sender, ts, event.StateTopic, "", &event.TopicEventContent{Topic: topic}, excludeFromTimeline, nil,
	)
	return true
}

func (portal *Portal) updateAvatar(
	ctx context.Context, avatar *Avatar, sender MatrixAPI, ts time.Time, excludeFromTimeline bool,
) bool {
	if portal.AvatarID == avatar.ID && (avatar.Remove || portal.AvatarMXC != "") && (portal.AvatarSet || portal.MXID == "") {
		return false
	}
	portal.AvatarID = avatar.ID
	if sender == nil {
		sender = portal.Bridge.Bot
	}
	if avatar.Remove {
		portal.AvatarMXC = ""
		portal.AvatarHash = [32]byte{}
	} else {
		newMXC, newHash, err := avatar.Reupload(ctx, sender, portal.AvatarHash, portal.AvatarMXC)
		if err != nil {
			portal.AvatarSet = false
			zerolog.Ctx(ctx).Err(err).Msg("Failed to reupload room avatar")
			return true
		} else if newHash == portal.AvatarHash && portal.AvatarMXC != "" && portal.AvatarSet {
			return true
		}
		portal.AvatarMXC = newMXC
		portal.AvatarHash = newHash
	}
	portal.AvatarSet = portal.sendRoomMeta(
		ctx, sender, ts, event.StateRoomAvatar, "", &event.RoomAvatarEventContent{URL: portal.AvatarMXC}, excludeFromTimeline, nil,
	)
	return true
}

func (portal *Portal) GetTopLevelParent() *Portal {
	if portal.Parent == nil {
		if portal.RoomType != database.RoomTypeSpace {
			return nil
		}
		return portal
	}
	return portal.Parent.GetTopLevelParent()
}

func (portal *Portal) getBridgeInfoStateKey() string {
	if portal.Bridge.Config.NoBridgeInfoStateKey {
		return ""
	}
	idProvider, ok := portal.Bridge.Matrix.(MatrixConnectorWithBridgeIdentifier)
	if ok {
		return idProvider.GetUniqueBridgeID()
	}
	return string(portal.BridgeID)
}

func (portal *Portal) getBridgeInfo() (string, event.BridgeEventContent) {
	bridgeInfo := event.BridgeEventContent{
		BridgeBot: portal.Bridge.Bot.GetMXID(),
		Creator:   portal.Bridge.Bot.GetMXID(),
		Protocol:  portal.Bridge.Network.GetName().AsBridgeInfoSection(),
		Channel: event.BridgeInfoSection{
			ID:             string(portal.ID),
			DisplayName:    portal.Name,
			AvatarURL:      portal.AvatarMXC,
			Receiver:       string(portal.Receiver),
			MessageRequest: portal.MessageRequest,
			UserBlocked:    portal.UserBlocked,
			// TODO external URL?
		},
		BeeperRoomTypeV2: string(portal.RoomType),
	}
	if portal.RoomType == database.RoomTypeDM || portal.RoomType == database.RoomTypeGroupDM {
		bridgeInfo.BeeperRoomType = "dm"
	}
	parent := portal.GetTopLevelParent()
	if parent != nil {
		if portal.Parent != nil && portal.Parent != parent && portal.Bridge.Network.GetCapabilities().NetworkIsImmediateParent {
			parent = portal.Parent
		}
		bridgeInfo.Network = &event.BridgeInfoSection{
			ID:          string(parent.ID),
			DisplayName: parent.Name,
			AvatarURL:   parent.AvatarMXC,
			// TODO external URL?
		}
	}
	filler, ok := portal.Bridge.Network.(PortalBridgeInfoFillingNetwork)
	if ok {
		filler.FillPortalBridgeInfo(portal, &bridgeInfo)
	}
	return portal.getBridgeInfoStateKey(), bridgeInfo
}

func (portal *Portal) UpdateBridgeInfo(ctx context.Context) {
	if portal.MXID == "" {
		return
	}
	stateKey, bridgeInfo := portal.getBridgeInfo()
	portal.sendRoomMeta(ctx, nil, time.Now(), event.StateBridge, stateKey, &bridgeInfo, false, nil)
	portal.sendRoomMeta(ctx, nil, time.Now(), event.StateHalfShotBridge, stateKey, &bridgeInfo, false, nil)
}

func (portal *Portal) UpdateCapabilities(ctx context.Context, source *UserLogin, implicit bool) bool {
	if portal.MXID == "" {
		return false
	} else if portal.CapState.ID != "" && source.ID != portal.CapState.Source && source.ID != portal.Receiver {
		// TODO allow capability state source to change if the old user login is removed from the portal
		return false
	}
	caps := source.Client.GetCapabilities(ctx, portal)
	capID := caps.GetID()
	if capID == portal.CapState.ID {
		return false
	}
	zerolog.Ctx(ctx).Debug().
		Str("user_login_id", string(source.ID)).
		Str("old_id", portal.CapState.ID).
		Str("new_id", capID).
		Msg("Sending new room capability event")
	success := portal.sendRoomMeta(ctx, nil, time.Now(), event.StateBeeperRoomFeatures, portal.getBridgeInfoStateKey(), caps, false, nil)
	if !success {
		return false
	}
	portal.CapState = database.CapabilityState{
		Source: source.ID,
		ID:     capID,
		Flags:  portal.CapState.Flags,
	}
	if caps.DisappearingTimer != nil && !portal.CapState.Flags.Has(database.CapStateFlagDisappearingTimerSet) {
		zerolog.Ctx(ctx).Debug().Msg("Disappearing timer capability was added, sending disappearing timer state event")
		success = portal.sendRoomMeta(ctx, nil, time.Now(), event.StateBeeperDisappearingTimer, "", portal.Disappear.ToEventContent(), true, nil)
		if !success {
			return false
		}
		portal.CapState.Flags |= database.CapStateFlagDisappearingTimerSet
	}
	if implicit {
		err := portal.Save(ctx)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to save portal capability state after sending state event")
		}
	}
	return true
}

func (portal *Portal) sendStateWithIntentOrBot(ctx context.Context, sender MatrixAPI, eventType event.Type, stateKey string, content *event.Content, ts time.Time) (resp *mautrix.RespSendEvent, err error) {
	if sender == nil {
		sender = portal.Bridge.Bot
	}
	resp, err = sender.SendState(ctx, portal.MXID, eventType, stateKey, content, ts)
	if errors.Is(err, mautrix.MForbidden) && sender != portal.Bridge.Bot {
		if content.Raw == nil {
			content.Raw = make(map[string]any)
		}
		content.Raw["fi.mau.bridge.set_by"] = sender.GetMXID()
		resp, err = portal.Bridge.Bot.SendState(ctx, portal.MXID, eventType, stateKey, content, ts)
	}
	return
}

func (portal *Portal) sendRoomMeta(
	ctx context.Context,
	sender MatrixAPI,
	ts time.Time,
	eventType event.Type,
	stateKey string,
	content any,
	excludeFromTimeline bool,
	extra map[string]any,
) bool {
	if portal.MXID == "" {
		return false
	}
	if extra == nil {
		extra = make(map[string]any)
	}
	if excludeFromTimeline {
		extra["com.beeper.exclude_from_timeline"] = true
	}
	if !portal.NameIsCustom && (eventType == event.StateRoomName || eventType == event.StateRoomAvatar) {
		extra["fi.mau.implicit_name"] = true
	}
	_, err := portal.sendStateWithIntentOrBot(ctx, sender, eventType, stateKey, &event.Content{
		Parsed: content,
		Raw:    extra,
	}, ts)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).
			Str("event_type", eventType.Type).
			Msg("Failed to set room metadata")
		return false
	}
	if eventType == event.StateBeeperDisappearingTimer {
		// TODO remove this debug log at some point
		zerolog.Ctx(ctx).Debug().
			Any("content", content).
			Msg("Sent new disappearing timer event")
	}
	return true
}

func (portal *Portal) revertRoomMeta(ctx context.Context, evt *event.Event) {
	if !portal.Bridge.Config.RevertFailedStateChanges {
		return
	}
	if evt.GetStateKey() != "" && evt.Type != event.StateMember {
		return
	}
	switch evt.Type {
	case event.StateRoomName:
		portal.sendRoomMeta(ctx, nil, time.Time{}, event.StateRoomName, "", &event.RoomNameEventContent{Name: portal.Name}, true, nil)
	case event.StateRoomAvatar:
		portal.sendRoomMeta(ctx, nil, time.Time{}, event.StateRoomAvatar, "", &event.RoomAvatarEventContent{URL: portal.AvatarMXC}, true, nil)
	case event.StateTopic:
		portal.sendRoomMeta(ctx, nil, time.Time{}, event.StateTopic, "", &event.TopicEventContent{Topic: portal.Topic}, true, nil)
	case event.StateBeeperDisappearingTimer:
		portal.sendRoomMeta(ctx, nil, time.Time{}, event.StateBeeperDisappearingTimer, "", portal.Disappear.ToEventContent(), true, nil)
	case event.StateMember:
		var prevContent *event.MemberEventContent
		var extra map[string]any
		if evt.Unsigned.PrevContent != nil {
			_ = evt.Unsigned.PrevContent.ParseRaw(evt.Type)
			prevContent = evt.Unsigned.PrevContent.AsMember()
			newContent := evt.Content.AsMember()
			if prevContent.Membership == newContent.Membership {
				return
			}
			extra = evt.Unsigned.PrevContent.Raw
		} else {
			prevContent = &event.MemberEventContent{Membership: event.MembershipLeave}
		}
		if portal.Bridge.Matrix.GetCapabilities().ArbitraryMemberChange {
			if extra == nil {
				extra = make(map[string]any)
			}
			extra["com.beeper.member_rollback"] = true
			portal.sendRoomMeta(ctx, nil, time.Time{}, event.StateMember, evt.GetStateKey(), prevContent, true, extra)
		}
	}
}

func (portal *Portal) getInitialMemberList(ctx context.Context, members *ChatMemberList, source *UserLogin, pl *event.PowerLevelsEventContent) (invite, functional []id.UserID, err error) {
	if members == nil {
		invite = []id.UserID{source.UserMXID}
		return
	}
	var loginsInPortal []*UserLogin
	if members.CheckAllLogins && !portal.Bridge.Config.SplitPortals {
		loginsInPortal, err = portal.Bridge.GetUserLoginsInPortal(ctx, portal.PortalKey)
		if err != nil {
			err = fmt.Errorf("failed to get user logins in portal: %w", err)
			return
		}
	}
	members.PowerLevels.Apply("", pl)
	members.memberListToMap(ctx)
	for _, member := range members.MemberMap {
		if ctx.Err() != nil {
			err = ctx.Err()
			return
		}
		if member.Membership != event.MembershipJoin && member.Membership != "" {
			continue
		}
		if member.Sender != "" && member.UserInfo != nil {
			ghost, err := portal.Bridge.GetGhostByID(ctx, member.Sender)
			if err != nil {
				zerolog.Ctx(ctx).Err(err).Str("ghost_id", string(member.Sender)).Msg("Failed to get ghost from member list to update info")
			} else {
				ghost.UpdateInfo(ctx, member.UserInfo)
			}
		}
		intent, extraUserID, err := portal.getIntentAndUserMXIDFor(ctx, member.EventSender, source, loginsInPortal, 0)
		if err != nil {
			return nil, nil, err
		}
		if extraUserID != "" {
			invite = append(invite, extraUserID)
			if member.PowerLevel != nil {
				pl.EnsureUserLevel(extraUserID, *member.PowerLevel)
			}
			if intent != nil {
				// If intent is present along with a user ID, it's the ghost of a logged-in user,
				// so add it to the functional members list
				functional = append(functional, intent.GetMXID())
			}
		}
		if intent != nil {
			invite = append(invite, intent.GetMXID())
			if member.PowerLevel != nil {
				pl.EnsureUserLevel(intent.GetMXID(), *member.PowerLevel)
			}
		}
	}
	portal.updateOtherUser(ctx, members)
	return
}

func (portal *Portal) updateOtherUser(ctx context.Context, members *ChatMemberList) (changed bool) {
	members.memberListToMap(ctx)
	var expectedUserID networkid.UserID
	if portal.RoomType != database.RoomTypeDM {
		// expected user ID is empty
	} else if members.OtherUserID != "" {
		expectedUserID = members.OtherUserID
	} else if len(members.MemberMap) == 2 && members.IsFull {
		vals := maps.Values(members.MemberMap)
		if vals[0].IsFromMe && !vals[1].IsFromMe {
			expectedUserID = vals[1].Sender
		} else if vals[1].IsFromMe && !vals[0].IsFromMe {
			expectedUserID = vals[0].Sender
		}
	}
	if portal.OtherUserID != expectedUserID {
		zerolog.Ctx(ctx).Debug().
			Str("old_other_user_id", string(portal.OtherUserID)).
			Str("new_other_user_id", string(expectedUserID)).
			Msg("Updating other user ID in DM portal")
		portal.OtherUserID = expectedUserID
		return true
	}
	return false
}

func looksDirectlyJoinable(rule *event.JoinRulesEventContent) bool {
	switch rule.JoinRule {
	case event.JoinRulePublic:
		return true
	case event.JoinRuleKnockRestricted, event.JoinRuleRestricted:
		for _, allow := range rule.Allow {
			if allow.Type == "fi.mau.spam_checker" {
				return true
			}
		}
	}
	return false
}

func (portal *Portal) roomIsPublic(ctx context.Context) bool {
	mx, ok := portal.Bridge.Matrix.(MatrixConnectorWithArbitraryRoomState)
	if !ok {
		return false
	}
	evt, err := mx.GetStateEvent(ctx, portal.MXID, event.StateJoinRules, "")
	if err != nil {
		zerolog.Ctx(ctx).Warn().Err(err).Msg("Failed to get join rules to check if room is public")
		return false
	} else if evt == nil {
		return false
	}
	content, ok := evt.Content.Parsed.(*event.JoinRulesEventContent)
	if !ok {
		return false
	}
	return looksDirectlyJoinable(content)
}

func (portal *Portal) syncParticipants(
	ctx context.Context,
	members *ChatMemberList,
	source *UserLogin,
	sender MatrixAPI,
	ts time.Time,
) error {
	members.memberListToMap(ctx)
	var loginsInPortal []*UserLogin
	var err error
	if members.CheckAllLogins && !portal.Bridge.Config.SplitPortals {
		loginsInPortal, err = portal.Bridge.GetUserLoginsInPortal(ctx, portal.PortalKey)
		if err != nil {
			return fmt.Errorf("failed to get user logins in portal: %w", err)
		}
	}
	if sender == nil {
		sender = portal.Bridge.Bot
	}
	log := zerolog.Ctx(ctx)
	currentPower, err := portal.Bridge.Matrix.GetPowerLevels(ctx, portal.MXID)
	if err != nil {
		return fmt.Errorf("failed to get current power levels: %w", err)
	}
	currentMembers, err := portal.Bridge.Matrix.GetMembers(ctx, portal.MXID)
	if err != nil {
		return fmt.Errorf("failed to get current members: %w", err)
	}
	delete(currentMembers, portal.Bridge.Bot.GetMXID())
	powerChanged := members.PowerLevels.Apply(portal.Bridge.Bot.GetMXID(), currentPower)
	addExcludeFromTimeline := func(raw map[string]any) {
		_, hasKey := raw["com.beeper.exclude_from_timeline"]
		if !hasKey && members.ExcludeChangesFromTimeline {
			raw["com.beeper.exclude_from_timeline"] = true
		}
	}
	syncUser := func(extraUserID id.UserID, member ChatMember, intent MatrixAPI) bool {
		if member.Membership == "" {
			member.Membership = event.MembershipJoin
		}
		if member.PowerLevel != nil {
			powerChanged = currentPower.EnsureUserLevelAs(portal.Bridge.Bot.GetMXID(), extraUserID, *member.PowerLevel) || powerChanged
		}
		currentMember := currentMembers[extraUserID]
		delete(currentMembers, extraUserID)
		if currentMember == nil {
			currentMember = &event.MemberEventContent{Membership: event.MembershipLeave}
		}
		if currentMember.Membership == member.Membership {
			return false
		}
		if member.PrevMembership != "" && member.PrevMembership != currentMember.Membership {
			log.Trace().
				Stringer("user_id", extraUserID).
				Str("expected_prev_membership", string(member.PrevMembership)).
				Str("actual_prev_membership", string(currentMember.Membership)).
				Str("target_membership", string(member.Membership)).
				Msg("Not updating membership: prev membership mismatch")
			return false
		}
		content := &event.MemberEventContent{
			Membership:  member.Membership,
			Displayname: currentMember.Displayname,
			AvatarURL:   currentMember.AvatarURL,
		}
		wrappedContent := &event.Content{Parsed: content, Raw: exmaps.NonNilClone(member.MemberEventExtra)}
		addExcludeFromTimeline(wrappedContent.Raw)
		thisEvtSender := sender
		if member.Membership == event.MembershipJoin && (intent == nil || !portal.roomIsPublic(ctx)) {
			content.Membership = event.MembershipInvite
			if intent != nil {
				wrappedContent.Raw["fi.mau.will_auto_accept"] = true
			}
			if thisEvtSender.GetMXID() == extraUserID {
				thisEvtSender = portal.Bridge.Bot
			}
		}
		addLogContext := func(e *zerolog.Event) *zerolog.Event {
			return e.Stringer("target_user_id", extraUserID).
				Stringer("sender_user_id", thisEvtSender.GetMXID()).
				Str("prev_membership", string(currentMember.Membership))
		}
		if currentMember != nil && currentMember.Membership == event.MembershipBan && member.Membership != event.MembershipLeave {
			unbanContent := *content
			unbanContent.Membership = event.MembershipLeave
			wrappedUnbanContent := &event.Content{Parsed: &unbanContent}
			_, err = portal.sendStateWithIntentOrBot(ctx, thisEvtSender, event.StateMember, extraUserID.String(), wrappedUnbanContent, ts)
			if err != nil {
				addLogContext(log.Err(err)).
					Str("new_membership", string(unbanContent.Membership)).
					Msg("Failed to unban user to update membership")
			} else {
				addLogContext(log.Trace()).
					Str("new_membership", string(unbanContent.Membership)).
					Msg("Unbanned user to update membership")
				currentMember.Membership = event.MembershipLeave
			}
		}
		if (content.Membership == event.MembershipJoin || content.Membership == event.MembershipKnock) && intent != nil && intent.GetMXID() == extraUserID {
			_, err = intent.SendState(ctx, portal.MXID, event.StateMember, extraUserID.String(), wrappedContent, ts)
		} else {
			_, err = portal.sendStateWithIntentOrBot(ctx, thisEvtSender, event.StateMember, extraUserID.String(), wrappedContent, ts)
		}
		if err != nil {
			addLogContext(log.Err(err)).
				Str("new_membership", string(content.Membership)).
				Msg("Failed to update user membership")
		} else {
			addLogContext(log.Trace()).
				Str("new_membership", string(content.Membership)).
				Msg("Updated membership in room")
			currentMember.Membership = content.Membership

			if intent != nil && content.Membership == event.MembershipInvite && member.Membership == event.MembershipJoin {
				content.Membership = event.MembershipJoin
				wrappedJoinContent := &event.Content{Parsed: content, Raw: exmaps.NonNilClone(member.MemberEventExtra)}
				addExcludeFromTimeline(wrappedContent.Raw)
				_, err = intent.SendState(ctx, portal.MXID, event.StateMember, intent.GetMXID().String(), wrappedJoinContent, ts)
				if err != nil {
					addLogContext(log.Err(err)).
						Str("new_membership", string(content.Membership)).
						Msg("Failed to join with intent")
				} else {
					addLogContext(log.Trace()).
						Str("new_membership", string(content.Membership)).
						Msg("Joined room with intent")
				}
			}
		}
		return true
	}
	syncIntent := func(intent MatrixAPI, member ChatMember) {
		if !syncUser(intent.GetMXID(), member, intent) {
			return
		}
		if member.Membership == event.MembershipJoin || member.Membership == "" {
			err = intent.EnsureJoined(ctx, portal.MXID)
			if err != nil {
				log.Err(err).
					Stringer("user_id", intent.GetMXID()).
					Msg("Failed to ensure user is joined to room")
			}
		}
	}
	for _, member := range members.MemberMap {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if member.Sender != "" && member.UserInfo != nil {
			ghost, err := portal.Bridge.GetGhostByID(ctx, member.Sender)
			if err != nil {
				zerolog.Ctx(ctx).Err(err).Str("ghost_id", string(member.Sender)).Msg("Failed to get ghost from member list to update info")
			} else {
				if current, ok := currentMembers[ghost.Intent.GetMXID()]; ok && current.Membership == event.MembershipJoin && ptr.Val(member.Nickname) == "" {
					ghost.reconcileProfile(ctx, current, member.UserInfo)
				}
				ghost.UpdateInfo(ctx, member.UserInfo)
			}
		}
		intent, extraUserID, err := portal.getIntentAndUserMXIDFor(ctx, member.EventSender, source, loginsInPortal, 0)
		if err != nil {
			return err
		}
		if intent != nil {
			syncIntent(intent, member)
		}
		if extraUserID != "" {
			syncUser(extraUserID, member, nil)
		}
	}
	if powerChanged {
		_, err = portal.sendStateWithIntentOrBot(ctx, sender, event.StatePowerLevels, "", &event.Content{Parsed: currentPower}, ts)
		if err != nil {
			log.Err(err).Msg("Failed to update power levels")
		}
	}
	portal.updateOtherUser(ctx, members)
	if members.IsFull {
		for extraMember, memberEvt := range currentMembers {
			if memberEvt.Membership == event.MembershipLeave || memberEvt.Membership == event.MembershipBan {
				continue
			}
			if !portal.Bridge.IsGhostMXID(extraMember) && (portal.Relay != nil || !portal.Bridge.Config.KickMatrixUsers) {
				continue
			}
			_, err = portal.Bridge.Bot.SendState(ctx, portal.MXID, event.StateMember, extraMember.String(), &event.Content{
				Parsed: &event.MemberEventContent{
					Membership:  event.MembershipLeave,
					AvatarURL:   memberEvt.AvatarURL,
					Displayname: memberEvt.Displayname,
					Reason:      "User is not in remote chat",
				},
				Raw: map[string]any{
					"com.beeper.exclude_from_timeline": members.ExcludeChangesFromTimeline,
				},
			}, time.Now())
			if err != nil {
				zerolog.Ctx(ctx).Err(err).
					Stringer("user_id", extraMember).
					Msg("Failed to remove user from room")
			}
		}
	}
	return nil
}

func (portal *Portal) updateUserLocalInfo(ctx context.Context, info *UserLocalPortalInfo, source *UserLogin, didJustCreate bool) {
	if portal.MXID == "" {
		return
	}
	dp := source.User.DoublePuppet(ctx)
	if dp == nil {
		return
	}
	dmMarkingMatrixAPI, canMarkDM := dp.(MarkAsDMMatrixAPI)
	if canMarkDM && portal.OtherUserID != "" && portal.RoomType == database.RoomTypeDM {
		dmGhost, err := portal.Bridge.GetGhostByID(ctx, portal.OtherUserID)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to get DM ghost to mark room as DM")
		} else if err = dmMarkingMatrixAPI.MarkAsDM(ctx, portal.MXID, dmGhost.Intent.GetMXID()); err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to mark room as DM")
		}
	}
	if info == nil || (info.MutedUntil == nil && info.Tag == nil) {
		return
	}
	prev, err := portal.Bridge.DB.UserPortal.Get(ctx, source.UserLogin, portal.PortalKey)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to get user portal to check previous mute and tag")
		return
	} else if prev == nil {
		prev = database.UserPortalFor(source.UserLogin, portal.PortalKey)
	}
	update := prev.CopyWithoutValues()
	if info.MutedUntil != nil && portal.Bridge.Config.BridgeMute {
		mutedUntil := normalizeMutedUntil(*info.MutedUntil)
		known := !prev.MutedUntil.IsZero()
		if !known || !normalizeMutedUntil(prev.MutedUntil).Equal(mutedUntil) || didJustCreate {
			var err error
			if (didJustCreate && mutedUntil.After(time.Now())) || (!didJustCreate && known && !portal.Bridge.Config.MuteOnlyOnCreate) {
				err = dp.MuteRoom(ctx, portal.MXID, *info.MutedUntil)
			}
			if err != nil {
				zerolog.Ctx(ctx).Err(err).Msg("Failed to mute room")
				if didJustCreate {
					update.MutedUntil = Unmuted
				}
			} else {
				update.MutedUntil = mutedUntil
			}
		}
	}
	if info.Tag != nil &&
		len(portal.Bridge.Config.OnlyBridgeTags) > 0 &&
		(*info.Tag == "" || slices.Contains(portal.Bridge.Config.OnlyBridgeTags, *info.Tag)) &&
		(prev.Tag == nil || *prev.Tag != *info.Tag || didJustCreate) {
		var err error
		if (didJustCreate && *info.Tag != "") || (!didJustCreate && prev.Tag != nil && !portal.Bridge.Config.TagOnlyOnCreate) {
			err = dp.TagRoom(ctx, portal.MXID, *info.Tag, *info.Tag != "")
		}
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to tag room")
			if didJustCreate {
				update.Tag = ptr.Ptr[event.RoomTag]("")
			}
		} else {
			update.Tag = ptr.Ptr(*info.Tag)
		}
	}
	if !update.MutedUntil.IsZero() || update.Tag != nil {
		err = portal.Bridge.DB.UserPortal.Put(ctx, update)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to save user portal mute and tag")
		}
	}
}

func normalizeMutedUntil(mutedUntil time.Time) time.Time {
	if mutedUntil.Before(time.Now()) {
		return Unmuted
	}
	return time.UnixMilli(mutedUntil.UnixMilli())
}

func DisappearingMessageNotice(expiration time.Duration, implicit bool) *event.MessageEventContent {
	formattedDuration := exfmt.DurationCustom(expiration, nil, exfmt.Day, time.Hour, time.Minute, time.Second)
	content := &event.MessageEventContent{
		MsgType:  event.MsgNotice,
		Body:     fmt.Sprintf("Set the disappearing message timer to %s", formattedDuration),
		Mentions: &event.Mentions{},
	}
	if expiration == 0 {
		if implicit {
			content.Body = "Automatically turned off disappearing messages because incoming message is not disappearing"
		} else {
			content.Body = "Turned off disappearing messages"
		}
	} else if implicit {
		content.Body = fmt.Sprintf("Automatically enabled disappearing message timer (%s) because incoming message is disappearing", formattedDuration)
	}
	return content
}

type UpdateDisappearingSettingOpts struct {
	Sender     MatrixAPI
	Timestamp  time.Time
	Implicit   bool
	Save       bool
	SendNotice bool

	ExcludeFromTimeline bool
}

func (portal *Portal) UpdateDisappearingSetting(
	ctx context.Context,
	setting database.DisappearingSetting,
	opts UpdateDisappearingSettingOpts,
) bool {
	setting = setting.Normalize()
	if portal.Disappear.Timer == setting.Timer && portal.Disappear.Type == setting.Type {
		return false
	}
	portal.Disappear.Type = setting.Type
	portal.Disappear.Timer = setting.Timer
	if opts.Save {
		err := portal.Save(ctx)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to save portal to database after updating disappearing setting")
		}
	}
	if portal.MXID == "" {
		return true
	}

	if opts.Sender == nil {
		opts.Sender = portal.Bridge.Bot
	}
	if opts.Timestamp.IsZero() {
		opts.Timestamp = time.Now()
	}
	portal.sendRoomMeta(
		ctx,
		opts.Sender,
		opts.Timestamp,
		event.StateBeeperDisappearingTimer,
		"",
		setting.ToEventContent(),
		opts.ExcludeFromTimeline,
		nil,
	)

	if !opts.SendNotice {
		return true
	}
	content := DisappearingMessageNotice(setting.Timer, opts.Implicit)
	_, err := opts.Sender.SendMessage(ctx, portal.MXID, event.EventMessage, &event.Content{
		Parsed: content,
		Raw: map[string]any{
			"com.beeper.action_message": map[string]any{
				"type":       "disappearing_timer",
				"timer":      setting.Timer.Milliseconds(),
				"timer_type": setting.Type,
				"implicit":   opts.Implicit,
			},
		},
	}, &MatrixSendExtra{Timestamp: opts.Timestamp})
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to send disappearing messages notice")
	} else {
		zerolog.Ctx(ctx).Debug().
			Dur("new_timer", portal.Disappear.Timer).
			Bool("implicit", opts.Implicit).
			Msg("Sent disappearing messages notice")
	}
	return true
}

func (portal *Portal) updateParent(ctx context.Context, newParentID networkid.PortalID, source *UserLogin) bool {
	newParent := networkid.PortalKey{ID: newParentID}
	if portal.Bridge.Config.SplitPortals && newParentID != "" {
		newParent.Receiver = portal.Receiver
	}
	if portal.ParentKey == newParent {
		return false
	}
	var err error
	if portal.MXID != "" && portal.InSpace && portal.Parent != nil && portal.Parent.MXID != "" {
		err = portal.toggleSpace(ctx, portal.Parent.MXID, true, true)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Stringer("old_space_mxid", portal.Parent.MXID).Msg("Failed to remove portal from old space")
		}
	}
	if newParent.ID != "" {
		portal.Parent, err = portal.Bridge.GetPortalByKey(ctx, newParent)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to get new parent portal")
			return false
		}
	} else {
		portal.Parent = nil
	}
	portal.ParentKey = newParent
	portal.InSpace = false
	if portal.MXID != "" && portal.Parent == nil {
		portal.addToUserSpaces(ctx)
	}
	if parent := portal.Parent; portal.MXID != "" && parent != nil && (source != nil || parent.MXID != "") {
		if parent.MXID == "" {
			zerolog.Ctx(ctx).Info().Msg("Parent portal doesn't exist, creating")
			err = parent.CreateMatrixRoom(ctx, source, nil)
			if err != nil {
				zerolog.Ctx(ctx).Err(err).Msg("Failed to create parent portal")
			}
		}
		if parent.MXID != "" {
			portal.addToParentSpaceAndSave(ctx, parent, false)
		}
	}
	return true
}

func (portal *Portal) updateParentWithoutRoom(ctx context.Context, source *UserLogin, evt RemoteChatInfoChange) bool {
	change, err := evt.GetChatInfoChange(ctx, portal)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to get chat info change for portal without room")
		return false
	} else if change == nil || change.ChatInfo == nil || change.ChatInfo.ParentID == nil {
		return false
	} else if portal.updateParent(ctx, *change.ChatInfo.ParentID, source) {
		if err = portal.Save(ctx); err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to save portal after updating parent")
			return false
		}
	}
	return true
}

func (portal *Portal) lockedUpdateInfoFromGhost(ctx context.Context, ghost *Ghost) {
	portal.roomCreateLock.Lock()
	defer portal.roomCreateLock.Unlock()
	portal.UpdateInfoFromGhost(ctx, ghost)
}

func (portal *Portal) UpdateInfoFromGhost(ctx context.Context, ghost *Ghost) (changed bool) {
	if portal.NameIsCustom || !portal.Bridge.Config.PrivateChatPortalMeta || (portal.OtherUserID == "" && ghost == nil) || portal.RoomType != database.RoomTypeDM {
		return
	}
	var err error
	if ghost == nil {
		ghost, err = portal.Bridge.GetGhostByID(ctx, portal.OtherUserID)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to get ghost to update info from")
			return
		}
	}
	changed = portal.updateName(ctx, ghost.Name, nil, time.Time{}, false) || changed
	// Don't change avatar if the ghost avatar upload failed (has ID, but no MXC and AvatarSet is false)
	if ghost.AvatarMXC != "" || ghost.AvatarSet || ghost.AvatarID == "" {
		changed = portal.updateAvatar(ctx, &Avatar{
			ID:     ghost.AvatarID,
			MXC:    ghost.AvatarMXC,
			Hash:   ghost.AvatarHash,
			Remove: ghost.AvatarID == "" || ghost.AvatarMXC == "",
		}, nil, time.Time{}, false) || changed
	}
	return
}

func (portal *Portal) UpdateInfo(ctx context.Context, info *ChatInfo, source *UserLogin, sender MatrixAPI, ts time.Time) {
	changed := false
	if info.Name == DefaultChatName {
		if portal.NameIsCustom {
			portal.NameIsCustom = false
			changed = portal.updateName(ctx, "", sender, ts, info.ExcludeChangesFromTimeline) || changed
		}
	} else if info.Name != nil {
		portal.NameIsCustom = true
		changed = portal.updateName(ctx, *info.Name, sender, ts, info.ExcludeChangesFromTimeline) || changed
	}
	if info.Avatar != nil {
		portal.NameIsCustom = true
		changed = portal.updateAvatar(ctx, info.Avatar, sender, ts, info.ExcludeChangesFromTimeline) || changed
	}
	if info.Type != nil && portal.RoomType != *info.Type {
		if portal.MXID != "" && (*info.Type == database.RoomTypeSpace || portal.RoomType == database.RoomTypeSpace) {
			zerolog.Ctx(ctx).Warn().
				Str("current_type", string(portal.RoomType)).
				Str("target_type", string(*info.Type)).
				Msg("Tried to change existing room type from/to space")
		} else {
			changed = true
			portal.RoomType = *info.Type
		}
	}
	if info.ParentID != nil {
		changed = portal.updateParent(ctx, *info.ParentID, source) || changed
	}

	// if the name, avatar, parent, or room type changes, we need to resend m.bridge events to each child portal as well
	childInfoChanged := changed

	if info.Topic != nil {
		changed = portal.updateTopic(ctx, *info.Topic, sender, ts, info.ExcludeChangesFromTimeline) || changed
	}
	if info.Disappear != nil {
		changed = portal.UpdateDisappearingSetting(ctx, *info.Disappear, UpdateDisappearingSettingOpts{
			Sender:    sender,
			Timestamp: ts,
			Implicit:  false,
			Save:      false,

			SendNotice:          !info.ExcludeChangesFromTimeline,
			ExcludeFromTimeline: info.ExcludeChangesFromTimeline,
		}) || changed
	}
	if info.JoinRule != nil {
		// TODO change detection instead of spamming this every time?
		portal.sendRoomMeta(ctx, sender, ts, event.StateJoinRules, "", info.JoinRule, info.ExcludeChangesFromTimeline, nil)
	}
	if info.MessageRequest != nil && *info.MessageRequest != portal.MessageRequest {
		changed = true
		portal.MessageRequest = *info.MessageRequest
	}
	if info.UserBlocked != nil && *info.UserBlocked != portal.UserBlocked && portal.RoomType == database.RoomTypeDM {
		changed = true
		portal.UserBlocked = *info.UserBlocked
	}
	if info.Members != nil && portal.MXID != "" && source != nil {
		err := portal.syncParticipants(ctx, info.Members, source, nil, time.Time{})
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to sync room members")
		}
		// TODO detect changes to functional members list?
	} else if info.Members != nil {
		portal.updateOtherUser(ctx, info.Members)
	}
	changed = portal.UpdateInfoFromGhost(ctx, nil) || changed
	if source != nil {
		source.MarkInPortal(ctx, portal)
		portal.updateUserLocalInfo(ctx, info.UserLocal, source, false)
	}
	if info.CanBackfill && source != nil && portal.MXID != "" {
		err := portal.Bridge.DB.BackfillTask.EnsureExists(ctx, portal.PortalKey, source.ID)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to ensure backfill queue task exists")
		}
		// TODO wake up backfill queue if task was just created
	}
	if info.ExtraUpdates != nil {
		changed = info.ExtraUpdates(ctx, portal) || changed
	}
	// Capabilities must be computed after ExtraUpdates, as connectors apply the metadata they depend on there.
	if source != nil {
		changed = portal.UpdateCapabilities(ctx, source, false) || changed
	}
	if changed {
		portal.UpdateBridgeInfo(ctx)
		err := portal.Save(ctx)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to save portal to database after updating info")
		}
	}
	if childInfoChanged {
		portal.updateChildBridgeInfo(ctx)
	}
}

func (portal *Portal) updateChildBridgeInfo(ctx context.Context) {
	if portal.RoomType != database.RoomTypeSpace {
		return
	}
	portals, err := portal.Bridge.GetChildPortals(ctx, portal.PortalKey)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to get child portals to update bridge info")
		return
	}
	zerolog.Ctx(ctx).Debug().
		Int("child_count", len(portals)).
		Stringer("parent_key", portal.PortalKey).
		Msg("Updating bridge info for child portals")
	for _, child := range portals {
		child.UpdateBridgeInfo(ctx)
		child.updateChildBridgeInfo(ctx)
	}
}

func (portal *Portal) CreateMatrixRoom(ctx context.Context, source *UserLogin, info *ChatInfo) (retErr error) {
	if portal.MXID != "" {
		if source != nil {
			source.MarkInPortal(ctx, portal)
		}
		return nil
	}
	if portal.backgroundCtx.Err() != nil {
		return ErrPortalIsDeleted
	}
	mergedCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	waiter := make(chan struct{})
	closed := false
	evt := &portalCreateEvent{
		ctx:    mergedCtx,
		source: source,
		info:   info,
		cb: func(err error) {
			retErr = err
			if !closed {
				closed = true
				close(waiter)
			}
		},
	}
	if portal.Bridge.Config.PortalEventBuffer == 0 {
		go portal.queueEvent(mergedCtx, evt)
	} else {
		portal.queueEvent(mergedCtx, evt)
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-portal.deleted:
		// This automatically cancels the merged context too
		return ErrPortalIsDeleted
	case <-waiter:
		return
	}
}

func (portal *Portal) getDeterministicRoomID(ctx context.Context, source *UserLogin) id.RoomID {
	roomID := portal.Bridge.Matrix.GenerateDeterministicRoomID(portal.PortalKey)
	lookup, ok := portal.Bridge.Matrix.(MatrixConnectorWithExistingRoomLookup)
	af, ok2 := source.Client.(AltPortalKeyFindingNetworkAPI)
	if !ok || !ok2 {
		return roomID
	}
	log := zerolog.Ctx(ctx)
	alts, err := af.FindAltPortalKeys(ctx, portal.PortalKey)
	if err != nil {
		log.Err(err).Msg("Failed to get alt portal keys")
		return roomID
	} else if len(alts) == 0 {
		return roomID
	}
	altRoomID, err := lookup.FindExistingDeterministicRoomID(ctx, append([]networkid.PortalKey{portal.PortalKey}, alts...))
	if err != nil {
		log.Err(err).Msg("Failed to find existing room for alt portal keys")
		return roomID
	} else if altRoomID == "" || altRoomID == roomID {
		return roomID
	} else if existing, err := portal.Bridge.GetPortalByMXID(ctx, altRoomID); err != nil {
		log.Err(err).Msg("Failed to check if existing room is a portal")
		return roomID
	} else if existing != nil {
		log.Warn().
			Stringer("alt_room_id", altRoomID).
			Object("alt_portal_key", existing.PortalKey).
			Msg("Existing room with alternate portal key belongs to another portal")
		return roomID
	}
	log.Debug().Stringer("alt_room_id", altRoomID).Msg("Found existing room with alternate portal key")
	return altRoomID
}

func (portal *Portal) createMatrixRoomInLoop(ctx context.Context, source *UserLogin, info *ChatInfo, backfillBundle any, archiveIfOld bool) error {
	cancellableCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	portal.cancelRoomCreate.CompareAndSwap(nil, &cancel)
	portal.roomCreateLock.Lock()
	portal.cancelRoomCreate.Store(&cancel)
	defer portal.roomCreateLock.Unlock()
	if portal.MXID != "" {
		if source != nil {
			source.MarkInPortal(ctx, portal)
		}
		return nil
	}
	if cancellableCtx.Err() != nil {
		return cancellableCtx.Err()
	}
	log := zerolog.Ctx(ctx).With().
		Str("action", "create matrix room").
		Logger()
	cancellableCtx = log.WithContext(cancellableCtx)
	ctx = log.WithContext(ctx)
	log.Info().Msg("Creating Matrix room")

	var err error
	if info == nil || info.Members == nil {
		if info != nil {
			log.Warn().Msg("CreateMatrixRoom got info without members. Refetching info")
		}
		info, err = source.Client.GetChatInfo(cancellableCtx, portal)
		if err != nil {
			log.Err(err).Msg("Failed to update portal info for creation")
			return err
		}
	}

	portal.UpdateInfo(cancellableCtx, info, source, nil, time.Time{})
	if cancellableCtx.Err() != nil {
		return cancellableCtx.Err()
	}

	powerLevels := &event.PowerLevelsEventContent{
		Events: map[string]int{
			event.StateTombstone.Type:  100,
			event.StateServerACL.Type:  100,
			event.StateEncryption.Type: 100,
		},
		Users: map[id.UserID]int{
			portal.Bridge.Bot.GetMXID(): 9001,
		},
	}
	initialMembers, extraFunctionalMembers, err := portal.getInitialMemberList(cancellableCtx, info.Members, source, powerLevels)
	if err != nil {
		log.Err(err).Msg("Failed to process participant list for portal creation")
		return err
	}
	powerLevels.EnsureUserLevel(portal.Bridge.Bot.GetMXID(), 9001)

	req := mautrix.ReqCreateRoom{
		Visibility:         "private",
		CreationContent:    make(map[string]any),
		InitialState:       make([]*event.Event, 0, 6),
		Preset:             "private_chat",
		IsDirect:           portal.RoomType == database.RoomTypeDM,
		PowerLevelOverride: powerLevels,
		BeeperLocalRoomID:  portal.getDeterministicRoomID(cancellableCtx, source),
	}
	autoJoinInvites := portal.Bridge.Matrix.GetCapabilities().AutoJoinInvites
	if autoJoinInvites {
		req.BeeperInitialMembers = initialMembers
		// TODO remove this after initial_members is supported in hungryserv
		req.BeeperAutoJoinInvites = true
		req.Invite = initialMembers
	}
	if portal.RoomType == database.RoomTypeSpace {
		req.CreationContent["type"] = event.RoomTypeSpace
	}
	bridgeInfoStateKey, bridgeInfo := portal.getBridgeInfo()
	roomFeatures := source.Client.GetCapabilities(cancellableCtx, portal)
	portal.CapState = database.CapabilityState{
		Source: source.ID,
		ID:     roomFeatures.GetID(),
	}

	req.InitialState = append(req.InitialState, &event.Event{
		Type: event.StateElementFunctionalMembers,
		Content: event.Content{Parsed: &event.ElementFunctionalMembersContent{
			ServiceMembers: append(extraFunctionalMembers, portal.Bridge.Bot.GetMXID()),
		}},
	}, &event.Event{
		StateKey: &bridgeInfoStateKey,
		Type:     event.StateHalfShotBridge,
		Content:  event.Content{Parsed: &bridgeInfo},
	}, &event.Event{
		StateKey: &bridgeInfoStateKey,
		Type:     event.StateBridge,
		Content:  event.Content{Parsed: &bridgeInfo},
	}, &event.Event{
		StateKey: &bridgeInfoStateKey,
		Type:     event.StateBeeperRoomFeatures,
		Content:  event.Content{Parsed: roomFeatures},
	}, &event.Event{
		Type: event.StateTopic,
		Content: event.Content{
			Parsed: &event.TopicEventContent{Topic: portal.Topic},
			Raw: map[string]any{
				"com.beeper.exclude_from_timeline": true,
			},
		},
	})
	if roomFeatures.DisappearingTimer != nil {
		req.InitialState = append(req.InitialState, &event.Event{
			Type: event.StateBeeperDisappearingTimer,
			Content: event.Content{
				Parsed: portal.Disappear.ToEventContent(),
				Raw: map[string]any{
					"com.beeper.exclude_from_timeline": true,
				},
			},
		})
		portal.CapState.Flags |= database.CapStateFlagDisappearingTimerSet
	}
	if portal.Name != "" {
		req.InitialState = append(req.InitialState, &event.Event{
			Type: event.StateRoomName,
			Content: event.Content{
				Parsed: &event.RoomNameEventContent{Name: portal.Name},
				Raw: map[string]any{
					"com.beeper.exclude_from_timeline": true,
				},
			},
		})
	}
	if portal.AvatarMXC != "" {
		req.InitialState = append(req.InitialState, &event.Event{
			Type: event.StateRoomAvatar,
			Content: event.Content{
				Parsed: &event.RoomAvatarEventContent{URL: portal.AvatarMXC},
				Raw: map[string]any{
					"com.beeper.exclude_from_timeline": true,
				},
			},
		})
	}
	if portal.Parent != nil && portal.Parent.MXID != "" {
		req.InitialState = append(req.InitialState, &event.Event{
			StateKey: new(portal.Parent.MXID.String()),
			Type:     event.StateSpaceParent,
			Content: event.Content{Parsed: &event.SpaceParentEventContent{
				Via:       []string{portal.Bridge.Matrix.ServerName()},
				Canonical: true,
			}},
		})
	}
	if info.JoinRule != nil {
		req.InitialState = append(req.InitialState, &event.Event{
			Type:    event.StateJoinRules,
			Content: event.Content{Parsed: info.JoinRule},
		})
	}
	if cancellableCtx.Err() != nil {
		return cancellableCtx.Err()
	}
	source.portalCreateLock.RLock()
	unlockCreate := sync.OnceFunc(source.portalCreateLock.RUnlock)
	defer unlockCreate()
	if source.deleted.Load() {
		return ErrNotLoggedIn
	}
	roomID, err := portal.Bridge.Bot.CreateRoom(ctx, &req)
	if err != nil {
		log.Err(err).Msg("Failed to create Matrix room")
		return err
	}
	log.Info().Stringer("room_id", roomID).Msg("Matrix room created")
	portal.AvatarSet = true
	portal.TopicSet = true
	portal.NameSet = true
	portal.MXID = roomID
	portal.RoomCreated.Set()
	portal.Bridge.cacheLock.Lock()
	portal.Bridge.portalsByMXID[roomID] = portal
	portal.Bridge.cacheLock.Unlock()
	portal.updateLogger()
	err = portal.Save(ctx)
	if err != nil {
		log.Err(err).Msg("Failed to save portal to database after creating Matrix room")
		return err
	}
	unlockCreate()
	if info.CanBackfill && portal.RoomType != database.RoomTypeSpace {
		err = portal.Bridge.DB.BackfillTask.Upsert(ctx, &database.BackfillTask{
			PortalKey:         portal.PortalKey,
			UserLoginID:       source.ID,
			NextDispatchMinTS: time.Now().Add(BackfillMinBackoffAfterRoomCreate),
		})
		if err != nil {
			log.Err(err).Msg("Failed to create backfill queue task after creating room")
		}
		portal.Bridge.WakeupBackfillQueue()
	}
	withoutCancelCtx := zerolog.Ctx(ctx).WithContext(portal.backgroundCtx)
	if parent := portal.Parent; parent != nil {
		if parent.MXID != "" {
			portal.addToParentSpaceAndSave(ctx, parent, true)
		} else {
			log.Info().Msg("Parent portal doesn't exist, creating in background")
			go portal.createParentAndAddToSpace(withoutCancelCtx, source, parent)
		}
	}
	portal.updateUserLocalInfo(ctx, info.UserLocal, source, true)
	if !autoJoinInvites {
		if info.Members == nil {
			dp := source.User.DoublePuppet(ctx)
			if dp != nil {
				err = dp.EnsureJoined(ctx, portal.MXID)
				if err != nil {
					log.Err(err).Msg("Failed to ensure user is joined to room after creation")
				}
			}
		} else {
			err = portal.syncParticipants(ctx, info.Members, source, nil, time.Time{})
			if err != nil {
				log.Err(err).Msg("Failed to sync participants after room creation")
			}
		}
	}
	portal.addToUserSpaces(ctx)
	markDone := info.UserLocal != nil && info.UserLocal.DoneOnCreate
	if info.CanBackfill &&
		portal.Bridge.Config.Backfill.Enabled &&
		portal.RoomType != database.RoomTypeSpace &&
		!portal.Bridge.Background {
		pastUnreadThreshold := portal.doForwardBackfill(ctx, source, nil, backfillBundle)
		isFavourite := info.UserLocal != nil && info.UserLocal.Tag != nil && *info.UserLocal.Tag == event.RoomTagFavourite
		markDone = markDone || (archiveIfOld && pastUnreadThreshold && !isFavourite)
	}
	if markDone {
		if dp, ok := source.User.DoublePuppet(ctx).(MarkAsDoneMatrixAPI); ok {
			if err = dp.MarkAsDone(ctx, portal.MXID); err != nil {
				log.Err(err).Msg("Failed to mark room as done after creation")
			}
		}
	}
	return nil
}

func (portal *Portal) addToUserSpaces(ctx context.Context) {
	if portal.Parent != nil {
		return
	}
	log := zerolog.Ctx(ctx)
	withoutCancelCtx := log.WithContext(portal.backgroundCtx)
	if portal.Receiver != "" {
		login := portal.Bridge.GetCachedUserLoginByID(portal.Receiver)
		if login != nil {
			up, err := portal.Bridge.DB.UserPortal.GetOrCreate(ctx, login.UserLogin, portal.PortalKey)
			if err != nil {
				log.Err(err).Msg("Failed to get user portal to add portal to spaces")
			} else {
				login.inPortalCache.Remove(portal.PortalKey)
				go login.tryAddPortalToSpace(withoutCancelCtx, portal, up.CopyWithoutValues())
			}
		}
	} else {
		userPortals, err := portal.Bridge.DB.UserPortal.GetAllInPortal(ctx, portal.PortalKey)
		if err != nil {
			log.Err(err).Msg("Failed to get user logins in portal to add portal to spaces")
		} else {
			for _, up := range userPortals {
				login := portal.Bridge.GetCachedUserLoginByID(up.LoginID)
				if login != nil {
					login.inPortalCache.Remove(portal.PortalKey)
					go login.tryAddPortalToSpace(withoutCancelCtx, portal, up.CopyWithoutValues())
				}
			}
		}
	}
}

func (portal *Portal) Delete(ctx context.Context) error {
	if portal.backgroundCtx.Err() != nil {
		return nil
	}
	portal.removeInPortalCache(ctx, false)
	err := portal.safeDBDelete(ctx)
	if err != nil {
		return err
	}
	portal.Bridge.cacheLock.Lock()
	defer portal.Bridge.cacheLock.Unlock()
	portal.unlockedDeleteCache()
	return nil
}

func (portal *Portal) safeDBDelete(ctx context.Context) error {
	err := portal.Bridge.DB.Message.DeleteInChunks(ctx, portal.PortalKey)
	if err != nil {
		return fmt.Errorf("failed to delete messages in portal: %w", err)
	}
	// TODO delete child portals?
	return portal.Bridge.DB.Portal.Delete(ctx, portal.PortalKey)
}

func (portal *Portal) RemoveMXID(ctx context.Context) error {
	return portal.removeMXID(ctx, false)
}

func (portal *Portal) removeMXID(ctx context.Context, alreadyLocked bool) error {
	if portal.MXID == "" {
		return nil
	}
	oldMXID := portal.MXID
	portal.MXID = ""
	portal.Relay = nil
	portal.RelayLoginID = ""
	portal.RoomCreated.Clear()
	err := portal.Save(ctx)
	if err != nil {
		return err
	}
	err = portal.Bridge.DB.UserPortal.MarkAllNotInSpace(ctx, portal.PortalKey)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to update in_space flag for user portals after removing portal MXID")
	}
	portal.removeInPortalCache(ctx, alreadyLocked)
	if !alreadyLocked {
		portal.Bridge.cacheLock.Lock()
		defer portal.Bridge.cacheLock.Unlock()
	}
	delete(portal.Bridge.portalsByMXID, oldMXID)
	return nil
}

func (portal *Portal) removeInPortalCache(ctx context.Context, alreadyLocked bool) {
	getLogin := portal.Bridge.GetCachedUserLoginByID
	if alreadyLocked {
		getLogin = func(id networkid.UserLoginID) *UserLogin {
			return portal.Bridge.userLoginsByID[id]
		}
	}
	if portal.Receiver != "" {
		login := getLogin(portal.Receiver)
		if login != nil {
			login.inPortalCache.Remove(portal.PortalKey)
		}
		return
	}
	userPortals, err := portal.Bridge.DB.UserPortal.GetAllInPortal(ctx, portal.PortalKey)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to get user logins in portal to remove user portal cache")
	} else {
		for _, up := range userPortals {
			login := getLogin(up.LoginID)
			if login != nil {
				login.inPortalCache.Remove(portal.PortalKey)
			}
		}
	}
}

func (portal *Portal) unlockedDelete(ctx context.Context) error {
	if portal.backgroundCtx.Err() != nil {
		return nil
	}
	err := portal.safeDBDelete(ctx)
	if err != nil {
		return err
	}
	portal.unlockedDeleteCache()
	return nil
}

func (portal *Portal) unlockedDeleteCache() {
	if portal.backgroundCtx.Err() != nil {
		return
	}
	delete(portal.Bridge.portalsByKey, portal.PortalKey)
	if portal.MXID != "" {
		delete(portal.Bridge.portalsByMXID, portal.MXID)
	}
	portal.cancelBackground()
	if portal.events != nil {
		portal.eventsSendLock.Lock()
		close(portal.events)
		portal.eventsSendLock.Unlock()
		portal.eventsLock.Lock()
		if !portal.eventLoopRunning && len(portal.events) > 0 {
			portal.eventLoopRunning = true
			go portal.drainDeletedEvents()
		}
		portal.eventsLock.Unlock()
	}
}

func finalizeRemoteEvent(ctx context.Context, portal *Portal, evt RemoteEvent, res EventHandlingResult) {
	finalizer, ok := evt.(RemoteEventFinalizer)
	if !ok {
		return
	}
	defer func() {
		if v := recover(); v != nil {
			zerolog.Ctx(ctx).Err(exerrors.RecoverToError(v)).
				Bytes(zerolog.ErrorStackFieldName, debug.Stack()).
				Msg("Finalizer panicked")
		}
	}()
	finalizer.Finalize(context.WithoutCancel(ctx), portal, res)
}

func (portal *Portal) finalizeDroppedEvent(rawEvt portalEvent, res EventHandlingResult) {
	evt, ok := rawEvt.(*portalRemoteEvent)
	if !ok {
		return
	}
	if _, ok := evt.evt.(RemoteEventFinalizer); !ok {
		return
	}
	var ctx context.Context
	defer func() {
		if v := recover(); v != nil {
			log := &portal.Log
			if ctx != nil {
				log = zerolog.Ctx(ctx)
			}
			log.Err(exerrors.RecoverToError(v)).
				Bytes(zerolog.ErrorStackFieldName, debug.Stack()).
				Msg("Finalizer panicked while dropping portal event")
		}
	}()
	ctx = context.WithoutCancel(portal.getEventCtxWithLog(evt, 0))
	evt.evt.(RemoteEventFinalizer).Finalize(ctx, portal, res)
}

func (portal *Portal) drainDeletedEvents() {
	for {
		select {
		case rawEvt, ok := <-portal.events:
			if !ok || rawEvt == nil {
				portal.eventsLock.Lock()
				portal.eventLoopRunning = false
				portal.eventsLock.Unlock()
				return
			}
			portal.finalizeDroppedEvent(rawEvt, portal.deletedEventResult())
		default:
			portal.eventsLock.Lock()
			if len(portal.events) == 0 {
				portal.eventLoopRunning = false
				portal.eventsLock.Unlock()
				return
			}
			portal.eventsLock.Unlock()
		}
	}
}

func (portal *Portal) Save(ctx context.Context) error {
	return portal.Bridge.DB.Portal.Update(ctx, portal.Portal)
}

func (portal *Portal) SetRelay(ctx context.Context, relay *UserLogin) error {
	if portal.Receiver != "" && relay.ID != portal.Receiver {
		return fmt.Errorf("can't set non-receiver login as relay")
	}
	portal.Relay = relay
	if relay == nil {
		portal.RelayLoginID = ""
	} else {
		portal.RelayLoginID = relay.ID
	}
	err := portal.Save(ctx)
	if err != nil {
		return err
	}
	return nil
}
