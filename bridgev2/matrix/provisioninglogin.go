// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package matrix

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"github.com/rs/xid"
	"github.com/rs/zerolog"
	"go.mau.fi/util/exerrors"
	"go.mau.fi/util/exhttp"
	"go.mau.fi/util/ptr"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/bridgev2"
	"maunium.net/go/mautrix/bridgev2/networkid"
	"maunium.net/go/mautrix/bridgev2/status"
	"maunium.net/go/mautrix/id"
)

type stepManager struct {
	next    *bridgev2.LoginStep
	prev    *bridgev2.LoginStep
	started bool
	wait    chan struct{}
	lock    sync.Mutex
	err     error

	reqCounter int

	pendingHTTP   chan *bridgev2.LoginClientHTTPResponse
	cancelledHTTP string
	stepCancel    context.CancelCauseFunc
	stepResult    *stepExecutionResult
	cancelling    bool
}

type stepExecutionResult struct {
	step *bridgev2.LoginStep
	err  error
}

func (sm *stepManager) GetNext() (*bridgev2.LoginStep, error) {
	sm.lock.Lock()
	defer sm.lock.Unlock()
	return sm.next, sm.err
}

func (sm *stepManager) getStepResult(stepResult *stepExecutionResult) (*bridgev2.LoginStep, error) {
	sm.lock.Lock()
	defer sm.lock.Unlock()
	if stepResult != nil && stepResult.err != nil {
		return nil, stepResult.err
	}
	return sm.next, sm.err
}

func (sm *stepManager) WithLock(fn func(*stepManager) error) error {
	sm.lock.Lock()
	defer sm.lock.Unlock()
	return fn(sm)
}

func (sm *stepManager) WithNonErroringLock(fn func(*stepManager)) {
	sm.lock.Lock()
	defer sm.lock.Unlock()
	fn(sm)
}

type ProvLogin struct {
	ID       string
	UserMXID id.UserID
	Process  bridgev2.LoginProcess
	step     *stepManager
	Override *bridgev2.UserLogin

	challengeFor networkid.UserLoginID

	ClientCapabilities bridgev2.ClientCapabilities
	ClientFingerprints map[string]string

	HTTPLock            sync.Mutex
	fingerprint         string
	streamsLock         sync.Mutex
	streams             map[string]*loginClientStream
	websocketEnabled    bool
	acceptsGzipResponse bool

	Ctx       context.Context
	CancelCtx context.CancelFunc

	createdAt    time.Time
	activityLock sync.Mutex
	lastActivity time.Time
	openRequests int
}

// trackRequest marks a request for the login as open and returns a function that marks it as closed.
func (login *ProvLogin) trackRequest() func() {
	login.activityLock.Lock()
	login.openRequests++
	login.lastActivity = time.Now()
	login.activityLock.Unlock()
	return func() {
		login.activityLock.Lock()
		login.openRequests--
		login.lastActivity = time.Now()
		login.activityLock.Unlock()
	}
}

// ActiveLogin describes a login process that hasn't finished yet.
type ActiveLogin struct {
	ID       string
	UserMXID id.UserID
	// CreatedAt is when the login process was created. Login processes time out 30 minutes after this.
	CreatedAt time.Time
	// LastActivity is when a request for the login process was last opened or closed.
	LastActivity time.Time
	// OpenRequests is the number of requests for the login process that are currently being handled,
	// such as a display_and_wait step that is waiting for the user to scan a QR code.
	// It counts HTTP requests, not step execution: a step keeps running after the client
	// disconnects, so a login whose client is re-polling may briefly have no open requests.
	OpenRequests int
}

// ActiveLogins returns the provisioning API login processes that haven't finished yet.
// Logins started with the login bot command are not included.
//
// Login processes only exist in memory, so stopping the bridge loses them. Callers that control
// the bridge lifecycle can use this to postpone a stop while a login is in progress.
func (prov *ProvisioningAPI) ActiveLogins() []ActiveLogin {
	prov.loginsLock.RLock()
	defer prov.loginsLock.RUnlock()
	active := make([]ActiveLogin, 0, len(prov.logins))
	for _, login := range prov.logins {
		if login.Ctx.Err() != nil {
			continue
		}
		login.activityLock.Lock()
		active = append(active, ActiveLogin{
			ID:           login.ID,
			UserMXID:     login.UserMXID,
			CreatedAt:    login.createdAt,
			LastActivity: login.lastActivity,
			OpenRequests: login.openRequests,
		})
		login.activityLock.Unlock()
	}
	return active
}

const (
	completedLoginGeneration     = 10 * time.Minute
	completedLoginGenerationSize = 128
)

const loginTimeout = 30 * time.Minute

var ErrNilStep = errors.New("bridge returned nil step with no error")
var ErrTooManyLogins = bridgev2.RespError{ErrCode: "FI.MAU.BRIDGE.TOO_MANY_LOGINS", Err: "Maximum number of logins exceeded", StatusCode: http.StatusForbidden, LoginErrorKind: mautrix.LoginErrorKindUserAccount}

// Deprecated: kept for backward compatibility, use bridgev2.ErrLoginCancelled.
var ErrLoginCancelled = bridgev2.ErrLoginCancelled

// Deprecated: kept for backward compatibility, use bridgev2.ErrLoginTimedOut.
var ErrLoginTimedOut = bridgev2.ErrLoginTimedOut

var ErrLoginLost = bridgev2.RespError{ErrCode: "FI.MAU.BRIDGE.LOGIN_LOST", Err: "Login process may have been lost because the bridge restarted", StatusCode: http.StatusGone, LoginErrorKind: mautrix.LoginErrorKindInternal}
var ErrNoPendingChallenge = bridgev2.RespError{ErrCode: "FI.MAU.BRIDGE.NO_PENDING_CHALLENGE", Err: "No pending challenge to resolve", StatusCode: http.StatusNotFound, LoginErrorKind: mautrix.LoginErrorKindAbandoned}
var ErrLoginAlreadyFinished = bridgev2.RespError{ErrCode: "FI.MAU.BRIDGE.LOGIN_ALREADY_FINISHED", Err: "Login process was already finished", StatusCode: http.StatusGone}

func (prov *ProvisioningAPI) readLoginStartRequest(w http.ResponseWriter, r *http.Request) (ReqLoginStart, bool) {
	var req ReqLoginStart
	if err := json.UnmarshalRead(r.Body, &req); err != nil && r.Header.Get("Content-Type") == "application/json" && r.ContentLength != 0 {
		zerolog.Ctx(r.Context()).Err(err).Msg("Failed to decode request body")
		mautrix.MNotJSON.WithMessage("Failed to decode request body").Write(w)
		return ReqLoginStart{}, false
	}
	clientCaps := req.ClientCapabilities
	if r.URL.Query().Get("client_http") == "1" && !slices.Contains(clientCaps, bridgev2.ClientCapabilityHTTP) {
		clientCaps = append(clientCaps, bridgev2.ClientCapabilityHTTP)
	}
	if r.URL.Query().Get("client_websocket") == "2" && !slices.Contains(clientCaps, bridgev2.ClientCapabilityWebSocket) {
		clientCaps = append(clientCaps, bridgev2.ClientCapabilityWebSocket)
	}
	if prov.br.Websocket {
		clientCaps = slices.DeleteFunc(clientCaps, func(capability bridgev2.ClientCapability) bool {
			return capability == bridgev2.ClientCapabilityWebSocket
		})
	}
	req.ClientCapabilities = clientCaps
	if !clientCaps.Has(bridgev2.ClientCapabilityHTTP) && !clientCaps.Has(bridgev2.ClientCapabilityWebSocket) {
		req.ClientFingerprints = nil
	} else if len(req.ClientFingerprints) > 0 {
		maps.DeleteFunc(req.ClientFingerprints, func(k, v string) bool {
			return k == "" || v == ""
		})
		if len(req.ClientFingerprints) == 0 {
			req.ClientFingerprints = nil
		}
	} else {
		req.ClientFingerprints = nil
	}
	return req, true
}

func (prov *ProvisioningAPI) PostLoginStart(w http.ResponseWriter, r *http.Request) {
	overrideLogin, failed := prov.GetExplicitLoginForRequest(w, r)
	if failed {
		return
	}
	startReq, ok := prov.readLoginStartRequest(w, r)
	if !ok {
		return
	}
	user := prov.GetUser(r)
	if overrideLogin == nil && user.HasTooManyLogins() {
		ErrTooManyLogins.AppendMessage(" (%d)", user.Permissions.MaxLogins).Write(w)
		return
	}
	login, err := prov.net.CreateLogin(r.Context(), user, r.PathValue("flowID"))
	if err != nil {
		zerolog.Ctx(r.Context()).Err(err).Msg("Failed to create login process")
		respondWithLoginError(r.Context(), w, err, "Internal error creating login process")
		return
	}
	provLogin := newProvLogin(prov, user, login, startReq.ClientCapabilities, startReq.ClientFingerprints, overrideLogin, "")
	prov.loginsLock.Lock()
	prov.logins[provLogin.ID] = provLogin
	prov.loginsLock.Unlock()
	prov.startLogin(w, r, provLogin)
}

func (prov *ProvisioningAPI) PostLoginChallenge(w http.ResponseWriter, r *http.Request) {
	userLogin, failed := prov.GetExplicitLoginForRequest(w, r)
	if failed {
		return
	} else if userLogin == nil {
		ErrNotLoggedIn.Write(w)
		return
	}
	startReq, ok := prov.readLoginStartRequest(w, r)
	if !ok {
		return
	}
	challengeable, ok := userLogin.Client.(bridgev2.ChallengeProvidingNetworkAPI)
	if !ok {
		ErrNoPendingChallenge.Write(w)
		return
	}
	process, err := challengeable.Challenge(r.Context())
	if err != nil {
		zerolog.Ctx(r.Context()).Err(err).Msg("Failed to create challenge process")
		respondWithLoginError(r.Context(), w, err, "Internal error creating challenge process")
		return
	} else if process == nil {
		ErrNoPendingChallenge.Write(w)
		return
	}
	provLogin := newProvLogin(prov, prov.GetUser(r), process, startReq.ClientCapabilities, startReq.ClientFingerprints, nil, userLogin.ID)
	prov.loginsLock.Lock()
	existing := prov.findChallengeLoginLocked(userLogin.ID, startReq.ClientCapabilities, startReq.ClientFingerprints)
	if existing == nil {
		prov.logins[provLogin.ID] = provLogin
	}
	prov.loginsLock.Unlock()
	if existing != nil {
		process.Cancel()
		provLogin.CancelCtx()
		prov.respondWithExistingChallenge(w, r, existing)
		return
	}
	prov.startLogin(w, r, provLogin)
}

func (prov *ProvisioningAPI) findChallengeLoginLocked(loginID networkid.UserLoginID, clientCaps bridgev2.ClientCapabilities, clientFingerprints map[string]string) *ProvLogin {
	for _, login := range prov.logins {
		if login.challengeFor != loginID || login.Ctx.Err() != nil {
			continue
		}
		if slices.ContainsFunc(login.ClientCapabilities, func(capability bridgev2.ClientCapability) bool {
			return !clientCaps.Has(capability)
		}) {
			continue
		}
		if (login.ClientCapabilities.Has(bridgev2.ClientCapabilityHTTP) || login.ClientCapabilities.Has(bridgev2.ClientCapabilityWebSocket)) &&
			!maps.Equal(login.ClientFingerprints, clientFingerprints) {
			continue
		}
		return login
	}
	return nil
}

func (prov *ProvisioningAPI) respondWithExistingChallenge(w http.ResponseWriter, r *http.Request, login *ProvLogin) {
	defer login.trackRequest()()
	var wait chan struct{}
	login.step.WithNonErroringLock(func(sm *stepManager) {
		if sm.next == nil && sm.err == nil {
			wait = sm.wait
		}
	})
	if wait != nil {
		select {
		case <-wait:
		case <-r.Context().Done():
			return
		}
	}
	nextStep, err := login.step.GetNext()
	if err != nil {
		respondWithLoginError(r.Context(), w, err, "Internal error in challenge process")
		return
	}
	zerolog.Ctx(r.Context()).Info().
		Str("login_id", login.ID).
		Str("challenge_for", string(login.challengeFor)).
		Msg("Returning existing challenge process")
	writeLoginStep(w, r, login.ID, nextStep)
}

func newProvLogin(
	prov *ProvisioningAPI,
	user *bridgev2.User,
	process bridgev2.LoginProcess,
	clientCaps bridgev2.ClientCapabilities,
	clientFingerprints map[string]string,
	override *bridgev2.UserLogin,
	challengeFor networkid.UserLoginID,
) *ProvLogin {
	loginID := xid.New().String()
	now := time.Now()
	ctx, cancel := context.WithTimeout(prov.br.Bridge.BackgroundCtx, loginTimeout)
	ctx = user.Log.With().
		Str("login_id", loginID).
		Logger().WithContext(ctx)
	return &ProvLogin{
		ID:                 loginID,
		UserMXID:           user.MXID,
		Process:            process,
		Override:           override,
		ClientCapabilities: clientCaps,
		ClientFingerprints: clientFingerprints,
		Ctx:                ctx,
		CancelCtx:          cancel,

		createdAt:    now,
		lastActivity: now,

		challengeFor: challengeFor,
		// The HTTP over websocket proxy only allows JSON bodies, so the custom gzip format can't be used.
		acceptsGzipResponse: !prov.br.Websocket,
		step: &stepManager{
			started: true,
			wait:    make(chan struct{}),
		},
	}
}

func (prov *ProvisioningAPI) startLogin(w http.ResponseWriter, r *http.Request, provLogin *ProvLogin) {
	defer provLogin.trackRequest()()
	loginID := provLogin.ID
	clientCaps := provLogin.ClientCapabilities
	ch := provLogin.step.wait
	go prov.handleLoginTimeout(provLogin)
	zerolog.Ctx(r.Context()).Info().
		Str("login_id", loginID).
		Str("challenge_for", string(provLogin.challengeFor)).
		Any("client_capabilities", clientCaps).
		Any("client_fingerprints", provLogin.ClientFingerprints).
		Msg("Created login process, now starting")

	var rt bridgev2.FingerprintingRoundTripper
	var wsrt bridgev2.FingerprintingRoundTripper
	if clientCaps.Has(bridgev2.ClientCapabilityHTTP) {
		rt = provLogin
	}
	if clientCaps.Has(bridgev2.ClientCapabilityWebSocket) {
		provLogin.websocketEnabled = true
		wsrt = provLogin
	}
	go prov.executeStep(provLogin, provLogin.Ctx, "start", nil, nil, &bridgev2.LoginStartParams{
		Override:           provLogin.Override,
		HTTP:               rt,
		WebSocketHTTP:      wsrt,
		ClientCapabilities: clientCaps,
		ClientFingerprints: maps.Clone(provLogin.ClientFingerprints),
	}, nil)
	select {
	case <-ch:
	case <-r.Context().Done():
		prov.deleteLogin(provLogin, nil, true, bridgev2.ErrLoginCancelled)
		return
	}
	firstStep, err := provLogin.step.GetNext()
	if err != nil {
		zerolog.Ctx(r.Context()).Err(err).Msg("Failed to start login")
		respondWithLoginError(r.Context(), w, err, "Internal error starting login")
		return
	}
	zerolog.Ctx(r.Context()).Info().
		Str("login_id", loginID).
		Object("first_step", firstStep).
		Msg("Started login process")
	writeLoginStep(w, r, loginID, firstStep)
}

func (prov *ProvisioningAPI) getLogin(w http.ResponseWriter, r *http.Request, allowCompleted bool) *ProvLogin {
	loginID := r.PathValue("loginProcessID")
	prov.loginsLock.RLock()
	login := prov.logins[loginID]
	completedLogin := prov.completedLogins[loginID]
	if completedLogin == nil {
		completedLogin = prov.prevCompletedLogins[loginID]
	}
	prov.loginsLock.RUnlock()
	if login != nil && login.UserMXID == prov.GetUser(r).MXID {
		return login
	} else if allowCompleted && login == nil && completedLogin != nil && completedLogin.userID == prov.GetUser(r).MXID {
		if completedLogin.err != nil {
			respondWithLoginError(r.Context(), w, completedLogin.err, "Internal error in login step")
			return nil
		}
		writeLoginStep(w, r, loginID, &bridgev2.LoginStep{
			Type:         bridgev2.LoginStepTypeComplete,
			StepID:       "fi.mau.bridgev2.already_completed",
			Instructions: completedLogin.instructions,
			CompleteParams: &bridgev2.LoginCompleteParams{
				UserLoginID: completedLogin.userLoginID,
			},
		})
		return nil
	}
	// Logins time out after 30 minutes, so an ID from before the restart but newer than that was still running.
	if parsedID, err := xid.FromString(loginID); login == nil && err == nil &&
		parsedID.Time().Before(prov.startedAt) && parsedID.Time().After(prov.startedAt.Add(-loginTimeout)) {
		zerolog.Ctx(r.Context()).Warn().Str("login_id", loginID).Msg("Login was started before the bridge restarted")
		ErrLoginLost.Write(w)
		return nil
	}
	zerolog.Ctx(r.Context()).Warn().Str("login_id", loginID).Msg("Login not found")
	mautrix.MNotFound.WithMessage("Login not found").WithLoginErrorKind(mautrix.LoginErrorKindAbandoned).Write(w)
	return nil
}

func (prov *ProvisioningAPI) PostLoginStep(w http.ResponseWriter, r *http.Request) {
	login := prov.getLogin(w, r, true)
	if login == nil {
		return
	}
	defer login.trackRequest()()
	txnID := r.URL.Query().Get("txn_id")
	stepID := r.PathValue("stepID")
	stepType := bridgev2.LoginStepType(r.PathValue("stepType"))
	var params map[string]string
	var rawParams jsontext.Value
	switch stepType {
	case bridgev2.LoginStepTypeUserInput, bridgev2.LoginStepTypeCookies:
		err := json.UnmarshalRead(r.Body, &params)
		if err != nil {
			zerolog.Ctx(r.Context()).Err(err).Msg("Failed to decode request body")
			mautrix.MNotJSON.WithMessage("Failed to decode request body").Write(w)
			return
		}
	case bridgev2.LoginStepTypeWebAuthn:
		var err error
		rawParams, err = io.ReadAll(r.Body)
		if err != nil {
			zerolog.Ctx(r.Context()).Err(err).Msg("Failed to read request body")
			mautrix.MNotJSON.WithMessage("Failed to read request body").Write(w)
			return
		} else if !jsontext.Value(rawParams).IsValid() {
			mautrix.MNotJSON.WithMessage("Request body is not valid JSON").Write(w)
			return
		}
	case bridgev2.LoginStepTypeDisplayAndWait:
		// no params
	case bridgev2.LoginStepTypeComplete:
		ErrLoginAlreadyFinished.Write(w)
		return
	default:
		mautrix.MUnrecognized.WithMessage("Invalid step type %q", r.PathValue("stepType")).Write(w)
		return
	}
	resp, err := prov.doLoginStep(r.Context(), login, stepType, stepID, txnID, params, rawParams)
	if err != nil {
		zerolog.Ctx(r.Context()).Err(err).Msg("Failed to complete login step")
		respondWithLoginError(r.Context(), w, err, "Internal error in login step")
	} else {
		writeLoginStep(w, r, login.ID, resp)
	}
}

func (prov *ProvisioningAPI) PostLoginCancel(w http.ResponseWriter, r *http.Request) {
	login := prov.getLogin(w, r, false)
	if login == nil {
		return
	}
	prov.deleteLogin(login, nil, true, bridgev2.ErrLoginCancelled)
	exhttp.WriteEmptyJSONResponse(w, http.StatusOK)
}

func (prov *ProvisioningAPI) PostLoginStepCancel(w http.ResponseWriter, r *http.Request) {
	login := prov.getLogin(w, r, false)
	if login == nil {
		return
	}
	defer login.trackRequest()()
	nextStep, err := prov.cancelLoginStep(r.Context(), login, r.PathValue("stepID"), r.URL.Query().Get("txn_id"))
	if err != nil {
		zerolog.Ctx(r.Context()).Err(err).Msg("Failed to cancel login step")
		respondWithLoginError(r.Context(), w, err, "Internal error cancelling login step")
	} else {
		writeLoginStep(w, r, login.ID, nextStep)
	}
}

const LoginStepTxnIDPrefix = "bls_"

var errReturnCurrentStep = errors.New("return current step")

func (prov *ProvisioningAPI) cancelLoginStep(
	ctx context.Context,
	login *ProvLogin,
	expectedID string,
	expectedTxnID string,
) (*bridgev2.LoginStep, error) {
	var currentStep *bridgev2.LoginStep
	var stepWaitChan chan struct{}
	var stepResult *stepExecutionResult
	err := login.step.WithLock(func(sm *stepManager) error {
		if sm.err != nil {
			return sm.err
		}
		currentStep = sm.next
		if currentStep.Type == bridgev2.LoginStepTypeClientHTTP {
			if (sm.stepCancel != nil || sm.cancelling) && sm.stepResult != nil &&
				sm.stepResult.step != nil && sm.stepResult.step.StepID == expectedID {
				currentStep = sm.stepResult.step
			} else {
				return mautrix.MBadState.WithMessage("Step ID does not match")
			}
		} else if sm.prev != nil && expectedTxnID != "" && sm.prev.TxnID == expectedTxnID {
			return errReturnCurrentStep
		}
		if currentStep.StepID != expectedID {
			return mautrix.MBadState.WithMessage("Step ID does not match")
		} else if expectedTxnID != "" && currentStep.TxnID != expectedTxnID {
			return mautrix.MBadState.WithMessage("Transaction ID does not match")
		}

		if _, ok := login.Process.(bridgev2.LoginProcessStepCancel); !ok {
			return mautrix.MBadState.WithMessage("Login process does not support cancelling steps")
		}
		var canCancel bool
		switch currentStep.Type {
		case bridgev2.LoginStepTypeDisplayAndWait:
			canCancel = currentStep.DisplayAndWaitParams != nil && currentStep.DisplayAndWaitParams.CanCancel
		case bridgev2.LoginStepTypeUserInput:
			canCancel = currentStep.UserInputParams != nil && currentStep.UserInputParams.CanCancel
		default:
			return mautrix.MBadState.WithMessage("Login step type cannot be cancelled")
		}
		if !canCancel {
			return mautrix.MBadState.WithMessage("Login step cannot be cancelled")
		}

		if sm.cancelling {
			if sm.next.Type == bridgev2.LoginStepTypeClientHTTP && sm.pendingHTTP != nil {
				currentStep = sm.next
				return errReturnCurrentStep
			}
			stepWaitChan = sm.wait
			stepResult = sm.stepResult
			return nil
		} else if currentStep.Type == bridgev2.LoginStepTypeDisplayAndWait && sm.started && sm.stepCancel != nil {
			sm.stepCancel(bridgev2.ErrLoginStepCancelled)
			if sm.next != currentStep {
				sm.cancelledHTTP = sm.next.StepID
				sm.pendingHTTP = nil
				sm.prev = nil
				sm.next = currentStep
				if sm.wait == nil {
					sm.wait = make(chan struct{})
				}
			}
			stepWaitChan = sm.wait
			stepResult = sm.stepResult
		} else if sm.started {
			return mautrix.MBadState.WithMessage("Login step is already being submitted")
		}
		return nil
	})
	if errors.Is(err, errReturnCurrentStep) {
		return currentStep, nil
	} else if err != nil {
		return nil, fmt.Errorf("step cancellation validation failed: %w", err)
	}
	if stepWaitChan != nil {
		select {
		case <-stepWaitChan:
			if _, stepErr := login.step.getStepResult(stepResult); stepErr != nil && !errors.Is(stepErr, bridgev2.ErrLoginStepCancelled) {
				return nil, stepErr
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}

	err = login.step.WithLock(func(sm *stepManager) error {
		if sm.err != nil {
			return sm.err
		} else if sm.next != currentStep {
			return errReturnCurrentStep
		} else if sm.cancelling {
			stepWaitChan = sm.wait
			stepResult = sm.stepResult
			return nil
		}
		sm.started = true
		sm.cancelling = true
		sm.wait = make(chan struct{})
		sm.stepResult = &stepExecutionResult{step: currentStep}
		stepWaitChan = sm.wait
		stepResult = sm.stepResult
		go prov.executeStep(login, login.Ctx, "cancel_step", nil, nil, nil, stepResult)
		return nil
	})
	if errors.Is(err, errReturnCurrentStep) {
		return login.step.GetNext()
	} else if err != nil {
		return nil, err
	}
	select {
	case <-stepWaitChan:
		return login.step.getStepResult(stepResult)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (prov *ProvisioningAPI) doLoginStep(
	ctx context.Context,
	login *ProvLogin,
	expectedType bridgev2.LoginStepType,
	expectedID string,
	expectedTxnID string,
	params map[string]string,
	rawParams jsontext.Value,
) (*bridgev2.LoginStep, error) {
	log := zerolog.Ctx(ctx).With().Str("login_id", login.ID).Logger()
	if login.Ctx.Err() != nil {
		prov.deleteLogin(login, nil, true, nil)
		if nextStep, err := login.step.GetNext(); nextStep != nil && nextStep.Type == bridgev2.LoginStepTypeComplete {
			return nextStep, nil
		} else if err != nil {
			return nil, err
		} else if errors.Is(login.Ctx.Err(), context.DeadlineExceeded) {
			return nil, bridgev2.ErrLoginTimedOut
		}
		return nil, bridgev2.ErrLoginCancelled
	}

	var currentStep *bridgev2.LoginStep
	var stepWaitChan chan struct{}
	var stepResult *stepExecutionResult
	err := login.step.WithLock(func(sm *stepManager) error {
		if sm.err != nil {
			return sm.err
		}
		currentStep = sm.next
		if currentStep.Type == bridgev2.LoginStepTypeClientHTTP {
			if sm.started && sm.stepResult != nil && sm.stepResult.step != nil &&
				sm.stepResult.step.StepID == expectedID &&
				sm.stepResult.step.Type == expectedType &&
				(expectedTxnID == "" || sm.stepResult.step.TxnID == expectedTxnID) {
				if sm.pendingHTTP != nil {
					log.Debug().
						Str("step_id", expectedID).
						Object("next_step", currentStep).
						Msg("Login step re-requested while awaiting client HTTP response, returning pending request")
					return errReturnCurrentStep
				}
				if sm.wait != nil {
					log.Debug().
						Str("step_id", expectedID).
						Msg("Login step re-requested while client HTTP step is running, waiting for next step")
					stepWaitChan = sm.wait
					stepResult = sm.stepResult
					return nil
				}
			}
			return mautrix.MBadState.WithMessage("Step ID does not match")
		}
		if sm.prev != nil && ((sm.started && sm.prev.StepID == expectedID && (expectedTxnID == "" || currentStep.TxnID != expectedTxnID)) ||
			(expectedTxnID != "" && sm.prev.TxnID == expectedTxnID)) {
			log.Debug().
				Str("prev_step_id", sm.prev.StepID).
				Str("prev_step_txn_id", sm.prev.TxnID).
				Object("next_step", currentStep).
				Msg("Login step requested previous ID, returning last response")
			return errReturnCurrentStep
		} else if currentStep.Type == bridgev2.LoginStepTypeClientHTTP && sm.started && sm.stepResult != nil &&
			sm.stepResult.step != nil && sm.stepResult.step.StepID == expectedID && sm.stepResult.step.Type == expectedType &&
			(expectedTxnID == "" || sm.stepResult.step.TxnID == expectedTxnID) {
			if sm.pendingHTTP != nil {
				log.Debug().
					Str("executing_step_id", expectedID).
					Object("next_step", currentStep).
					Msg("Login step requested executing step ID, returning pending client HTTP request")
				return errReturnCurrentStep
			}
			log.Debug().
				Str("executing_step_id", expectedID).
				Msg("Login step requested executing step ID, waiting for next step")
			stepWaitChan = sm.wait
			stepResult = sm.stepResult
			return nil
		}
		if currentStep.StepID != expectedID {
			return mautrix.MBadState.WithMessage("Step ID does not match")
		}
		if expectedTxnID != "" && currentStep.TxnID != expectedTxnID {
			return mautrix.MBadState.WithMessage("Transaction ID does not match")
		}
		if currentStep.Type != expectedType {
			return mautrix.MBadState.WithMessage("Step type does not match")
		}
		if !sm.started {
			sm.started = true
			sm.wait = make(chan struct{})
			log.Debug().
				Str("step_id", currentStep.StepID).
				Str("step_type", string(currentStep.Type)).
				Msg("Submitting login step")
			stepCtx, cancel := context.WithCancelCause(login.Ctx)
			sm.stepCancel = cancel
			sm.stepResult = &stepExecutionResult{step: currentStep}
			go prov.executeStep(login, stepCtx, currentStep.Type, params, rawParams, nil, sm.stepResult)
		} else {
			log.Debug().
				Str("step_id", currentStep.StepID).
				Msg("Login step was already started, not submitting again")
		}
		stepWaitChan = sm.wait
		stepResult = sm.stepResult
		return nil
	})
	if errors.Is(err, errReturnCurrentStep) {
		return currentStep, nil
	} else if err != nil {
		return nil, fmt.Errorf("step validation failed: %w", err)
	}
	select {
	case <-stepWaitChan:
		nextStep, err := login.step.getStepResult(stepResult)
		log.Debug().
			Object("next_step", nextStep).
			AnErr("step_error", err).
			Msg("Returning next login step")
		return nextStep, err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (prov *ProvisioningAPI) executeStep(
	login *ProvLogin,
	ctx context.Context,
	currentStepType bridgev2.LoginStepType,
	params map[string]string,
	rawParams jsontext.Value,
	startParams *bridgev2.LoginStartParams,
	stepResult *stepExecutionResult,
) {
	defer func() {
		v := recover()
		if v != nil {
			err := exerrors.RecoverToError(v)
			zerolog.Ctx(ctx).
				Err(err).
				Bytes(zerolog.ErrorStackFieldName, debug.Stack()).
				Msg("Panic in login step execution")
			login.step.WithNonErroringLock(func(sm *stepManager) {
				if sm.err == nil {
					sm.err = err
				}
				if stepResult != nil {
					stepResult.err = err
				}
				sm.started = false
				sm.stepCancel = nil
				if sm.wait != nil {
					close(sm.wait)
					sm.wait = nil
				}
			})
		}
	}()
	var nextStep *bridgev2.LoginStep
	var err error
	switch currentStepType {
	case bridgev2.LoginStepTypeUserInput:
		nextStep, err = login.Process.(bridgev2.LoginProcessUserInput).SubmitUserInput(ctx, params)
	case "cancel_step":
		nextStep, err = login.Process.(bridgev2.LoginProcessStepCancel).CancelStep(ctx)
	case bridgev2.LoginStepTypeCookies:
		nextStep, err = login.Process.(bridgev2.LoginProcessCookies).SubmitCookies(ctx, params)
	case bridgev2.LoginStepTypeDisplayAndWait:
		nextStep, err = login.Process.(bridgev2.LoginProcessDisplayAndWait).Wait(ctx)
	case bridgev2.LoginStepTypeWebAuthn:
		nextStep, err = login.Process.(bridgev2.LoginProcessWebAuthn).SubmitWebAuthnResponse(ctx, rawParams)
	case "start":
		if startParams == nil {
			panic("Impossible state")
		}
		if paramable, ok := login.Process.(bridgev2.LoginProcessWithParams); ok {
			nextStep, err = paramable.StartWithParams(ctx, *startParams)
		} else if overridable, ok := login.Process.(bridgev2.LoginProcessWithOverride); ok && startParams.Override != nil {
			nextStep, err = overridable.StartWithOverride(ctx, startParams.Override)
		} else {
			nextStep, err = login.Process.Start(ctx)
		}
	default:
		panic("Impossible state")
	}
	if errors.Is(err, bridgev2.ErrLoginStepCancelled) && currentStepType == bridgev2.LoginStepTypeDisplayAndWait {
		login.step.WithNonErroringLock(func(sm *stepManager) {
			stepResult.err = err
			sm.started = false
			sm.stepCancel = nil
			if sm.wait != nil {
				close(sm.wait)
				sm.wait = nil
			}
		})
		return
	}
	if nextStep != nil {
		switch nextStep.Type {
		case bridgev2.LoginStepTypeUserInput, bridgev2.LoginStepTypeCookies, bridgev2.LoginStepTypeDisplayAndWait, bridgev2.LoginStepTypeComplete:
			// ok
		case bridgev2.LoginStepTypeWebAuthn:
			if err = login.ClientCapabilities.CheckLoginStep(nextStep); err != nil {
				zerolog.Ctx(login.Ctx).Warn().Msg("Got WebAuthn step, failing login")
			}
		default:
			err = fmt.Errorf("invalid response step type %q from login process", nextStep.Type)
		}
	}
	if err == nil && nextStep == nil {
		err = ErrNilStep
	}
	if err != nil && errors.Is(login.Ctx.Err(), context.DeadlineExceeded) {
		zerolog.Ctx(ctx).Debug().Err(err).Msg("Login step failed after login timed out")
		err = bridgev2.ErrLoginTimedOut
	}
	if err != nil {
		prov.deleteLogin(login, &completedLoginData{userID: login.UserMXID, err: err}, true, err)
		return
	}
	nextStep = ptr.Clone(nextStep)
	nextStep.TxnID = LoginStepTxnIDPrefix + xid.New().String()
	login.step.WithNonErroringLock(func(sm *stepManager) {
		finishStep(sm, nextStep, login)
	})
	if nextStep.Type == bridgev2.LoginStepTypeComplete {
		prov.handleCompleteStep(login, nextStep)
	}
}

func finishStep(sm *stepManager, nextStep *bridgev2.LoginStep, login *ProvLogin) {
	sm.prev = sm.next
	sm.next = nextStep
	sm.started = false
	sm.stepCancel = nil
	sm.stepResult = nil
	sm.cancelling = false
	if sm.wait != nil {
		close(sm.wait)
		sm.wait = nil
	} else {
		// This can happen if the login fails in the middle of a RoundTrip call
		zerolog.Ctx(login.Ctx).Warn().Msg("Login step isn't waiting when submit returned")
	}
}

func (prov *ProvisioningAPI) handleCompleteStep(login *ProvLogin, step *bridgev2.LoginStep) {
	ctx := login.Ctx
	zerolog.Ctx(ctx).Info().
		Str("step_id", step.StepID).
		Str("user_login_id", string(step.CompleteParams.UserLoginID)).
		Msg("Login completed successfully")
	defer login.CancelCtx()
	prov.deleteLogin(login, &completedLoginData{
		userLoginID:  step.CompleteParams.UserLoginID,
		userID:       login.UserMXID,
		instructions: step.Instructions,
	}, false, nil)
	if login.challengeFor != "" && login.challengeFor != step.CompleteParams.UserLoginID {
		zerolog.Ctx(ctx).Warn().
			Str("challenge_for", string(login.challengeFor)).
			Str("user_login_id", string(step.CompleteParams.UserLoginID)).
			Msg("Challenge completed with a different login ID")
	}
	if login.Override == nil || login.Override.ID == step.CompleteParams.UserLoginID {
		return
	}
	zerolog.Ctx(ctx).Info().
		Str("old_login_id", string(login.Override.ID)).
		Str("new_login_id", string(step.CompleteParams.UserLoginID)).
		Msg("Login resulted in different remote ID than what was being overridden. Deleting previous login")
	login.Override.Delete(ctx, status.BridgeState{
		StateEvent: status.StateLoggedOut,
		Reason:     "LOGIN_OVERRIDDEN",
	}, bridgev2.DeleteOpts{LogoutRemote: true})
}

func (prov *ProvisioningAPI) handleLoginTimeout(login *ProvLogin) {
	<-login.Ctx.Done()
	if errors.Is(login.Ctx.Err(), context.DeadlineExceeded) {
		zerolog.Ctx(login.Ctx).Warn().Msg("Login process timed out, deleting")
		login.Process.Cancel()
		prov.loginsLock.Lock()
		delete(prov.logins, login.ID)
		prov.loginsLock.Unlock()
	}
}

func (prov *ProvisioningAPI) deleteLogin(login *ProvLogin, completed *completedLoginData, cancel bool, err error) {
	if cancel {
		login.Process.Cancel()
		login.CancelCtx()
		login.step.WithNonErroringLock(func(sm *stepManager) {
			if sm.err == nil {
				sm.err = err
			}
			if sm.wait != nil {
				close(sm.wait)
				sm.wait = nil
			}
		})
	}
	prov.loginsLock.Lock()
	if _, ok := prov.logins[login.ID]; ok && completed != nil {
		if len(prov.completedLogins) >= completedLoginGenerationSize || time.Since(prov.completedLoginsRotatedAt) > completedLoginGeneration {
			prov.prevCompletedLogins = prov.completedLogins
			prov.completedLogins = make(map[string]*completedLoginData)
			prov.completedLoginsRotatedAt = time.Now()
		}
		prov.completedLogins[login.ID] = completed
	}
	delete(prov.logins, login.ID)
	prov.loginsLock.Unlock()
}
