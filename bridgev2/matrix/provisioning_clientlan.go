// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package matrix

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/rs/xid"
	"github.com/rs/zerolog"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/bridgev2"
)

var _ bridgev2.ClientLAN = (*ProvLogin)(nil)

func (prov *ProvisioningAPI) PostLoginClientLAN(w http.ResponseWriter, r *http.Request) {
	log := zerolog.Ctx(r.Context())
	txnID := r.PathValue("txnID")
	reqID := r.PathValue("reqID")
	login := prov.getLogin(w, r, true)
	if login == nil {
		return
	}
	defer login.trackRequest()()
	var resp bridgev2.LoginClientLANResponse
	err := json.UnmarshalRead(r.Body, &resp)
	if err != nil {
		log.Err(err).Msg("Failed to decode request body")
		mautrix.MNotJSON.WithMessage("Failed to decode request body").Write(w)
		return
	}
	var currentStep *bridgev2.LoginStep
	var stepWaitChan chan struct{}
	var stepResult *stepExecutionResult
	err = login.step.WithLock(func(sm *stepManager) error {
		if sm.err != nil {
			return sm.err
		} else if reqID == sm.cancelledHTTP {
			return bridgev2.ErrLoginStepCancelled
		}
		currentStep = sm.next
		if sm.prev != nil && sm.prev.TxnID == txnID && sm.prev.StepID == reqID && sm.prev.Type == bridgev2.LoginStepTypeClientLAN {
			return errReturnCurrentStep
		} else if sm.next.Type != bridgev2.LoginStepTypeClientLAN {
			return mautrix.MBadState.WithMessage("Next step type is not client_lan")
		} else if sm.next.TxnID != txnID {
			return mautrix.MBadState.WithMessage("Transaction ID does not match")
		} else if sm.next.ClientLANParams.RequestID != reqID {
			return mautrix.MBadState.WithMessage("Request ID does not match")
		}
		if sm.pendingLAN != nil {
			select {
			case sm.pendingLAN <- &resp:
				log.Debug().
					Str("req_id", reqID).
					Strs("addresses", resp.Addresses).
					Uint16("port", resp.Port).
					Str("error_msg", resp.Error).
					Msg("Submitted client LAN response")
			default:
				return fmt.Errorf("pendingLAN channel unexpectedly didn't accept response")
			}
			sm.pendingLAN = nil
			sm.wait = make(chan struct{})
		} else {
			log.Debug().Str("req_id", reqID).
				Msg("Client LAN response was already submitted, ignoring new data")
		}
		stepWaitChan = sm.wait
		stepResult = sm.stepResult
		return nil
	})
	if errors.Is(err, errReturnCurrentStep) {
		writeLoginStep(w, r, login.ID, currentStep)
		return
	} else if err != nil {
		log.Err(err).Msg("Client LAN step rejected in pre-validation")
		respondWithLoginError(w, err, "Internal error in login step validation")
		return
	}
	select {
	case <-stepWaitChan:
	case <-r.Context().Done():
		log.Warn().Str("req_id", reqID).Msg("Client LAN step context canceled")
		w.WriteHeader(499)
		return
	}
	var nextStep *bridgev2.LoginStep
	login.step.WithNonErroringLock(func(sm *stepManager) {
		nextStep, err = sm.next, sm.err
		if err == nil && stepResult != nil && errors.Is(stepResult.err, bridgev2.ErrLoginStepCancelled) {
			err = bridgev2.ErrLoginStepCancelled
		}
	})
	if err != nil {
		log.Err(err).Str("req_id", reqID).Msg("Client LAN step failed")
		respondWithLoginError(w, err, "Internal error in login step")
	} else if login.Ctx.Err() != nil && nextStep != nil && nextStep.Type != bridgev2.LoginStepTypeComplete {
		if errors.Is(login.Ctx.Err(), context.DeadlineExceeded) {
			bridgev2.ErrLoginTimedOut.Write(w)
		} else {
			bridgev2.ErrLoginCancelled.Write(w)
		}
	} else {
		log.Debug().
			Object("next_step", nextStep).
			Msg("Returning next login step from client LAN response")
		writeLoginStep(w, r, login.ID, nextStep)
	}
}

func (p *ProvLogin) Listen(ctx context.Context, firstPort, lastPort uint16, timeout time.Duration) ([]netip.Addr, uint16, error) {
	if firstPort == 0 || lastPort < firstPort {
		return nil, 0, fmt.Errorf("invalid client LAN port range %d-%d", firstPort, lastPort)
	}
	resp, err := p.requestClientLAN(ctx, &bridgev2.LoginClientLANParams{
		Action:    "listen",
		FirstPort: firstPort,
		LastPort:  lastPort,
		TimeoutMS: int(timeout.Milliseconds()),
	})
	if err != nil {
		return nil, 0, err
	} else if resp.Port < firstPort || resp.Port > lastPort || len(resp.Addresses) == 0 {
		return nil, 0, fmt.Errorf("invalid client LAN listen response")
	}
	addresses := make([]netip.Addr, len(resp.Addresses))
	for i, address := range resp.Addresses {
		addresses[i], err = netip.ParseAddr(address)
		if err != nil || !addresses[i].Is4() || addresses[i].IsLoopback() || addresses[i].IsUnspecified() {
			return nil, 0, fmt.Errorf("invalid address %q in client LAN listen response", address)
		}
	}
	return addresses, resp.Port, nil
}

func (p *ProvLogin) Respond(ctx context.Context, data []byte) error {
	_, err := p.requestClientLAN(ctx, &bridgev2.LoginClientLANParams{
		Action: "respond",
		Data:   data,
	})
	return err
}

func (p *ProvLogin) requestClientLAN(ctx context.Context, params *bridgev2.LoginClientLANParams) (*bridgev2.LoginClientLANResponse, error) {
	log := zerolog.Ctx(ctx).With().Str("login_id", p.ID).Logger()
	p.HTTPLock.Lock()
	defer p.HTTPLock.Unlock()
	ch := make(chan *bridgev2.LoginClientLANResponse, 1)
	err := p.step.WithLock(func(sm *stepManager) error {
		if sm.err != nil {
			return fmt.Errorf("login is errored: %w", sm.err)
		} else if errors.Is(context.Cause(ctx), bridgev2.ErrLoginStepCancelled) {
			return bridgev2.ErrLoginStepCancelled
		}
		if !sm.started {
			return fmt.Errorf("illegal client LAN request: no ongoing step")
		}
		sm.prev = sm.next
		txnID := LoginStepTxnIDPrefix + xid.New().String()
		if sm.prev != nil {
			txnID = sm.prev.TxnID
		}
		sm.reqCounter++
		params.RequestID = "fi.mau.bridgev2.client_lan." + strconv.Itoa(sm.reqCounter)
		sm.next = &bridgev2.LoginStep{
			Type:            bridgev2.LoginStepTypeClientLAN,
			StepID:          params.RequestID,
			TxnID:           txnID,
			ClientLANParams: params,
		}
		sm.pendingLAN = ch
		if sm.wait != nil {
			close(sm.wait)
			sm.wait = nil
			log.Debug().
				Str("req_id", params.RequestID).
				Str("action", params.Action).
				Msg("Waiting for client LAN response")
		} else {
			log.Warn().
				Str("req_id", params.RequestID).
				Str("action", params.Action).
				Msg("Login step isn't waiting when client LAN request was made")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var resp *bridgev2.LoginClientLANResponse
	select {
	case resp = <-ch:
	case <-p.Ctx.Done():
		log.Warn().Msg("Login context cancelled during client LAN request")
		return nil, fmt.Errorf("login context cancelled during client LAN request: %w", p.Ctx.Err())
	case <-ctx.Done():
		if errors.Is(context.Cause(ctx), bridgev2.ErrLoginStepCancelled) {
			return nil, bridgev2.ErrLoginStepCancelled
		}
		log.Warn().Err(ctx.Err()).Msg("Client LAN request canceled")
		p.CancelCtx()
		return nil, ctx.Err()
	}
	if resp.Error != "" {
		return nil, errors.New(ErrorFromClientPrefix + resp.Error)
	}
	return resp, nil
}
