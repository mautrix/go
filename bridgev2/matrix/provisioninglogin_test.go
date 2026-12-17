// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package matrix

import (
	"context"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mau.fi/util/l10n"

	"maunium.net/go/mautrix/bridgev2"
	"maunium.net/go/mautrix/bridgev2/database"
)

type testLoginNetwork struct {
	bridgev2.NetworkConnector
	submit    chan struct{}
	release   chan struct{}
	cancelled atomic.Int32
}

func (n *testLoginNetwork) CreateLogin(ctx context.Context, user *bridgev2.User, flowID string) (bridgev2.LoginProcess, error) {
	return &testLoginProcess{net: n}, nil
}

type testLoginProcess struct {
	net *testLoginNetwork
}

func (p *testLoginProcess) Start(ctx context.Context) (*bridgev2.LoginStep, error) {
	return &bridgev2.LoginStep{
		Type:            bridgev2.LoginStepTypeUserInput,
		StepID:          "fi.mau.test.code",
		Instructions:    l10n.Unlocalized("Enter the code"),
		UserInputParams: &bridgev2.LoginUserInputParams{},
	}, nil
}

func (p *testLoginProcess) SubmitUserInput(ctx context.Context, input map[string]string) (*bridgev2.LoginStep, error) {
	p.net.submit <- struct{}{}
	<-p.net.release
	return &bridgev2.LoginStep{
		Type:           bridgev2.LoginStepTypeComplete,
		StepID:         "fi.mau.test.complete",
		Instructions:   l10n.Unlocalized("Logged in"),
		CompleteParams: &bridgev2.LoginCompleteParams{UserLoginID: "login"},
	}, nil
}

func (p *testLoginProcess) Cancel() {
	p.net.cancelled.Add(1)
}

func newTestLoginProvisioning(t *testing.T) (*ProvisioningAPI, *testLoginNetwork, http.Handler) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	net := &testLoginNetwork{submit: make(chan struct{}), release: make(chan struct{})}
	prov := &ProvisioningAPI{
		br:     &Connector{Bridge: &bridgev2.Bridge{BackgroundCtx: ctx}},
		net:    net,
		logins: make(map[string]*ProvLogin),

		completedLogins:          make(map[string]*completedLoginData),
		completedLoginsRotatedAt: time.Now(),
	}
	user := &bridgev2.User{User: &database.User{MXID: "@user:example.com"}, Log: zerolog.Nop()}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v4/login/start/{flowID}", prov.PostLoginStart)
	mux.HandleFunc("POST /v4/login/step/{loginProcessID}/{stepID}/{stepType}", prov.PostLoginStep)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), provisioningUserKey, user)))
	})
	return prov, net, handler
}

func startTestLogin(t *testing.T, handler http.Handler) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v4/login/start/code", nil))
	return rec
}

func TestProvisioningActiveLogins(t *testing.T) {
	prov, net, handler := newTestLoginProvisioning(t)
	assert.Empty(t, prov.ActiveLogins())

	before := time.Now()
	rec := startTestLogin(t, handler)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var resp RespSubmitLogin
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))

	active := prov.ActiveLogins()
	require.Len(t, active, 1)
	assert.Equal(t, resp.LoginID, active[0].ID)
	assert.Equal(t, "@user:example.com", active[0].UserMXID.String())
	assert.False(t, active[0].CreatedAt.Before(before))
	assert.False(t, active[0].LastActivity.Before(active[0].CreatedAt))
	assert.Zero(t, active[0].OpenRequests)

	stepDone := make(chan *httptest.ResponseRecorder)
	go func() {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v4/login/step/"+resp.LoginID+"/fi.mau.test.code/user_input", strings.NewReader("{}")))
		stepDone <- rec
	}()
	<-net.submit
	active = prov.ActiveLogins()
	require.Len(t, active, 1)
	assert.Equal(t, 1, active[0].OpenRequests)

	close(net.release)
	rec = <-stepDone
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Empty(t, prov.ActiveLogins())
}

func TestProvisioningSetLoginsBlocked(t *testing.T) {
	prov, net, handler := newTestLoginProvisioning(t)

	prov.SetLoginsBlocked(true)
	rec := startTestLogin(t, handler)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	var errResp struct {
		ErrCode  string `json:"errcode"`
		CanRetry bool   `json:"com.beeper.can_retry"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &errResp))
	assert.Equal(t, ErrLoginsBlocked.ErrCode, errResp.ErrCode)
	assert.True(t, errResp.CanRetry)
	assert.EqualValues(t, 1, net.cancelled.Load())
	assert.Empty(t, prov.ActiveLogins())

	prov.SetLoginsBlocked(false)
	rec = startTestLogin(t, handler)
	assert.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	assert.Len(t, prov.ActiveLogins(), 1)
}
