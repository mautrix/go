// Copyright (c) 2026 Matt Laser
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package bridgev2

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type blockingDisconnectClient struct {
	NetworkAPI
	started     chan struct{}
	release     chan struct{}
	disconnects atomic.Int32
}

func (c *blockingDisconnectClient) Disconnect() {
	c.disconnects.Add(1)
	close(c.started)
	<-c.release
}

type reloadingConnector struct {
	NetworkConnector
	next NetworkAPI
}

func (c *reloadingConnector) LoadUserLogin(_ context.Context, login *UserLogin) error {
	login.Client = c.next
	return nil
}

type countingDisconnectClient struct {
	NetworkAPI
	disconnects atomic.Int32
}

func (c *countingDisconnectClient) Disconnect() {
	c.disconnects.Add(1)
}

func TestUserLogin_RecreateClientDuringDisconnect(t *testing.T) {
	oldClient := &blockingDisconnectClient{started: make(chan struct{}), release: make(chan struct{})}
	newClient := &countingDisconnectClient{}
	ul := &UserLogin{
		Bridge: &Bridge{Network: &reloadingConnector{next: newClient}},
		Client: oldClient,
	}

	disconnectDone := make(chan struct{})
	go func() {
		defer close(disconnectDone)
		ul.DisconnectWithTimeout(5 * time.Second)
	}()
	<-oldClient.started

	recreateDone := make(chan error, 1)
	go func() {
		recreateDone <- ul.recreateClient(context.Background())
	}()
	select {
	case <-recreateDone:
		t.Fatal("recreateClient returned while the old client was still disconnecting")
	case <-time.After(50 * time.Millisecond):
	}

	close(oldClient.release)
	<-disconnectDone
	require.NoError(t, <-recreateDone)
	assert.EqualValues(t, 1, oldClient.disconnects.Load())

	ul.Disconnect()
	ul.Disconnect()
	assert.EqualValues(t, 1, newClient.disconnects.Load())
}
