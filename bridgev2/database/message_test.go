// Copyright (c) 2026 Wellington Soares
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package database_test

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
	"github.com/stretchr/testify/require"
	"go.mau.fi/util/dbutil"

	"maunium.net/go/mautrix/bridgev2/database"
	"maunium.net/go/mautrix/bridgev2/networkid"
	"maunium.net/go/mautrix/id"
)

func TestGetLastPartByIDUsesInsertionOrder(t *testing.T) {
	ctx := context.Background()
	rawDB, err := sql.Open("sqlite3", ":memory:?_busy_timeout=5000")
	require.NoError(t, err)
	db, err := dbutil.NewWithDB(rawDB, "sqlite3")
	require.NoError(t, err)
	bridgeDB := database.New("test", database.MetaTypes{}, db)
	require.NoError(t, bridgeDB.Upgrade(ctx))

	portalKey := networkid.PortalKey{ID: "portal"}
	for i := range 11 {
		partID := networkid.PartID("")
		if i > 0 {
			partID = networkid.PartID(strconv.Itoa(i))
		}
		require.NoError(t, bridgeDB.Message.Insert(ctx, &database.Message{
			ID:        "message",
			PartID:    partID,
			MXID:      id.EventID(fmt.Sprintf("$part%d", i)),
			Room:      portalKey,
			SenderID:  "sender",
			Timestamp: time.UnixMilli(1000),
		}))
	}

	last, err := bridgeDB.Message.GetLastPartByID(ctx, "", "message")
	require.NoError(t, err)
	require.NotNil(t, last)
	require.Equal(t, networkid.PartID("10"), last.PartID)
}
