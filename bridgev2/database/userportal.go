// Copyright (c) 2024 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package database

import (
	"context"
	"database/sql"
	"time"

	"go.mau.fi/util/dbutil"

	"maunium.net/go/mautrix/bridgev2/networkid"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
)

type UserPortalQuery struct {
	BridgeID networkid.BridgeID
	*dbutil.QueryHelper[*UserPortal]
}

type UserPortal struct {
	BridgeID  networkid.BridgeID
	UserMXID  id.UserID
	LoginID   networkid.UserLoginID
	Portal    networkid.PortalKey
	InSpace   *bool
	Preferred *bool
	LastRead  time.Time

	MutedUntil time.Time
	Tag        *event.RoomTag
}

const (
	getUserPortalBaseQuery = `
		SELECT bridge_id, user_mxid, login_id, portal_id, portal_receiver, in_space, preferred, last_read, muted_until, tag
		FROM user_portal
	`
	getUserPortalQuery = getUserPortalBaseQuery + `
		WHERE bridge_id=$1 AND user_mxid=$2 AND login_id=$3 AND portal_id=$4 AND portal_receiver=$5
	`
	findUserLoginsOfUserByPortalIDQuery = getUserPortalBaseQuery + `
		WHERE bridge_id=$1 AND user_mxid=$2 AND portal_id=$3 AND portal_receiver=$4
		ORDER BY CASE WHEN preferred THEN 0 ELSE 1 END, login_id
	`
	getAllUserLoginsInPortalQuery = getUserPortalBaseQuery + `
		WHERE bridge_id=$1 AND portal_id=$2 AND portal_receiver=$3
	`
	getAllPortalsForLoginQuery = getUserPortalBaseQuery + `
		WHERE bridge_id=$1 AND user_mxid=$2 AND login_id=$3
	`
	getOrCreateUserPortalQuery = `
		INSERT INTO user_portal (bridge_id, user_mxid, login_id, portal_id, portal_receiver, in_space, preferred)
		VALUES ($1, $2, $3, $4, $5, false, false)
		ON CONFLICT (bridge_id, user_mxid, login_id, portal_id, portal_receiver) DO UPDATE SET portal_id=user_portal.portal_id
		RETURNING bridge_id, user_mxid, login_id, portal_id, portal_receiver, in_space, preferred, last_read, muted_until, tag
	`
	upsertUserPortalQuery = `
		INSERT INTO user_portal (bridge_id, user_mxid, login_id, portal_id, portal_receiver, in_space, preferred, last_read, muted_until, tag)
		VALUES ($1, $2, $3, $4, $5, COALESCE($6, false), COALESCE($7, false), $8, $9, $10)
		ON CONFLICT (bridge_id, user_mxid, login_id, portal_id, portal_receiver) DO UPDATE
			SET in_space=COALESCE($6, user_portal.in_space),
			    preferred=COALESCE($7, user_portal.preferred),
			    last_read=COALESCE($8, user_portal.last_read),
			    muted_until=COALESCE($9, user_portal.muted_until),
			    tag=COALESCE($10, user_portal.tag)
	`
	updateUserPortalLastReadQuery = `
		INSERT INTO user_portal (bridge_id, user_mxid, login_id, portal_id, portal_receiver, in_space, preferred, last_read)
		VALUES ($1, $2, $3, $4, $5, false, false, $6)
		ON CONFLICT (bridge_id, user_mxid, login_id, portal_id, portal_receiver) DO UPDATE
			SET last_read=excluded.last_read
			WHERE user_portal.last_read IS NULL OR user_portal.last_read<excluded.last_read
	`
	markLoginAsPreferredQuery = `
		UPDATE user_portal SET preferred=(login_id=$3) WHERE bridge_id=$1 AND user_mxid=$2 AND portal_id=$4 AND portal_receiver=$5
	`
	markAllNotInSpaceQuery = `
		UPDATE user_portal SET in_space=false WHERE bridge_id=$1 AND portal_id=$2 AND portal_receiver=$3
	`
	deleteUserPortalQuery = `
		DELETE FROM user_portal WHERE bridge_id=$1 AND user_mxid=$2 AND login_id=$3 AND portal_id=$4 AND portal_receiver=$5
	`
	deleteNonReceiverUserPortalsQuery = `
		DELETE FROM user_portal WHERE bridge_id=$1 AND portal_receiver<>'' AND login_id<>portal_receiver
	`
	getNonReceiverSpaceChildrenQuery = `
		SELECT ul.space_room, p.mxid
		FROM user_portal up
		JOIN user_login ul ON ul.bridge_id=up.bridge_id AND ul.id=up.login_id
		JOIN portal p ON p.bridge_id=up.bridge_id AND p.id=up.portal_id AND p.receiver=up.portal_receiver
		WHERE up.bridge_id=$1 AND up.portal_receiver<>'' AND up.login_id<>up.portal_receiver AND up.in_space
			AND ul.space_room<>'' AND p.mxid<>''
	`
)

type SpaceChild struct {
	SpaceRoom id.RoomID
	ChildRoom id.RoomID
}

var spaceChildScanner = dbutil.ConvertRowFn[SpaceChild](func(row dbutil.Scannable) (sc SpaceChild, err error) {
	err = row.Scan(&sc.SpaceRoom, &sc.ChildRoom)
	return
})

func UserPortalFor(ul *UserLogin, portal networkid.PortalKey) *UserPortal {
	return &UserPortal{
		BridgeID: ul.BridgeID,
		UserMXID: ul.UserMXID,
		LoginID:  ul.ID,
		Portal:   portal,
	}
}

func (upq *UserPortalQuery) GetAllForUserInPortal(ctx context.Context, userID id.UserID, portal networkid.PortalKey) ([]*UserPortal, error) {
	return upq.QueryMany(ctx, findUserLoginsOfUserByPortalIDQuery, upq.BridgeID, userID, portal.ID, portal.Receiver)
}

func (upq *UserPortalQuery) GetAllForLogin(ctx context.Context, login *UserLogin) ([]*UserPortal, error) {
	return upq.QueryMany(ctx, getAllPortalsForLoginQuery, upq.BridgeID, login.UserMXID, login.ID)
}

func (upq *UserPortalQuery) GetAllInPortal(ctx context.Context, portal networkid.PortalKey) ([]*UserPortal, error) {
	return upq.QueryMany(ctx, getAllUserLoginsInPortalQuery, upq.BridgeID, portal.ID, portal.Receiver)
}

func (upq *UserPortalQuery) Get(ctx context.Context, login *UserLogin, portal networkid.PortalKey) (*UserPortal, error) {
	return upq.QueryOne(ctx, getUserPortalQuery, upq.BridgeID, login.UserMXID, login.ID, portal.ID, portal.Receiver)
}

func (upq *UserPortalQuery) GetOrCreate(ctx context.Context, login *UserLogin, portal networkid.PortalKey) (*UserPortal, error) {
	return upq.QueryOne(ctx, getOrCreateUserPortalQuery, upq.BridgeID, login.UserMXID, login.ID, portal.ID, portal.Receiver)
}

func (upq *UserPortalQuery) Put(ctx context.Context, up *UserPortal) error {
	ensureBridgeIDMatches(&up.BridgeID, upq.BridgeID)
	return upq.Exec(ctx, upsertUserPortalQuery, up.sqlVariables()...)
}

func (upq *UserPortalQuery) UpdateLastRead(ctx context.Context, login *UserLogin, portal networkid.PortalKey, ts time.Time) error {
	return upq.Exec(ctx, updateUserPortalLastReadQuery, upq.BridgeID, login.UserMXID, login.ID, portal.ID, portal.Receiver, dbutil.ConvertedPtr(ts, time.Time.UnixNano))
}

func (upq *UserPortalQuery) MarkAsPreferred(ctx context.Context, login *UserLogin, portal networkid.PortalKey) error {
	return upq.Exec(ctx, markLoginAsPreferredQuery, upq.BridgeID, login.UserMXID, login.ID, portal.ID, portal.Receiver)
}

func (upq *UserPortalQuery) MarkAllNotInSpace(ctx context.Context, portal networkid.PortalKey) error {
	return upq.Exec(ctx, markAllNotInSpaceQuery, upq.BridgeID, portal.ID, portal.Receiver)
}

func (upq *UserPortalQuery) Delete(ctx context.Context, up *UserPortal) error {
	return upq.Exec(ctx, deleteUserPortalQuery, up.BridgeID, up.UserMXID, up.LoginID, up.Portal.ID, up.Portal.Receiver)
}

func (upq *UserPortalQuery) DeleteNonReceiverAfterSplitPortalMigration(ctx context.Context) (int64, error) {
	res, err := upq.GetDB().Exec(ctx, deleteNonReceiverUserPortalsQuery, upq.BridgeID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (upq *UserPortalQuery) GetNonReceiverSpaceChildren(ctx context.Context) ([]SpaceChild, error) {
	return spaceChildScanner.NewRowIter(upq.GetDB().Query(ctx, getNonReceiverSpaceChildrenQuery, upq.BridgeID)).AsList()
}

func (up *UserPortal) Scan(row dbutil.Scannable) (*UserPortal, error) {
	var lastRead, mutedUntil sql.NullInt64
	var tag sql.NullString
	err := row.Scan(
		&up.BridgeID, &up.UserMXID, &up.LoginID, &up.Portal.ID, &up.Portal.Receiver,
		&up.InSpace, &up.Preferred, &lastRead, &mutedUntil, &tag,
	)
	if err != nil {
		return nil, err
	}
	if lastRead.Valid {
		up.LastRead = time.Unix(0, lastRead.Int64)
	}
	if mutedUntil.Valid {
		up.MutedUntil = time.UnixMilli(mutedUntil.Int64)
	}
	if tag.Valid {
		up.Tag = (*event.RoomTag)(&tag.String)
	}
	return up, nil
}

func (up *UserPortal) sqlVariables() []any {
	return []any{
		up.BridgeID, up.UserMXID, up.LoginID, up.Portal.ID, up.Portal.Receiver,
		up.InSpace,
		up.Preferred,
		dbutil.ConvertedPtr(up.LastRead, time.Time.UnixNano),
		dbutil.ConvertedPtr(up.MutedUntil, time.Time.UnixMilli),
		up.Tag,
	}
}

func (up *UserPortal) CopyWithoutValues() *UserPortal {
	return &UserPortal{
		BridgeID: up.BridgeID,
		UserMXID: up.UserMXID,
		LoginID:  up.LoginID,
		Portal:   up.Portal,
	}
}
