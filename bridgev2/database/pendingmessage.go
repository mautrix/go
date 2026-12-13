// Copyright (c) 2026 Gerardo Rodriguez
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
)

type PendingMessageQuery struct {
	BridgeID networkid.BridgeID
	MetaType MetaTypeCreator
	*dbutil.QueryHelper[*PendingMessage]
}

type PendingMessage struct {
	BridgeID  networkid.BridgeID
	TxnID     networkid.TransactionID
	Message   *Message
	Event     *event.Event
	Disappear DisappearingSetting
	AckedAt   time.Time
}

const (
	getPendingMessageBaseQuery = `
		SELECT bridge_id, room_id, room_receiver, txn_id, mxid, part_id, sender_id, sender_mxid, timestamp,
		       thread_root_id, reply_to_id, reply_to_part_id, send_txn_id, metadata, event,
		       disappear_type, disappear_timer, acked_at
		FROM pending_message
	`
	getAllPendingMessagesInPortalQuery = getPendingMessageBaseQuery + `WHERE bridge_id=$1 AND room_id=$2 AND room_receiver=$3`
	upsertPendingMessageQuery          = `
		INSERT INTO pending_message (
			bridge_id, room_id, room_receiver, txn_id, mxid, part_id, sender_id, sender_mxid, timestamp,
			thread_root_id, reply_to_id, reply_to_part_id, send_txn_id, metadata, event,
			disappear_type, disappear_timer, acked_at
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
		ON CONFLICT (bridge_id, room_id, room_receiver, txn_id) DO UPDATE
			SET mxid=excluded.mxid, part_id=excluded.part_id, sender_id=excluded.sender_id, sender_mxid=excluded.sender_mxid,
			    timestamp=excluded.timestamp, thread_root_id=excluded.thread_root_id, reply_to_id=excluded.reply_to_id,
			    reply_to_part_id=excluded.reply_to_part_id, send_txn_id=excluded.send_txn_id, metadata=excluded.metadata,
			    event=excluded.event, disappear_type=excluded.disappear_type, disappear_timer=excluded.disappear_timer,
			    acked_at=excluded.acked_at
	`
	markPendingMessageAckedQuery = `
		UPDATE pending_message SET acked_at=$5 WHERE bridge_id=$1 AND room_id=$2 AND room_receiver=$3 AND txn_id=$4
	`
	deletePendingMessageQuery = `
		DELETE FROM pending_message WHERE bridge_id=$1 AND room_id=$2 AND room_receiver=$3 AND txn_id=$4
	`
)

func (pmq *PendingMessageQuery) GetAllInPortal(ctx context.Context, portal networkid.PortalKey) ([]*PendingMessage, error) {
	return pmq.QueryMany(ctx, getAllPendingMessagesInPortalQuery, pmq.BridgeID, portal.ID, portal.Receiver)
}

func (pmq *PendingMessageQuery) Put(ctx context.Context, pm *PendingMessage) error {
	ensureBridgeIDMatches(&pm.BridgeID, pmq.BridgeID)
	pm.Message.ensureHasMetadata(pmq.MetaType)
	return pmq.Exec(ctx, upsertPendingMessageQuery, pm.sqlVariables()...)
}

func (pmq *PendingMessageQuery) MarkAcked(ctx context.Context, portal networkid.PortalKey, txnID networkid.TransactionID, ackedAt time.Time) error {
	return pmq.Exec(ctx, markPendingMessageAckedQuery, pmq.BridgeID, portal.ID, portal.Receiver, txnID, ackedAt.UnixNano())
}

func (pmq *PendingMessageQuery) Delete(ctx context.Context, portal networkid.PortalKey, txnID networkid.TransactionID) error {
	return pmq.Exec(ctx, deletePendingMessageQuery, pmq.BridgeID, portal.ID, portal.Receiver, txnID)
}

func (pm *PendingMessage) Scan(row dbutil.Scannable) (*PendingMessage, error) {
	m := pm.Message
	var timestamp int64
	var threadRootID, replyToID, replyToPartID, sendTxnID, disappearType sql.NullString
	var disappearTimer, ackedAt sql.NullInt64
	err := row.Scan(
		&pm.BridgeID, &m.Room.ID, &m.Room.Receiver, &pm.TxnID, &m.MXID, &m.PartID, &m.SenderID, &m.SenderMXID,
		&timestamp, &threadRootID, &replyToID, &replyToPartID, &sendTxnID, dbutil.JSON{Data: m.Metadata},
		dbutil.JSON{Data: &pm.Event}, &disappearType, &disappearTimer, &ackedAt,
	)
	if err != nil {
		return nil, err
	}
	m.BridgeID = pm.BridgeID
	m.Timestamp = time.Unix(0, timestamp)
	m.ThreadRoot = networkid.MessageID(threadRootID.String)
	if replyToID.Valid {
		m.ReplyTo.MessageID = networkid.MessageID(replyToID.String)
		if replyToPartID.Valid {
			m.ReplyTo.PartID = (*networkid.PartID)(&replyToPartID.String)
		}
	}
	m.SendTxnID = networkid.RawTransactionID(sendTxnID.String)
	if disappearType.Valid {
		pm.Disappear = DisappearingSetting{
			Type:  event.DisappearingType(disappearType.String),
			Timer: time.Duration(disappearTimer.Int64),
		}
	}
	if ackedAt.Valid {
		pm.AckedAt = time.Unix(0, ackedAt.Int64)
	}
	pm.Event.Type.Class = event.MessageEventType
	_ = pm.Event.Content.ParseRaw(pm.Event.Type)
	return pm, nil
}

func (pm *PendingMessage) sqlVariables() []any {
	m := pm.Message
	return []any{
		pm.BridgeID, m.Room.ID, m.Room.Receiver, pm.TxnID, m.MXID, m.PartID, m.SenderID, m.SenderMXID,
		m.Timestamp.UnixNano(), dbutil.StrPtr(m.ThreadRoot), dbutil.StrPtr(m.ReplyTo.MessageID), m.ReplyTo.PartID,
		dbutil.StrPtr(m.SendTxnID), dbutil.JSON{Data: m.Metadata}, dbutil.JSON{Data: pm.Event},
		dbutil.StrPtr(pm.Disappear.Type), dbutil.NumPtr(pm.Disappear.Timer), dbutil.ConvertedPtr(pm.AckedAt, time.Time.UnixNano),
	}
}
