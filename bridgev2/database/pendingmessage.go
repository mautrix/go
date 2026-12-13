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
	"maunium.net/go/mautrix/id"
)

type PendingMessageQuery struct {
	BridgeID networkid.BridgeID
	MetaType MetaTypeCreator
	*dbutil.QueryHelper[*PendingMessage]
}

type PendingMessage struct {
	BridgeID networkid.BridgeID
	TxnID    networkid.TransactionID
	Message  *Message

	EventType      event.Type
	MsgType        event.MessageType
	ThreadRoot     id.EventID
	DoublePuppeted bool
	ClientTxnID    string

	Disappear DisappearingSetting
	AckedAt   time.Time
	TimedOut  bool
}

const (
	getPendingMessageBaseQuery = `
		SELECT bridge_id, room_id, room_receiver, txn_id, mxid, part_id, sender_id, sender_mxid, timestamp,
		       thread_root_id, reply_to_id, reply_to_part_id, send_txn_id, metadata,
		       event_type, msgtype, thread_root_mxid, double_puppeted, client_txn_id,
		       disappear_type, disappear_timer, acked_at, timed_out
		FROM pending_message
	`
	getAllPendingMessagesInPortalQuery = getPendingMessageBaseQuery + `WHERE bridge_id=$1 AND room_id=$2 AND room_receiver=$3`
	upsertPendingMessageQuery          = `
		INSERT INTO pending_message (
			bridge_id, room_id, room_receiver, txn_id, mxid, part_id, sender_id, sender_mxid, timestamp,
			thread_root_id, reply_to_id, reply_to_part_id, send_txn_id, metadata,
			event_type, msgtype, thread_root_mxid, double_puppeted, client_txn_id,
			disappear_type, disappear_timer, acked_at, timed_out
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23)
		ON CONFLICT (bridge_id, room_id, room_receiver, txn_id) DO UPDATE
			SET mxid=excluded.mxid, part_id=excluded.part_id, sender_id=excluded.sender_id, sender_mxid=excluded.sender_mxid,
			    timestamp=excluded.timestamp, thread_root_id=excluded.thread_root_id, reply_to_id=excluded.reply_to_id,
			    reply_to_part_id=excluded.reply_to_part_id, send_txn_id=excluded.send_txn_id, metadata=excluded.metadata,
			    event_type=excluded.event_type, msgtype=excluded.msgtype, thread_root_mxid=excluded.thread_root_mxid,
			    double_puppeted=excluded.double_puppeted, client_txn_id=excluded.client_txn_id,
			    disappear_type=excluded.disappear_type, disappear_timer=excluded.disappear_timer,
			    acked_at=excluded.acked_at, timed_out=excluded.timed_out
	`
	markPendingMessageAckedQuery = `
		UPDATE pending_message SET acked_at=$5 WHERE bridge_id=$1 AND room_id=$2 AND room_receiver=$3 AND txn_id=$4
	`
	markPendingMessageTimedOutQuery = `
		UPDATE pending_message SET timed_out=true WHERE bridge_id=$1 AND room_id=$2 AND room_receiver=$3 AND txn_id=$4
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

func (pmq *PendingMessageQuery) MarkTimedOut(ctx context.Context, portal networkid.PortalKey, txnID networkid.TransactionID) error {
	return pmq.Exec(ctx, markPendingMessageTimedOutQuery, pmq.BridgeID, portal.ID, portal.Receiver, txnID)
}

func (pmq *PendingMessageQuery) Delete(ctx context.Context, portal networkid.PortalKey, txnID networkid.TransactionID) error {
	return pmq.Exec(ctx, deletePendingMessageQuery, pmq.BridgeID, portal.ID, portal.Receiver, txnID)
}

func (pm *PendingMessage) Scan(row dbutil.Scannable) (*PendingMessage, error) {
	m := pm.Message
	var timestamp int64
	var threadRootID, replyToID, replyToPartID, sendTxnID sql.NullString
	var msgType, threadRoot, clientTxnID, disappearType sql.NullString
	var disappearTimer, ackedAt sql.NullInt64
	err := row.Scan(
		&pm.BridgeID, &m.Room.ID, &m.Room.Receiver, &pm.TxnID, &m.MXID, &m.PartID, &m.SenderID, &m.SenderMXID,
		&timestamp, &threadRootID, &replyToID, &replyToPartID, &sendTxnID, dbutil.JSON{Data: m.Metadata},
		&pm.EventType.Type, &msgType, &threadRoot, &pm.DoublePuppeted, &clientTxnID,
		&disappearType, &disappearTimer, &ackedAt, &pm.TimedOut,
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
	pm.EventType.Class = event.MessageEventType
	pm.MsgType = event.MessageType(msgType.String)
	pm.ThreadRoot = id.EventID(threadRoot.String)
	pm.ClientTxnID = clientTxnID.String
	if disappearType.Valid {
		pm.Disappear = DisappearingSetting{
			Type:  event.DisappearingType(disappearType.String),
			Timer: time.Duration(disappearTimer.Int64),
		}
	}
	if ackedAt.Valid {
		pm.AckedAt = time.Unix(0, ackedAt.Int64)
	}
	return pm, nil
}

func (pm *PendingMessage) sqlVariables() []any {
	m := pm.Message
	return []any{
		pm.BridgeID, m.Room.ID, m.Room.Receiver, pm.TxnID, m.MXID, m.PartID, m.SenderID, m.SenderMXID,
		m.Timestamp.UnixNano(), dbutil.StrPtr(m.ThreadRoot), dbutil.StrPtr(m.ReplyTo.MessageID), m.ReplyTo.PartID,
		dbutil.StrPtr(m.SendTxnID), dbutil.JSON{Data: m.Metadata},
		pm.EventType.Type, dbutil.StrPtr(pm.MsgType), dbutil.StrPtr(pm.ThreadRoot), pm.DoublePuppeted, dbutil.StrPtr(pm.ClientTxnID),
		dbutil.StrPtr(pm.Disappear.Type), dbutil.NumPtr(pm.Disappear.Timer), dbutil.ConvertedPtr(pm.AckedAt, time.Time.UnixNano),
		pm.TimedOut,
	}
}
