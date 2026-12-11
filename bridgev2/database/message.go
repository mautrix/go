// Copyright (c) 2024 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package database

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"
	"go.mau.fi/util/dbutil"

	"maunium.net/go/mautrix/bridgev2/networkid"
	"maunium.net/go/mautrix/id"
)

type MessageQuery struct {
	BridgeID networkid.BridgeID
	MetaType MetaTypeCreator
	*dbutil.QueryHelper[*Message]
	chunkDeleteLock sync.Mutex
}

type Message struct {
	RowID    int64
	BridgeID networkid.BridgeID
	ID       networkid.MessageID
	PartID   networkid.PartID
	MXID     id.EventID

	Room             networkid.PortalKey
	SenderID         networkid.UserID
	SenderMXID       id.UserID
	Timestamp        time.Time
	EditCount        int
	IsDoublePuppeted bool

	ThreadRoot networkid.MessageID
	ReplyTo    networkid.MessageOptionalPartID

	SendTxnID networkid.RawTransactionID

	Metadata any
}

const (
	getMessageBaseQuery = `
		SELECT rowid, bridge_id, id, part_id, mxid, room_id, room_receiver, sender_id, sender_mxid,
		       timestamp, edit_count, double_puppeted, thread_root_id, reply_to_id, reply_to_part_id,
			   send_txn_id, metadata
		FROM message
	`
	messageInThreadRowIDs = `
		SELECT rowid FROM message WHERE bridge_id=$1 AND room_receiver=$3 AND id=$4
		UNION ALL
		SELECT rowid FROM message WHERE bridge_id=$1 AND room_receiver=$3 AND thread_root_id=$4
	`
	getAllMessagePartsByIDQuery                = getMessageBaseQuery + `WHERE bridge_id=$1 AND (room_receiver=$2 OR room_receiver='') AND id=$3`
	getMessagePartByIDQuery                    = getMessageBaseQuery + `WHERE bridge_id=$1 AND (room_receiver=$2 OR room_receiver='') AND id=$3 AND part_id=$4`
	getMessagePartByRowIDQuery                 = getMessageBaseQuery + `WHERE bridge_id=$1 AND rowid=$2`
	getMessageByMXIDQuery                      = getMessageBaseQuery + `WHERE bridge_id=$1 AND mxid=$2`
	getMessageByTxnIDQuery                     = getMessageBaseQuery + `WHERE bridge_id=$1 AND (room_receiver=$2 OR room_receiver='') AND (mxid=$3 OR send_txn_id=$4)`
	getLastMessagePartByIDQuery                = getMessageBaseQuery + `WHERE bridge_id=$1 AND (room_receiver=$2 OR room_receiver='') AND id=$3 ORDER BY part_id DESC LIMIT 1`
	getFirstMessagePartByIDQuery               = getMessageBaseQuery + `WHERE bridge_id=$1 AND (room_receiver=$2 OR room_receiver='') AND id=$3 ORDER BY part_id ASC LIMIT 1`
	getMessagesBetweenTimeQuery                = getMessageBaseQuery + `WHERE bridge_id=$1 AND room_id=$2 AND room_receiver=$3 AND timestamp>$4 AND timestamp<=$5`
	getOldestMessageInPortal                   = getMessageBaseQuery + `WHERE bridge_id=$1 AND room_id=$2 AND room_receiver=$3 ORDER BY timestamp ASC, id ASC, part_id ASC LIMIT 1`
	getOldestMessageInPortalExcludingIDPattern = getMessageBaseQuery + `WHERE bridge_id=$1 AND room_id=$2 AND room_receiver=$3 AND id NOT LIKE $4 ORDER BY timestamp ASC, id ASC, part_id ASC LIMIT 1`
	getFirstMessageInThread                    = getMessageBaseQuery + `WHERE bridge_id=$1 AND room_id=$2 AND room_receiver=$3 AND rowid IN (` + messageInThreadRowIDs + `) ORDER BY thread_root_id NULLS FIRST, timestamp ASC, id ASC, part_id ASC LIMIT 1`
	getLastMessageInThread                     = getMessageBaseQuery + `WHERE bridge_id=$1 AND room_id=$2 AND room_receiver=$3 AND rowid IN (` + messageInThreadRowIDs + `) ORDER BY thread_root_id NULLS LAST, timestamp DESC, id DESC, part_id DESC LIMIT 1`
	getLastNInPortal                           = getMessageBaseQuery + `WHERE bridge_id=$1 AND room_id=$2 AND room_receiver=$3 ORDER BY timestamp DESC, id DESC, part_id DESC LIMIT $4`
	getAllMessagesInPortalOldestFirst          = getMessageBaseQuery + `WHERE bridge_id=$1 AND room_id=$2 AND room_receiver=$3 ORDER BY timestamp ASC, id ASC, part_id ASC`

	getLastMessagePartAtOrBeforeTimeQuery                       = getMessageBaseQuery + `WHERE bridge_id = $1 AND room_id=$2 AND room_receiver=$3 AND timestamp<=$4 ORDER BY timestamp DESC, id DESC, part_id DESC LIMIT 1`
	getLastNonFakeMessagePartAtOrBeforeTimeQuery                = getMessageBaseQuery + `WHERE bridge_id = $1 AND room_id=$2 AND room_receiver=$3 AND timestamp<=$4 AND mxid NOT LIKE '~fake:%' ORDER BY timestamp DESC, id DESC, part_id DESC LIMIT 1`
	getLastNonFakeMessagePartAtOrBeforeTimeExcludingSenderQuery = getMessageBaseQuery + `WHERE bridge_id=$1 AND room_id=$2 AND room_receiver=$3 AND timestamp<=$4 AND sender_id<>$5 AND mxid NOT LIKE '~fake:%' ORDER BY timestamp DESC, id DESC, part_id DESC LIMIT 1`
	getFirstNonFakeMessagePartAfterTimeQuery                    = getMessageBaseQuery + `WHERE bridge_id = $1 AND room_id=$2 AND room_receiver=$3 AND timestamp>$4 AND mxid NOT LIKE '~fake:%' ORDER BY timestamp ASC, id ASC, part_id ASC LIMIT 1`
	getLastNonThreadMessagePartAtOrBeforeTimeQuery              = getMessageBaseQuery + `WHERE bridge_id = $1 AND room_id=$2 AND room_receiver=$3 AND thread_root_id IS NULL AND timestamp<=$4 ORDER BY timestamp DESC, id DESC, part_id DESC LIMIT 1`
	getLastMessagePartAtOrBeforeTimeInThreadQuery               = getMessageBaseQuery + `WHERE bridge_id = $1 AND room_id=$2 AND room_receiver=$3 AND rowid IN (` + messageInThreadRowIDs + `) AND timestamp<=$5 ORDER BY timestamp DESC, id DESC, part_id DESC LIMIT 1`
	getLastNonFakeMessagePartAtOrBeforeTimeInThreadQuery        = getMessageBaseQuery + `WHERE bridge_id = $1 AND room_id=$2 AND room_receiver=$3 AND rowid IN (` + messageInThreadRowIDs + `) AND timestamp<=$5 AND mxid NOT LIKE '~fake:%' ORDER BY timestamp DESC, id DESC, part_id DESC LIMIT 1`

	countMessagesInPortalQuery = `
		SELECT COUNT(*) FROM message WHERE bridge_id=$1 AND room_id=$2 AND room_receiver=$3
	`

	insertMessageBaseQuery = `
		INSERT INTO message (
			bridge_id, id, part_id, mxid, room_id, room_receiver, sender_id, sender_mxid,
			timestamp, edit_count, double_puppeted, thread_root_id, reply_to_id, reply_to_part_id,
			send_txn_id, metadata
		)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
	`
	insertMessageQuery     = insertMessageBaseQuery + `RETURNING rowid`
	massInsertMessageQuery = insertMessageBaseQuery + `RETURNING rowid, mxid`
	updateMessageQuery     = `
		UPDATE message SET id=$2, part_id=$3, mxid=$4, room_id=$5, room_receiver=$6, sender_id=$7, sender_mxid=$8,
		                   timestamp=$9, edit_count=$10, double_puppeted=$11, thread_root_id=$12, reply_to_id=$13,
                           reply_to_part_id=$14, send_txn_id=$15, metadata=$16
		WHERE bridge_id=$1 AND rowid=$17
	`
	deleteAllMessagePartsByIDQuery = `
		DELETE FROM message WHERE bridge_id=$1 AND (room_receiver=$2 OR room_receiver='') AND id=$3
	`
	deleteMessagePartByRowIDQuery = `
		DELETE FROM message WHERE bridge_id=$1 AND rowid=$2
	`
	deleteMessageChunkQuery = `
		DELETE FROM message WHERE bridge_id=$1 AND room_id=$2 AND room_receiver=$3 AND rowid > $4 AND rowid <= $5
	`
	getMaxMessageRowIDQuery = `SELECT MAX(rowid) FROM message WHERE bridge_id=$1`
)

func (mq *MessageQuery) GetAllPartsByID(ctx context.Context, receiver networkid.UserLoginID, id networkid.MessageID) ([]*Message, error) {
	return mq.QueryMany(ctx, getAllMessagePartsByIDQuery, mq.BridgeID, receiver, id)
}

func (mq *MessageQuery) GetPartByID(ctx context.Context, receiver networkid.UserLoginID, id networkid.MessageID, partID networkid.PartID) (*Message, error) {
	return mq.QueryOne(ctx, getMessagePartByIDQuery, mq.BridgeID, receiver, id, partID)
}

func (mq *MessageQuery) GetPartByMXID(ctx context.Context, mxid id.EventID) (*Message, error) {
	return mq.QueryOne(ctx, getMessageByMXIDQuery, mq.BridgeID, mxid)
}

func (mq *MessageQuery) GetPartByTxnID(ctx context.Context, receiver networkid.UserLoginID, mxid id.EventID, txnID networkid.RawTransactionID) (*Message, error) {
	return mq.QueryOne(ctx, getMessageByTxnIDQuery, mq.BridgeID, receiver, mxid, txnID)
}

func (mq *MessageQuery) GetLastPartByID(ctx context.Context, receiver networkid.UserLoginID, id networkid.MessageID) (*Message, error) {
	return mq.QueryOne(ctx, getLastMessagePartByIDQuery, mq.BridgeID, receiver, id)
}

func (mq *MessageQuery) GetFirstPartByID(ctx context.Context, receiver networkid.UserLoginID, id networkid.MessageID) (*Message, error) {
	return mq.QueryOne(ctx, getFirstMessagePartByIDQuery, mq.BridgeID, receiver, id)
}

func (mq *MessageQuery) GetByRowID(ctx context.Context, rowID int64) (*Message, error) {
	return mq.QueryOne(ctx, getMessagePartByRowIDQuery, mq.BridgeID, rowID)
}

func (mq *MessageQuery) GetFirstOrSpecificPartByID(ctx context.Context, receiver networkid.UserLoginID, id networkid.MessageOptionalPartID) (*Message, error) {
	if id.PartID == nil {
		return mq.GetFirstPartByID(ctx, receiver, id.MessageID)
	} else {
		return mq.GetPartByID(ctx, receiver, id.MessageID, *id.PartID)
	}
}

func (mq *MessageQuery) GetLastPartAtOrBeforeTime(ctx context.Context, portal networkid.PortalKey, maxTS time.Time) (*Message, error) {
	return mq.QueryOne(ctx, getLastMessagePartAtOrBeforeTimeQuery, mq.BridgeID, portal.ID, portal.Receiver, maxTS.UnixNano())
}

func (mq *MessageQuery) GetLastNonThreadPartAtOrBeforeTime(ctx context.Context, portal networkid.PortalKey, maxTS time.Time) (*Message, error) {
	return mq.QueryOne(ctx, getLastNonThreadMessagePartAtOrBeforeTimeQuery, mq.BridgeID, portal.ID, portal.Receiver, maxTS.UnixNano())
}

func (mq *MessageQuery) GetLastPartAtOrBeforeTimeInThread(ctx context.Context, portal networkid.PortalKey, threadRoot networkid.MessageID, maxTS time.Time) (*Message, error) {
	return mq.QueryOne(ctx, getLastMessagePartAtOrBeforeTimeInThreadQuery, mq.BridgeID, portal.ID, portal.Receiver, threadRoot, maxTS.UnixNano())
}

func (mq *MessageQuery) GetLastNonFakePartAtOrBeforeTimeInThread(ctx context.Context, portal networkid.PortalKey, threadRoot networkid.MessageID, maxTS time.Time) (*Message, error) {
	return mq.QueryOne(ctx, getLastNonFakeMessagePartAtOrBeforeTimeInThreadQuery, mq.BridgeID, portal.ID, portal.Receiver, threadRoot, maxTS.UnixNano())
}

func (mq *MessageQuery) GetLastNonFakePartAtOrBeforeTime(ctx context.Context, portal networkid.PortalKey, maxTS time.Time) (*Message, error) {
	return mq.QueryOne(ctx, getLastNonFakeMessagePartAtOrBeforeTimeQuery, mq.BridgeID, portal.ID, portal.Receiver, maxTS.UnixNano())
}

func (mq *MessageQuery) GetLastNonFakePartAtOrBeforeTimeExcludingSender(ctx context.Context, portal networkid.PortalKey, maxTS time.Time, sender networkid.UserID) (*Message, error) {
	return mq.QueryOne(ctx, getLastNonFakeMessagePartAtOrBeforeTimeExcludingSenderQuery, mq.BridgeID, portal.ID, portal.Receiver, maxTS.UnixNano(), sender)
}

func (mq *MessageQuery) GetFirstNonFakePartAfterTime(ctx context.Context, portal networkid.PortalKey, minTS time.Time) (*Message, error) {
	return mq.QueryOne(ctx, getFirstNonFakeMessagePartAfterTimeQuery, mq.BridgeID, portal.ID, portal.Receiver, minTS.UnixNano())
}

func (mq *MessageQuery) GetMessagesBetweenTimeQuery(ctx context.Context, portal networkid.PortalKey, start, end time.Time) ([]*Message, error) {
	return mq.QueryMany(ctx, getMessagesBetweenTimeQuery, mq.BridgeID, portal.ID, portal.Receiver, start.UnixNano(), end.UnixNano())
}

func (mq *MessageQuery) GetFirstPortalMessage(ctx context.Context, portal networkid.PortalKey) (*Message, error) {
	return mq.QueryOne(ctx, getOldestMessageInPortal, mq.BridgeID, portal.ID, portal.Receiver)
}

func (mq *MessageQuery) GetFirstPortalMessageExcludingIDPattern(ctx context.Context, portal networkid.PortalKey, excludeIDPattern string) (*Message, error) {
	return mq.QueryOne(ctx, getOldestMessageInPortalExcludingIDPattern, mq.BridgeID, portal.ID, portal.Receiver, excludeIDPattern)
}

func (mq *MessageQuery) GetFirstThreadMessage(ctx context.Context, portal networkid.PortalKey, threadRoot networkid.MessageID) (*Message, error) {
	return mq.QueryOne(ctx, getFirstMessageInThread, mq.BridgeID, portal.ID, portal.Receiver, threadRoot)
}

func (mq *MessageQuery) GetLastThreadMessage(ctx context.Context, portal networkid.PortalKey, threadRoot networkid.MessageID) (*Message, error) {
	return mq.QueryOne(ctx, getLastMessageInThread, mq.BridgeID, portal.ID, portal.Receiver, threadRoot)
}

func (mq *MessageQuery) GetLastNInPortal(ctx context.Context, portal networkid.PortalKey, n int) ([]*Message, error) {
	return mq.QueryMany(ctx, getLastNInPortal, mq.BridgeID, portal.ID, portal.Receiver, n)
}

func (mq *MessageQuery) IterPortalMessages(ctx context.Context, portal networkid.PortalKey) dbutil.RowIter[*Message] {
	return mq.QueryManyIter(ctx, getAllMessagesInPortalOldestFirst, mq.BridgeID, portal.ID, portal.Receiver)
}

var messageMassInsertBuilder = dbutil.NewMassInsertBuilder[*Message, [1]any](
	massInsertMessageQuery,
	"($1, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d, $%d)",
)

// 500 rows * 15 dynamic params + 1 static = 7,501 params (well under SQLite's 32,766 limit).
const messageMassInsertBatchSize = 500

func (mq *MessageQuery) Insert(ctx context.Context, msg *Message) error {
	ensureBridgeIDMatches(&msg.BridgeID, mq.BridgeID)
	return mq.GetDB().QueryRow(ctx, insertMessageQuery, msg.ensureHasMetadata(mq.MetaType).sqlVariables()...).Scan(&msg.RowID)
}

func (mq *MessageQuery) MassInsert(ctx context.Context, msgs []*Message) error {
	if len(msgs) == 0 {
		return nil
	} else if len(msgs) == 1 {
		return mq.Insert(ctx, msgs[0])
	}
	return mq.GetDB().DoTxn(ctx, nil, func(ctx context.Context) error {
		for chunk := range slices.Chunk(msgs, messageMassInsertBatchSize) {
			byMXID := make(map[id.EventID]*Message, len(chunk))
			for _, msg := range chunk {
				ensureBridgeIDMatches(&msg.BridgeID, mq.BridgeID)
				msg.ensureHasMetadata(mq.MetaType)
				byMXID[msg.MXID] = msg
			}
			query, params := messageMassInsertBuilder.Build([1]any{mq.BridgeID}, chunk)
			rows, err := mq.GetDB().Query(ctx, query, params...)
			if err != nil {
				return err
			}
			matched := 0
			for rows.Next() {
				var rowID int64
				var mxid id.EventID
				if err := rows.Scan(&rowID, &mxid); err != nil {
					_ = rows.Close()
					return err
				}
				msg, ok := byMXID[mxid]
				if !ok {
					_ = rows.Close()
					return fmt.Errorf("mass insert returned unexpected mxid %s", mxid)
				}
				delete(byMXID, mxid)
				msg.RowID = rowID
				matched++
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
			if matched != len(chunk) {
				return fmt.Errorf("mass insert returned %d rowids for %d messages", matched, len(chunk))
			}
		}
		return nil
	})
}

func (mq *MessageQuery) Update(ctx context.Context, msg *Message) error {
	ensureBridgeIDMatches(&msg.BridgeID, mq.BridgeID)
	return mq.Exec(ctx, updateMessageQuery, msg.ensureHasMetadata(mq.MetaType).updateSQLVariables()...)
}

func (mq *MessageQuery) DeleteAllParts(ctx context.Context, receiver networkid.UserLoginID, id networkid.MessageID) error {
	return mq.Exec(ctx, deleteAllMessagePartsByIDQuery, mq.BridgeID, receiver, id)
}

func (mq *MessageQuery) Delete(ctx context.Context, rowID int64) error {
	return mq.Exec(ctx, deleteMessagePartByRowIDQuery, mq.BridgeID, rowID)
}

func (mq *MessageQuery) deleteChunk(ctx context.Context, portal networkid.PortalKey, minRowID, maxRowID int64) (int64, error) {
	res, err := mq.GetDB().Exec(ctx, deleteMessageChunkQuery, mq.BridgeID, portal.ID, portal.Receiver, minRowID, maxRowID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (mq *MessageQuery) getMaxRowID(ctx context.Context) (maxRowID int64, err error) {
	err = mq.GetDB().QueryRow(ctx, getMaxMessageRowIDQuery, mq.BridgeID).Scan(&maxRowID)
	return
}

const deleteChunkSize = 100_000

func (mq *MessageQuery) DeleteInChunks(ctx context.Context, portal networkid.PortalKey) error {
	if mq.GetDB().Dialect != dbutil.SQLite {
		return nil
	}
	log := zerolog.Ctx(ctx).With().
		Str("action", "delete messages in chunks").
		Stringer("portal_key", portal).
		Logger()
	if !mq.chunkDeleteLock.TryLock() {
		log.Warn().Msg("Portal deletion lock is being held, waiting...")
		mq.chunkDeleteLock.Lock()
		log.Debug().Msg("Acquired portal deletion lock after waiting")
	}
	defer mq.chunkDeleteLock.Unlock()
	total, err := mq.CountMessagesInPortal(ctx, portal)
	if err != nil {
		return fmt.Errorf("failed to count messages in portal: %w", err)
	} else if total < deleteChunkSize/3 {
		return nil
	}
	globalMaxRowID, err := mq.getMaxRowID(ctx)
	if err != nil {
		return fmt.Errorf("failed to get max row ID: %w", err)
	}
	log.Debug().
		Int("total_count", total).
		Int64("global_max_row_id", globalMaxRowID).
		Msg("Portal has lots of messages, deleting in chunks to avoid database locks")
	maxRowID := int64(deleteChunkSize)
	globalMaxRowID += deleteChunkSize * 1.2
	var dbTimeUsed time.Duration
	globalStart := time.Now()
	for total > 500 && maxRowID < globalMaxRowID {
		start := time.Now()
		count, err := mq.deleteChunk(ctx, portal, maxRowID-deleteChunkSize, maxRowID)
		duration := time.Since(start)
		dbTimeUsed += duration
		if err != nil {
			return fmt.Errorf("failed to delete chunk of messages before %d: %w", maxRowID, err)
		}
		total -= int(count)
		maxRowID += deleteChunkSize
		sleepTime := max(10*time.Millisecond, min(250*time.Millisecond, time.Duration(count/100)*time.Millisecond))
		log.Debug().
			Int64("max_row_id", maxRowID).
			Int64("deleted_count", count).
			Int("remaining_count", total).
			Dur("duration", duration).
			Dur("sleep_time", sleepTime).
			Msg("Deleted chunk of messages")
		select {
		case <-time.After(sleepTime):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	log.Debug().
		Int("remaining_count", total).
		Dur("db_time_used", dbTimeUsed).
		Dur("total_duration", time.Since(globalStart)).
		Msg("Finished chunked delete of messages in portal")
	return nil
}

func (mq *MessageQuery) CountMessagesInPortal(ctx context.Context, key networkid.PortalKey) (count int, err error) {
	err = mq.GetDB().QueryRow(ctx, countMessagesInPortalQuery, mq.BridgeID, key.ID, key.Receiver).Scan(&count)
	return
}

func (m *Message) Scan(row dbutil.Scannable) (*Message, error) {
	var timestamp int64
	var threadRootID, replyToID, replyToPartID, sendTxnID sql.NullString
	var doublePuppeted sql.NullBool
	err := row.Scan(
		&m.RowID, &m.BridgeID, &m.ID, &m.PartID, &m.MXID, &m.Room.ID, &m.Room.Receiver, &m.SenderID, &m.SenderMXID,
		&timestamp, &m.EditCount, &doublePuppeted, &threadRootID, &replyToID, &replyToPartID, &sendTxnID,
		dbutil.JSON{Data: m.Metadata},
	)
	if err != nil {
		return nil, err
	}
	m.Timestamp = time.Unix(0, timestamp)
	m.ThreadRoot = networkid.MessageID(threadRootID.String)
	m.IsDoublePuppeted = doublePuppeted.Bool
	if replyToID.Valid {
		m.ReplyTo.MessageID = networkid.MessageID(replyToID.String)
		if replyToPartID.Valid {
			m.ReplyTo.PartID = (*networkid.PartID)(&replyToPartID.String)
		}
	}
	if sendTxnID.Valid {
		m.SendTxnID = networkid.RawTransactionID(sendTxnID.String)
	}
	return m, nil
}

func (m *Message) ensureHasMetadata(metaType MetaTypeCreator) *Message {
	if m.Metadata == nil {
		m.Metadata = metaType()
	}
	return m
}

func (m *Message) GetMassInsertValues() [15]any {
	return [15]any{
		m.ID, m.PartID, m.MXID, m.Room.ID, m.Room.Receiver, m.SenderID, m.SenderMXID,
		m.Timestamp.UnixNano(), m.EditCount, m.IsDoublePuppeted, dbutil.StrPtr(m.ThreadRoot),
		dbutil.StrPtr(m.ReplyTo.MessageID), m.ReplyTo.PartID, dbutil.StrPtr(m.SendTxnID),
		dbutil.JSON{Data: m.Metadata},
	}
}

func (m *Message) sqlVariables() []any {
	return []any{
		m.BridgeID, m.ID, m.PartID, m.MXID, m.Room.ID, m.Room.Receiver, m.SenderID, m.SenderMXID,
		m.Timestamp.UnixNano(), m.EditCount, m.IsDoublePuppeted, dbutil.StrPtr(m.ThreadRoot),
		dbutil.StrPtr(m.ReplyTo.MessageID), m.ReplyTo.PartID, dbutil.StrPtr(m.SendTxnID),
		dbutil.JSON{Data: m.Metadata},
	}
}

func (m *Message) updateSQLVariables() []any {
	return append(m.sqlVariables(), m.RowID)
}

const FakeMXIDPrefix = "~fake:"
const TxnMXIDPrefix = "~txn:"
const NetworkTxnMXIDPrefix = TxnMXIDPrefix + "network:"
const RandomTxnMXIDPrefix = TxnMXIDPrefix + "random:"

func (m *Message) SetFakeMXID() {
	hasher := sha256.New()
	hasher.Write([]byte(m.ID))
	hasher.Write([]byte(m.PartID))
	hasher.Write([]byte(m.Room.Receiver))
	m.MXID = id.EventID(FakeMXIDPrefix + base64.RawURLEncoding.EncodeToString(hasher.Sum(nil)))
}

func (m *Message) HasFakeMXID() bool {
	return strings.HasPrefix(m.MXID.String(), FakeMXIDPrefix)
}
