// Copyright (c) 2024 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package bridgev2

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/rs/zerolog"
	"go.mau.fi/util/exslices"
	"go.mau.fi/util/ptr"
	"go.mau.fi/util/variationselector"

	"maunium.net/go/mautrix"
	"maunium.net/go/mautrix/bridgev2/database"
	"maunium.net/go/mautrix/bridgev2/networkid"
	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
)

func (portal *Portal) doForwardBackfill(ctx context.Context, source *UserLogin, lastMessage *database.Message, bundledData any) bool {
	log := zerolog.Ctx(ctx).With().Str("action", "forward backfill").Logger()
	if !portal.forwardBackfillLock.TryLock() {
		log.Warn().Msg("Another forward backfill is already running")
		return false
	}
	defer portal.forwardBackfillLock.Unlock()
	ctx = log.WithContext(ctx)
	api, ok := source.Client.(BackfillingNetworkAPI)
	if !ok {
		log.Debug().Msg("Network API does not support backfilling")
		return false
	}
	var limit int
	var latestMessageID string
	if lastMessage != nil {
		latestMessageID = string(lastMessage.ID)
		limit = portal.Bridge.Config.Backfill.MaxCatchupMessages
	} else {
		limit = portal.Bridge.Config.Backfill.MaxInitialMessages
	}
	if limit <= 0 {
		return false
	}
	portal.backfillLock.Lock()
	defer portal.backfillLock.Unlock()
	if portal.backgroundCtx.Err() != nil {
		log.Debug().Msg("Portal was deleted, not backfilling")
		return false
	}
	log.Info().Str("latest_message_id", latestMessageID).Msg("Fetching messages for forward backfill")
	resp, err := api.FetchMessages(ctx, FetchMessagesParams{
		Portal:        portal,
		ThreadRoot:    "",
		Forward:       true,
		AnchorMessage: lastMessage,
		Count:         limit,
		BundledData:   bundledData,
	})
	if err != nil {
		log.Err(err).Msg("Failed to fetch messages for forward backfill")
		return false
	} else if resp == nil {
		log.Debug().Msg("Didn't get backfill response")
		return false
	} else if len(resp.Messages) == 0 {
		log.Debug().Msg("No messages to backfill")
		if lastMessage == nil {
			portal.seedBackfillTaskFromForward(ctx, resp)
		}
		if resp.CompleteCallback != nil {
			resp.CompleteCallback()
		}
		return false
	}
	log.Debug().
		Int("message_count", len(resp.Messages)).
		Bool("mark_read", resp.MarkRead).
		Bool("aggressive_deduplication", resp.AggressiveDeduplication).
		Str("queried_latest_message_id", latestMessageID).
		Msg("Fetched messages for forward backfill, deduplicating before sending")
	aggressiveDedup := resp.AggressiveDeduplication
	if !aggressiveDedup {
		newLastMessage, err := portal.Bridge.DB.Message.GetLastPartAtOrBeforeTime(ctx, portal.PortalKey, time.Now().Add(10*time.Second))
		if err != nil {
			log.Err(err).Msg("Failed to check for messages bridged while fetching forward backfill")
		} else if newLastMessage != nil && (lastMessage == nil || newLastMessage.RowID != lastMessage.RowID) {
			log.Debug().
				Str("new_latest_message_id", string(newLastMessage.ID)).
				Msg("Messages were bridged while fetching forward backfill, checking all fetched messages for duplicates")
			aggressiveDedup = true
		}
	}
	resp.Messages = portal.cutoffMessages(ctx, resp.Messages, aggressiveDedup, true, lastMessage)
	if len(resp.Messages) == 0 {
		log.Warn().Msg("No messages left to backfill after cutting off old messages")
		if lastMessage == nil {
			portal.seedBackfillTaskFromForward(ctx, resp)
		}
		if resp.CompleteCallback != nil {
			resp.CompleteCallback()
		}
		return false
	}
	err = portal.sendBackfill(ctx, source, resp.Messages, true, resp.MarkRead, false, resp.CompleteCallback)
	if err != nil {
		log.Err(err).Msg("Failed to send forward backfill")
		return false
	}
	portal.markBackfillReadUpTo(ctx, source, resp)
	if lastMessage == nil {
		portal.seedBackfillTaskFromForward(ctx, resp)
	}
	return portal.isPastUnreadThreshold(resp.Messages)
}

func (portal *Portal) seedBackfillTaskFromForward(ctx context.Context, resp *FetchMessagesResponse) {
	if !resp.UpdateBackfillTask || portal.backgroundCtx.Err() != nil {
		return
	}
	task, err := portal.Bridge.DB.BackfillTask.GetNextForPortal(ctx, portal.PortalKey, false)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to get backfill task to update from forward backfill")
		return
	} else if task == nil || task.Cursor != "" || task.BatchCount > 0 || !task.DispatchedAt.IsZero() {
		return
	}
	task.Cursor = resp.Cursor
	task.IsDone = !resp.HasMore
	task.QueueDone = task.IsDone
	if len(resp.Messages) > 0 {
		task.OldestMessageID = resp.Messages[0].ID
	}
	batchDelay := time.Duration(portal.Bridge.Config.Backfill.Queue.BatchDelay) * time.Second
	if task.IsDone {
		task.CompletedAt = time.Now()
		task.NextDispatchMinTS = task.CompletedAt.Add(batchDelay)
	} else if task.Cursor != "" {
		if nextTS := time.Now().Add(batchDelay); nextTS.After(task.NextDispatchMinTS) {
			task.NextDispatchMinTS = nextTS
		}
	}
	err = portal.Bridge.DB.BackfillTask.Update(ctx, task)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to update backfill task from forward backfill")
	}
}

func (portal *Portal) isPastUnreadThreshold(messages []*BackfillMessage) bool {
	unreadThreshold := time.Duration(portal.Bridge.Config.Backfill.UnreadHoursThreshold) * time.Hour
	return unreadThreshold > 0 && time.Since(messages[len(messages)-1].Timestamp) > unreadThreshold
}

func (portal *Portal) markBackfillReadUpTo(ctx context.Context, source *UserLogin, resp *FetchMessagesResponse) {
	if resp.MarkRead || resp.ReadUpTo.IsZero() || resp.ReadUpTo.Before(resp.Messages[0].Timestamp) ||
		portal.isPastUnreadThreshold(resp.Messages) {
		return
	}
	dp := source.User.DoublePuppet(ctx)
	if dp == nil {
		return
	}
	target, err := portal.Bridge.DB.Message.GetLastNonFakePartAtOrBeforeTime(ctx, portal.PortalKey, resp.ReadUpTo)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Time("read_up_to", resp.ReadUpTo).Msg("Failed to get read target after backfill")
	} else if target != nil {
		portal.saveLastRead(ctx, source, target.Timestamp)
		err = dp.MarkRead(ctx, portal.MXID, target.MXID, time.Now())
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Msg("Failed to mark room as read after backfill")
		}
	}
}

var errNoMessagesLeftAfterCutoff = errors.New("no messages left to backfill after cutting off too new messages")

func (portal *Portal) doBackwardsBackfill(ctx context.Context, source *UserLogin, task *database.BackfillTask, resp *FetchMessagesResponse) (bool, error) {
	log := zerolog.Ctx(ctx)
	api, ok := source.Client.(BackfillingNetworkAPI)
	if !ok {
		return false, fmt.Errorf("network API does not support backfilling")
	}
	firstMessage, err := portal.Bridge.DB.Message.GetFirstPortalMessage(ctx, portal.PortalKey)
	if err != nil {
		return false, fmt.Errorf("failed to get first portal message: %w", err)
	}
	logEvt := log.Info().
		Str("cursor", string(task.Cursor)).
		Str("task_oldest_message_id", string(task.OldestMessageID)).
		Int("current_batch_count", task.BatchCount)
	if firstMessage != nil {
		logEvt = logEvt.Str("db_oldest_message_id", string(firstMessage.ID))
	} else {
		logEvt = logEvt.Str("db_oldest_message_id", "")
	}
	if resp == nil {
		logEvt.Msg("Fetching messages for backward backfill")
		resp, err = api.FetchMessages(ctx, FetchMessagesParams{
			Portal:         portal,
			ThreadRoot:     "",
			Forward:        false,
			Cursor:         task.Cursor,
			AnchorMessage:  firstMessage,
			Count:          portal.Bridge.Config.Backfill.Queue.BatchSize,
			Task:           task,
			AllowSlowFetch: !task.FromQueue || !portal.Bridge.Config.Backfill.Queue.Manual,
		})
		if err != nil {
			return false, fmt.Errorf("failed to fetch messages for backward backfill: %w", err)
		} else if resp == nil {
			log.Debug().Msg("Didn't get backfill response, marking task as done")
			task.IsDone = true
			task.QueueDone = true
			return false, nil
		} else if resp.Pending {
			log.Debug().Msg("Backfill response is pending")
			// TODO make configurable by admin and/or network connector?
			task.NextDispatchMinTS = time.Now().Add(24 * time.Hour)
			return true, nil
		} else if resp.MoreRequiresSlowFetch {
			if !task.FromQueue {
				log.Warn().Msg("Backfill response indicates more messages require slow fetching even though task is not from queue")
			} else {
				log.Debug().Msg("Backfill response indicates more messages require slow fetching, setting queue done flag")
			}
			task.QueueDone = true
			return true, nil
		}
	} else {
		log.Debug().Msg("Using data from event for backwards backfill")
	}
	log.Debug().
		Str("new_cursor", string(resp.Cursor)).
		Bool("has_more", resp.HasMore).
		Int("message_count", len(resp.Messages)).
		Msg("Fetched messages for backward backfill")
	task.Cursor = resp.Cursor
	task.IsDone = !resp.HasMore
	task.QueueDone = task.IsDone
	if len(resp.Messages) == 0 {
		if !resp.HasMore {
			log.Debug().Msg("No messages to backfill, marking backfill task as done")
		} else {
			log.Warn().Msg("No messages to backfill, but HasMore is true")
		}
		if resp.CompleteCallback != nil {
			resp.CompleteCallback()
		}
		return false, nil
	}
	aggressiveDedup := resp.AggressiveDeduplication
	if firstMessage == nil {
		firstMessage, err = portal.Bridge.DB.Message.GetFirstPortalMessage(ctx, portal.PortalKey)
		if err != nil {
			log.Err(err).Msg("Failed to check for messages bridged while fetching backward backfill")
		} else if firstMessage != nil {
			log.Debug().
				Str("new_oldest_message_id", string(firstMessage.ID)).
				Msg("Messages were bridged while fetching backward backfill, checking all fetched messages for duplicates")
			aggressiveDedup = true
		}
	}
	resp.Messages = portal.cutoffMessages(ctx, resp.Messages, aggressiveDedup, false, firstMessage)
	if len(resp.Messages) == 0 {
		if resp.CompleteCallback != nil {
			resp.CompleteCallback()
		}
		// Hack to handle some migrated portals where message timestamps are unknown.
		// They can't be backfilled further, so just mark them as done.
		if firstMessage != nil && firstMessage.Timestamp.Unix() == 0 {
			task.IsDone = true
			task.QueueDone = true
			return false, nil
		}
		if task.IsDone {
			log.Debug().Msg("No messages left after cutting off too new messages, marking backfill task as done")
			return false, nil
		}
		return false, errNoMessagesLeftAfterCutoff
	}
	err = portal.sendBackfill(ctx, source, resp.Messages, false, resp.MarkRead, false, resp.CompleteCallback)
	if err != nil {
		return false, fmt.Errorf("failed to send backward backfill: %w", err)
	}
	if firstMessage == nil {
		portal.markBackfillReadUpTo(ctx, source, resp)
	}
	if len(resp.Messages) > 0 {
		task.OldestMessageID = resp.Messages[0].ID
	}
	return false, nil
}

func (portal *Portal) fetchThreadBackfill(ctx context.Context, source *UserLogin, anchor *database.Message) *FetchMessagesResponse {
	log := zerolog.Ctx(ctx)
	resp, err := source.Client.(BackfillingNetworkAPI).FetchMessages(ctx, FetchMessagesParams{
		Portal:        portal,
		ThreadRoot:    anchor.ID,
		Forward:       true,
		AnchorMessage: anchor,
		Count:         portal.Bridge.Config.Backfill.Threads.MaxInitialMessages,
	})
	if err != nil {
		log.Err(err).Msg("Failed to fetch messages for thread backfill")
		return nil
	} else if resp == nil {
		log.Debug().Msg("Didn't get backfill response")
		return nil
	} else if len(resp.Messages) == 0 {
		log.Debug().Msg("No messages to backfill")
		return nil
	}
	resp.Messages = portal.cutoffMessages(ctx, resp.Messages, resp.AggressiveDeduplication, true, anchor)
	if len(resp.Messages) == 0 {
		log.Warn().Msg("No messages left to backfill after cutting off old messages")
		if resp.CompleteCallback != nil {
			resp.CompleteCallback()
		}
		return nil
	}
	return resp
}

func (portal *Portal) doThreadBackfill(ctx context.Context, source *UserLogin, threadID networkid.MessageID) error {
	log := zerolog.Ctx(ctx).With().
		Str("subaction", "thread backfill").
		Str("thread_id", string(threadID)).
		Logger()
	ctx = log.WithContext(ctx)
	log.Info().Msg("Backfilling thread inside other backfill")
	anchorMessage, err := portal.Bridge.DB.Message.GetLastThreadMessage(ctx, portal.PortalKey, threadID)
	if err != nil {
		return fmt.Errorf("failed to get last thread message: %w", err)
	} else if anchorMessage == nil {
		log.Warn().Msg("No messages found in thread?")
		return nil
	}
	resp := portal.fetchThreadBackfill(ctx, source, anchorMessage)
	if resp != nil {
		return portal.sendBackfill(ctx, source, resp.Messages, true, resp.MarkRead, true, resp.CompleteCallback)
	}
	return nil
}

func (portal *Portal) cutoffMessages(ctx context.Context, messages []*BackfillMessage, aggressiveDedup, forward bool, lastMessage *database.Message) []*BackfillMessage {
	if lastMessage != nil && forward {
		cutoff := -1
		var cutoffIDs []networkid.MessageID
		for i, msg := range messages {
			if msg.Timestamp.Before(lastMessage.Timestamp) {
				cutoff = i
				cutoffIDs = append(cutoffIDs, msg.ID)
			} else {
				break
			}
		}
		if cutoff != -1 {
			zerolog.Ctx(ctx).Debug().
				Int("cutoff_count", cutoff+1).
				Strs("cutoff_ids", exslices.CastToString[string](cutoffIDs)).
				Int("total_count", len(messages)).
				Time("last_bridged_ts", lastMessage.Timestamp).
				Msg("Cutting off forward backfill messages older than latest bridged message")
			messages = messages[cutoff+1:]
		}
	} else if lastMessage != nil {
		cutoffTS := lastMessage.Timestamp
		if aggressiveDedup && cutoffTS.Equal(cutoffTS.Truncate(time.Second)) {
			cutoffTS = cutoffTS.Add(999 * time.Millisecond)
		}
		cutoff := -1
		var cutoffIDs []networkid.MessageID
		for i, message := range slices.Backward(messages) {
			if message.Timestamp.After(cutoffTS) {
				cutoff = i
				cutoffIDs = append(cutoffIDs, message.ID)
			} else {
				break
			}
		}
		if cutoff != -1 {
			zerolog.Ctx(ctx).Debug().
				Int("cutoff_count", len(messages)-cutoff).
				Strs("cutoff_ids", exslices.CastToString[string](cutoffIDs)).
				Int("total_count", len(messages)).
				Time("oldest_bridged_ts", lastMessage.Timestamp).
				Msg("Cutting off backward backfill messages newer than oldest bridged message")
			messages = messages[:cutoff]
		}
	}
	if aggressiveDedup || lastMessage != nil {
		filteredMessages := messages[:0]
		for _, msg := range messages {
			if lastMessage != nil && msg.ID == lastMessage.ID {
				continue
			}
			if !aggressiveDedup && !msg.Timestamp.Equal(lastMessage.Timestamp) {
				filteredMessages = append(filteredMessages, msg)
				continue
			}
			existingMsg, err := portal.Bridge.DB.Message.GetFirstPartByID(ctx, portal.Receiver, msg.ID)
			if err != nil {
				zerolog.Ctx(ctx).Err(err).Str("message_id", string(msg.ID)).Msg("Failed to check for existing message")
			} else if existingMsg != nil {
				zerolog.Ctx(ctx).Err(err).
					Str("message_id", string(msg.ID)).
					Time("message_ts", msg.Timestamp).
					Str("message_sender", string(msg.Sender.Sender)).
					Msg("Ignoring duplicate message in backfill")
				continue
			}
			if forward && msg.TxnID != "" {
				wasPending, _ := portal.checkPendingMessage(ctx, msg)
				if wasPending {
					zerolog.Ctx(ctx).Err(err).
						Str("transaction_id", string(msg.TxnID)).
						Str("message_id", string(msg.ID)).
						Time("message_ts", msg.Timestamp).
						Msg("Found pending message in backfill")
					continue
				}
			}
			filteredMessages = append(filteredMessages, msg)
		}
		messages = filteredMessages
	}
	return messages
}

func (portal *Portal) sendBackfill(
	ctx context.Context,
	source *UserLogin,
	messages []*BackfillMessage,
	forceForward,
	markRead,
	inThread bool,
	done func(),
) error {
	canBatchSend := portal.Bridge.Matrix.GetCapabilities().BatchSending
	forceMarkRead := portal.isPastUnreadThreshold(messages)
	zerolog.Ctx(ctx).Info().
		Int("message_count", len(messages)).
		Bool("batch_send", canBatchSend).
		Bool("mark_read", markRead).
		Bool("mark_read_past_threshold", forceMarkRead).
		Msg("Sending backfill messages")
	var err error
	if canBatchSend {
		err = portal.sendBatch(ctx, source, messages, forceForward, markRead || forceMarkRead, inThread)
	} else {
		err = portal.sendLegacyBackfill(ctx, source, messages, markRead || forceMarkRead)
	}
	if err != nil {
		return err
	}
	if done != nil {
		done()
	}
	zerolog.Ctx(ctx).Debug().Msg("Backfill finished")
	if !canBatchSend && !inThread && portal.Bridge.Config.Backfill.Threads.MaxInitialMessages > 0 {
		for _, msg := range messages {
			if msg.ShouldBackfillThread {
				err = portal.doThreadBackfill(ctx, source, msg.ID)
				if err != nil {
					zerolog.Ctx(ctx).Debug().
						Str("thread_id", string(msg.ID)).
						Msg("Failed to backfill thread")
				}
			}
		}
	}
	return nil
}

type compileBatchOutput struct {
	PrevThreadEvents map[networkid.MessageID]id.EventID

	Events []*event.Event
	Extras []*MatrixSendExtra

	DBMessages  []*database.Message
	DBReactions []*database.Reaction
	Disappear   []*database.DisappearingMessage
}

func (portal *Portal) compileBatchMessage(ctx context.Context, source *UserLogin, msg *BackfillMessage, out *compileBatchOutput, inThread bool) {
	if len(msg.Parts) == 0 {
		return
	}
	intent, ok := portal.GetIntentFor(ctx, msg.Sender, source, RemoteEventMessage)
	if !ok {
		return
	}
	replyTo, threadRoot, prevThreadEvent := portal.getRelationMeta(
		ctx, source, msg.ID, msg.ConvertedMessage, true,
	)
	if threadRoot != nil && out.PrevThreadEvents[*msg.ThreadRoot] != "" {
		prevThreadEvent.MXID = out.PrevThreadEvents[*msg.ThreadRoot]
	}
	var partIDs []networkid.PartID
	partMap := make(map[networkid.PartID]*database.Message, len(msg.Parts))
	var firstPart *database.Message
	for i, part := range msg.Parts {
		partIDs = append(partIDs, part.ID)
		portal.applyRelationMeta(ctx, part.Content, replyTo, threadRoot, prevThreadEvent)
		part.Content.BeeperDisappearingTimer = msg.Disappear.ToEventContent()
		evtID := portal.Bridge.Matrix.GenerateDeterministicEventID(portal.MXID, portal.PortalKey, msg.ID, part.ID)
		dbMessage := &database.Message{
			ID:               msg.ID,
			PartID:           part.ID,
			MXID:             evtID,
			Room:             portal.PortalKey,
			SenderID:         msg.Sender.Sender,
			SenderMXID:       intent.GetMXID(),
			Timestamp:        msg.Timestamp,
			ThreadRoot:       ptr.Val(msg.ThreadRoot),
			ReplyTo:          ptr.Val(msg.ReplyTo),
			Metadata:         part.DBMetadata,
			IsDoublePuppeted: intent.IsDoublePuppet(),
		}
		if part.DontBridge {
			dbMessage.SetFakeMXID()
			partMap[part.ID] = dbMessage
			out.DBMessages = append(out.DBMessages, dbMessage)
			continue
		}
		content := event.Content{
			Parsed: part.Content,
			Raw:    part.Extra,
		}
		portal.cutOffLongMessage(ctx, &content)
		out.Events = append(out.Events, &event.Event{
			Sender:    intent.GetMXID(),
			Type:      part.Type,
			Timestamp: msg.Timestamp.UnixMilli(),
			ID:        evtID,
			RoomID:    portal.MXID,
			Content:   content,
		})
		if firstPart == nil {
			firstPart = dbMessage
		}
		partMap[part.ID] = dbMessage
		out.Extras = append(out.Extras, &MatrixSendExtra{MessageMeta: dbMessage, StreamOrder: msg.StreamOrder, PartIndex: i})
		out.DBMessages = append(out.DBMessages, dbMessage)
		if prevThreadEvent != nil {
			prevThreadEvent.MXID = evtID
			out.PrevThreadEvents[*msg.ThreadRoot] = evtID
		}
		if msg.Disappear.Type != event.DisappearingTypeNone {
			if msg.Disappear.Type == event.DisappearingTypeAfterSend && msg.Disappear.DisappearAt.IsZero() {
				msg.Disappear.DisappearAt = msg.Timestamp.Add(msg.Disappear.Timer)
			}
			out.Disappear = append(out.Disappear, &database.DisappearingMessage{
				RoomID:              portal.MXID,
				EventID:             evtID,
				Timestamp:           msg.Timestamp,
				DisappearingSetting: msg.Disappear,
			})
		}
	}
	slices.Sort(partIDs)
	for _, reaction := range msg.Reactions {
		if reaction == nil {
			continue
		}
		reactionIntent, ok := portal.GetIntentFor(ctx, reaction.Sender, source, RemoteEventReactionRemove)
		if !ok {
			continue
		}
		if reaction.TargetPart == nil {
			reaction.TargetPart = &partIDs[0]
		}
		if reaction.Timestamp.IsZero() {
			reaction.Timestamp = msg.Timestamp.Add(10 * time.Millisecond)
		}
		targetPart, ok := partMap[*reaction.TargetPart]
		if !ok {
			// TODO warning log and/or skip reaction?
		} else if targetPart.HasFakeMXID() {
			continue
		}
		reactionMXID := portal.Bridge.Matrix.GenerateReactionEventID(portal.MXID, targetPart, reaction.Sender.Sender, reaction.EmojiID)
		dbReaction := &database.Reaction{
			Room:          portal.PortalKey,
			MessageID:     msg.ID,
			MessagePartID: *reaction.TargetPart,
			SenderID:      reaction.Sender.Sender,
			SenderMXID:    reactionIntent.GetMXID(),
			EmojiID:       reaction.EmojiID,
			MXID:          reactionMXID,
			Timestamp:     reaction.Timestamp,
			Metadata:      reaction.DBMetadata,
		}
		if reaction.EmojiID == "" {
			dbReaction.Emoji = reaction.Emoji
		}
		out.Events = append(out.Events, &event.Event{
			Sender:    reactionIntent.GetMXID(),
			Type:      event.EventReaction,
			Timestamp: reaction.Timestamp.UnixMilli(),
			ID:        reactionMXID,
			RoomID:    portal.MXID,
			Content: event.Content{
				Parsed: &event.ReactionEventContent{
					RelatesTo: event.RelatesTo{
						Type:    event.RelAnnotation,
						EventID: portal.Bridge.Matrix.GenerateDeterministicEventID(portal.MXID, portal.PortalKey, msg.ID, *reaction.TargetPart),
						Key:     variationselector.Add(reaction.Emoji),
					},
				},
				Raw: reaction.ExtraContent,
			},
		})
		out.DBReactions = append(out.DBReactions, dbReaction)
		out.Extras = append(out.Extras, &MatrixSendExtra{ReactionMeta: dbReaction})
	}
	for _, vote := range msg.PollVotes {
		if vote == nil || vote.ID == "" {
			continue
		}
		voteIntent, ok := portal.GetIntentFor(ctx, vote.Sender, source, RemoteEventMessage)
		if !ok {
			continue
		}
		if vote.TargetPart == nil {
			vote.TargetPart = &partIDs[0]
		}
		targetPart, ok := partMap[*vote.TargetPart]
		if !ok || targetPart.HasFakeMXID() {
			continue
		}
		if vote.Timestamp.IsZero() {
			vote.Timestamp = msg.Timestamp.Add(10 * time.Millisecond)
		}
		existing, err := portal.Bridge.DB.Message.GetFirstPartByID(ctx, portal.Receiver, vote.ID)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Str("vote_id", string(vote.ID)).Msg("Failed to check for existing poll vote")
			continue
		} else if existing != nil {
			continue
		}
		part := vote.toConvertedMessage(targetPart.MXID).Parts[0]
		evtID := portal.Bridge.Matrix.GenerateDeterministicEventID(portal.MXID, portal.PortalKey, vote.ID, part.ID)
		dbMessage := &database.Message{
			ID:               vote.ID,
			PartID:           part.ID,
			MXID:             evtID,
			Room:             portal.PortalKey,
			SenderID:         vote.Sender.Sender,
			SenderMXID:       voteIntent.GetMXID(),
			Timestamp:        vote.Timestamp,
			Metadata:         part.DBMetadata,
			IsDoublePuppeted: voteIntent.IsDoublePuppet(),
		}
		out.Events = append(out.Events, &event.Event{
			Sender:    voteIntent.GetMXID(),
			Type:      part.Type,
			Timestamp: vote.Timestamp.UnixMilli(),
			ID:        evtID,
			RoomID:    portal.MXID,
			Content: event.Content{
				Parsed: part.Content,
				Raw:    part.Extra,
			},
		})
		out.Extras = append(out.Extras, &MatrixSendExtra{MessageMeta: dbMessage, StreamOrder: msg.StreamOrder})
		out.DBMessages = append(out.DBMessages, dbMessage)
	}
	if firstPart != nil && !inThread && portal.Bridge.Config.Backfill.Threads.MaxInitialMessages > 0 && msg.ShouldBackfillThread {
		portal.fetchThreadInsideBatch(ctx, source, firstPart, out)
	}
}

func (portal *Portal) fetchThreadInsideBatch(ctx context.Context, source *UserLogin, dbMsg *database.Message, out *compileBatchOutput) {
	log := zerolog.Ctx(ctx).With().
		Str("subaction", "thread backfill in batch").
		Str("thread_id", string(dbMsg.ID)).
		Logger()
	ctx = log.WithContext(ctx)
	resp := portal.fetchThreadBackfill(ctx, source, dbMsg)
	if resp != nil {
		for _, msg := range resp.Messages {
			portal.compileBatchMessage(ctx, source, msg, out, true)
		}
	}
}

func (portal *Portal) sendBatch(ctx context.Context, source *UserLogin, messages []*BackfillMessage, forceForward, markRead, inThread bool) error {
	out := &compileBatchOutput{
		PrevThreadEvents: make(map[networkid.MessageID]id.EventID),
		Events:           make([]*event.Event, 0, len(messages)),
		Extras:           make([]*MatrixSendExtra, 0, len(messages)),
		DBMessages:       make([]*database.Message, 0, len(messages)),
		DBReactions:      make([]*database.Reaction, 0),
		Disappear:        make([]*database.DisappearingMessage, 0),
	}
	for _, msg := range messages {
		portal.compileBatchMessage(ctx, source, msg, out, inThread)
	}
	req := &mautrix.ReqBeeperBatchSend{
		ForwardIfNoMessages: !forceForward,
		Forward:             forceForward,
		SendNotification:    !markRead && forceForward && !inThread,
		Events:              out.Events,
	}
	if markRead {
		req.MarkReadBy = source.UserMXID
		portal.saveLastRead(ctx, source, messages[len(messages)-1].Timestamp)
	}
	if portal.backgroundCtx.Err() != nil {
		zerolog.Ctx(ctx).Debug().Msg("Portal was deleted, not sending backfill messages")
		return nil
	}
	_, err := portal.Bridge.Matrix.BatchSend(ctx, portal.MXID, req, out.Extras)
	if err != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to send backfill messages")
		return err
	}
	if portal.backgroundCtx.Err() != nil {
		zerolog.Ctx(ctx).Debug().Msg("Portal was deleted, not saving backfilled messages")
		return nil
	}
	portal.saveBackfillBatch(ctx, out)
	return nil
}

func (portal *Portal) saveBackfillBatch(ctx context.Context, out *compileBatchOutput) {
	if len(out.Disappear) == 0 && len(out.DBMessages) == 0 && len(out.DBReactions) == 0 {
		return
	}
	err := portal.Bridge.DB.DoTxn(ctx, nil, func(ctx context.Context) error {
		if err := portal.Bridge.DB.DisappearingMessage.MassPut(ctx, portal.MXID, out.Disappear); err != nil {
			return err
		}
		if err := portal.Bridge.DB.Message.MassInsert(ctx, portal.PortalKey, out.DBMessages); err != nil {
			return err
		}
		if err := portal.Bridge.DB.Reaction.MassUpsert(ctx, portal.PortalKey, out.DBReactions); err != nil {
			return err
		}
		return nil
	})
	if err == nil {
		if len(out.Disappear) > 0 {
			portal.Bridge.DisappearLoop.schedule(ctx, out.Disappear...)
		}
		return
	}
	if ctx.Err() != nil || portal.backgroundCtx.Err() != nil {
		zerolog.Ctx(ctx).Err(err).Msg("Failed to save backfilled messages in transaction")
		return
	}
	zerolog.Ctx(ctx).Warn().Err(err).Msg("Failed to save backfilled messages in transaction, retrying individually")
	portal.saveBackfillBatchIndividually(ctx, out)
}

func (portal *Portal) saveBackfillBatchIndividually(ctx context.Context, out *compileBatchOutput) {
	for _, msg := range out.Disappear {
		_ = portal.Bridge.DisappearLoop.Add(ctx, msg)
	}
	for _, msg := range out.DBMessages {
		err := portal.Bridge.DB.Message.Insert(ctx, msg)
		if err != nil {
			logEvt := zerolog.Ctx(ctx).Err(err).
				Str("message_id", string(msg.ID)).
				Str("part_id", string(msg.PartID)).
				Str("sender_id", string(msg.SenderID)).
				Str("portal_id", string(msg.Room.ID)).
				Str("portal_receiver", string(msg.Room.Receiver)).
				Time("message_ts", msg.Timestamp)
			existing, getErr := portal.Bridge.DB.Message.GetPartByID(ctx, msg.Room.Receiver, msg.ID, msg.PartID)
			if getErr != nil {
				logEvt = logEvt.AnErr("existing_lookup_error", getErr)
			} else if existing != nil {
				logEvt = logEvt.
					Str("existing_portal_id", string(existing.Room.ID)).
					Str("existing_portal_receiver", string(existing.Room.Receiver)).
					Bool("existing_same_portal", existing.Room == msg.Room).
					Time("existing_ts", existing.Timestamp).
					Bool("existing_fake", existing.HasFakeMXID())
			}
			logEvt.Msg("Failed to insert backfilled message to database")
		}
	}
	for _, react := range out.DBReactions {
		err := portal.Bridge.DB.Reaction.Upsert(ctx, react)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).
				Str("message_id", string(react.MessageID)).
				Str("part_id", string(react.MessagePartID)).
				Str("sender_id", string(react.SenderID)).
				Str("portal_id", string(react.Room.ID)).
				Str("portal_receiver", string(react.Room.Receiver)).
				Msg("Failed to insert backfilled reaction to database")
		}
	}
}

func (portal *Portal) sendLegacyBackfill(ctx context.Context, source *UserLogin, messages []*BackfillMessage, markRead bool) error {
	var lastPart id.EventID
	for _, msg := range messages {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		intent, ok := portal.GetIntentFor(ctx, msg.Sender, source, RemoteEventMessage)
		if !ok {
			continue
		}
		dbMessages, res := portal.sendConvertedMessage(ctx, source, msg.ID, intent, msg.Sender.Sender, msg.ConvertedMessage, msg.Timestamp, msg.StreamOrder, func(z *zerolog.Event) *zerolog.Event {
			return z.
				Str("message_id", string(msg.ID)).
				Any("sender_id", msg.Sender).
				Time("message_ts", msg.Timestamp)
		}, true)
		if !res.Success {
			if !blockBubblingEventError(res.Error) {
				return res.Error
			}
			// The homeserver refused this message (e.g. the sender's ghost lacks the power level a group
			// requires now, but didn't when the message was sent). Retrying won't help, and aborting would
			// drop every later message in the batch, so skip it and keep going.
			zerolog.Ctx(ctx).Warn().Err(res.Error).
				Str("message_id", string(msg.ID)).
				Any("sender_id", msg.Sender).
				Time("message_ts", msg.Timestamp).
				Msg("Skipping backfill message rejected by homeserver")
		}
		if len(dbMessages) > 0 {
			for _, part := range slices.Backward(dbMessages) {
				if !part.HasFakeMXID() {
					lastPart = part.MXID
					break
				}
			}
			for _, reaction := range msg.Reactions {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				reactionIntent, ok := portal.GetIntentFor(ctx, reaction.Sender, source, RemoteEventReaction)
				if !ok {
					continue
				}
				targetPart := dbMessages[0]
				if reaction.TargetPart != nil {
					targetPartIdx := slices.IndexFunc(dbMessages, func(dbMsg *database.Message) bool {
						return dbMsg.PartID == *reaction.TargetPart
					})
					if targetPartIdx != -1 {
						targetPart = dbMessages[targetPartIdx]
					} else {
						// TODO warning log and/or skip reaction?
					}
				}
				if targetPart.HasFakeMXID() {
					continue
				}
				portal.sendConvertedReaction(
					ctx, source, reaction.Sender.Sender, reactionIntent, targetPart, reaction.EmojiID, reaction.Emoji,
					reaction.Timestamp, reaction.DBMetadata, reaction.ExtraContent,
					func(z *zerolog.Event) *zerolog.Event {
						return z.
							Str("target_message_id", string(msg.ID)).
							Str("target_part_id", string(targetPart.PartID)).
							Any("reaction_sender_id", reaction.Sender).
							Time("reaction_ts", reaction.Timestamp)
					},
				)
			}
			portal.sendLegacyBackfillPollVotes(ctx, source, msg, dbMessages)
		}
	}
	if markRead && lastPart != "" {
		dp := source.User.DoublePuppet(ctx)
		if dp != nil {
			portal.saveLastRead(ctx, source, messages[len(messages)-1].Timestamp)
			err := dp.MarkRead(ctx, portal.MXID, lastPart, time.Now())
			if err != nil {
				zerolog.Ctx(ctx).Err(err).Msg("Failed to mark room as read after backfill")
			}
		}
	}
	return nil
}

func (portal *Portal) sendLegacyBackfillPollVotes(ctx context.Context, source *UserLogin, msg *BackfillMessage, dbMessages []*database.Message) {
	for _, vote := range msg.PollVotes {
		if ctx.Err() != nil {
			return
		}
		if vote == nil || vote.ID == "" {
			continue
		}
		voteIntent, ok := portal.GetIntentFor(ctx, vote.Sender, source, RemoteEventMessage)
		if !ok {
			continue
		}
		targetPart := dbMessages[0]
		if vote.TargetPart != nil {
			targetPartIdx := slices.IndexFunc(dbMessages, func(dbMsg *database.Message) bool {
				return dbMsg.PartID == *vote.TargetPart
			})
			if targetPartIdx == -1 {
				continue
			}
			targetPart = dbMessages[targetPartIdx]
		}
		if targetPart.HasFakeMXID() {
			continue
		}
		existing, err := portal.Bridge.DB.Message.GetFirstPartByID(ctx, portal.Receiver, vote.ID)
		if err != nil {
			zerolog.Ctx(ctx).Err(err).Str("vote_id", string(vote.ID)).Msg("Failed to check for existing poll vote")
			continue
		} else if existing != nil {
			continue
		}
		ts := vote.Timestamp
		if ts.IsZero() {
			ts = msg.Timestamp.Add(10 * time.Millisecond)
		}
		portal.sendConvertedMessage(ctx, source, vote.ID, voteIntent, vote.Sender.Sender, vote.toConvertedMessage(targetPart.MXID), ts, msg.StreamOrder, func(z *zerolog.Event) *zerolog.Event {
			return z.
				Str("message_id", string(vote.ID)).
				Str("target_message_id", string(msg.ID)).
				Any("sender_id", vote.Sender).
				Time("message_ts", ts)
		}, true)
	}
}
