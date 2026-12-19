// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package event

import (
	"maunium.net/go/mautrix/event/cmdschema"
	"maunium.net/go/mautrix/id"
)

type (
	MSC4391BotCommandInputCustom[T any] = cmdschema.InputCustom[T]
	MSC4391BotCommandInput              = cmdschema.Input
)

type MSC4391CommandInvokeContent struct {
	BotCommand  *cmdschema.Input `json:"org.matrix.msc4391.command,omitzero"`
	ButtonPress *ButtonPress     `json:"com.beeper.msc4604.button_press,omitzero"`
	RelatesTo   *RelatesTo       `json:"m.relates_to,omitzero"`
	Mentions    *Mentions        `json:"m.mentions,omitzero"`
}

func (invoke *MSC4391CommandInvokeContent) ToMessage() *MessageEventContent {
	if invoke == nil {
		return nil
	}
	return &MessageEventContent{
		MsgType:            MsgNotice,
		RelatesTo:          invoke.RelatesTo,
		Mentions:           invoke.Mentions,
		MSC4391BotCommand:  invoke.BotCommand,
		MSC4604ButtonPress: invoke.ButtonPress,
	}
}

type ButtonPress struct {
	EventID  id.EventID `json:"event_id"`
	ButtonID string     `json:"button_id"`
}

type ButtonList []*Button

// SplitIntoRows splits the button list into a slice of rows.
// If the row values are not valid, this will return a single row containing all buttons.
func (bl ButtonList) SplitIntoRows() (out [][]*Button) {
	currentRow := 1
	var lastRowEnd int
	for i, btn := range bl {
		if i == 0 {
			if btn.Row != 1 {
				return [][]*Button{bl}
			}
		} else if btn.Row == currentRow+1 {
			currentRow = btn.Row
			out = append(out, bl[lastRowEnd:i])
			lastRowEnd = i
		} else if btn.Row != currentRow {
			return [][]*Button{bl}
		}
	}
	return append(out, bl[lastRowEnd:])
}

type Button struct {
	ID          string        `json:"id"`
	Label       string        `json:"label,omitempty"`
	Icon        *ButtonIcon   `json:"icon,omitzero"`
	Style       ButtonStyle   `json:"style,omitempty"`
	Row         int           `json:"row,omitzero"`
	Action      *ButtonAction `json:"action,omitzero"`
	TargetUsers []id.UserID   `json:"target_users,omitzero"`
}

type ButtonIcon struct {
	Emoji string              `json:"emoji,omitempty"`
	URL   id.ContentURIString `json:"url,omitempty"`
	File  *EncryptedFileInfo  `json:"file,omitzero"`
	Info  *FileInfo           `json:"info,omitzero"`
}

type ButtonStyle string

const (
	ButtonStyleNeutral   ButtonStyle = ""
	ButtonStylePrimary   ButtonStyle = "primary"
	ButtonStyleSecondary ButtonStyle = "secondary"
	ButtonStyleSuccess   ButtonStyle = "success"
	ButtonStyleWarning   ButtonStyle = "warning"
	ButtonStyleDanger    ButtonStyle = "danger"
)

type ButtonActionType string

const (
	ButtonActionTypeLink    ButtonActionType = "link"
	ButtonActionTypeCopy    ButtonActionType = "copy"
	ButtonActionTypeCommand ButtonActionType = "command"
)

type ButtonAction struct {
	Type ButtonActionType `json:"type"`

	// For link actions only
	URL string `json:"url,omitempty"`

	// For copy actions only
	Text string `json:"text,omitempty"`

	// For command actions only
	Command *cmdschema.EventContent `json:",embed"`
}
