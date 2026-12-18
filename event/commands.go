// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package event

import (
	"maunium.net/go/mautrix/event/cmdschema"
)

type (
	MSC4391BotCommandInputCustom[T any] = cmdschema.InputCustom[T]
	MSC4391BotCommandInput              = cmdschema.Input
)

type MSC4391CommandInvokeContent struct {
	BotCommand *cmdschema.Input `json:"org.matrix.msc4391.command,omitzero"`
	RelatesTo  *RelatesTo       `json:"m.relates_to,omitzero"`
	Mentions   *Mentions        `json:"m.mentions,omitzero"`
}
