// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package extev

import (
	"slices"
)

type TextContainer struct {
	Text []Text `json:"m.text"`
}

func (c *TextContainer) Equals(description *TextContainer) bool {
	if c == nil || description == nil {
		return c == description
	}
	return slices.Equal(c.Text, description.Text)
}

func MakeText(text string) *TextContainer {
	return &TextContainer{
		Text: []Text{{
			Body:     text,
			MimeType: "text/plain",
		}},
	}
}

func MakeFormattedText(plaintext, html string) *TextContainer {
	return &TextContainer{
		Text: []Text{{
			Body:     plaintext,
			MimeType: "text/plain",
		}, {
			Body:     html,
			MimeType: "text/html",
		}},
	}
}

// Text represents the contents of an m.text field.
type Text struct {
	MimeType string `json:"mimetype,omitempty"`
	Body     string `json:"body"`
}
