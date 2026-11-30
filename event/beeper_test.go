// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package event_test

import (
	"encoding/json/v2"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"maunium.net/go/mautrix/event"
)

func TestLinkPreviewUnrecognized(t *testing.T) {
	input := `{
		"og:title": "Example",
		"og:description": "An example page",
		"og:image:width": 1200,
		"og:video:type": "video/mp4",
		"og:locale": "en_GB"
	}`
	var preview event.LinkPreview
	require.NoError(t, json.Unmarshal([]byte(input), &preview))
	assert.Equal(t, "Example", preview.Title)
	assert.Equal(t, event.IntOrString(1200), preview.ImageWidth)
	assert.Equal(t, "video/mp4", preview.Unrecognized["og:video:type"])
	assert.Equal(t, "en_GB", preview.Unrecognized["og:locale"])
	assert.NotContains(t, preview.Unrecognized, "og:title")

	roundTripped, err := json.Marshal(preview)
	require.NoError(t, err)
	assert.JSONEq(t, input, string(roundTripped))
}
