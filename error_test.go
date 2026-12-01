// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package mautrix_test

import (
	"encoding/json/v2"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"maunium.net/go/mautrix"
)

func TestRespError_LoginErrorKind_RoundTrip(t *testing.T) {
	orig := mautrix.MForbidden.WithMessage("meow").WithLoginErrorKind(mautrix.LoginErrorKindUserAccount)
	data, err := json.Marshal(&orig)
	require.NoError(t, err)
	var raw map[string]any
	require.NoError(t, json.Unmarshal(data, &raw))
	assert.Equal(t, "user_account", raw["com.beeper.login_error_kind"])

	var parsed mautrix.RespError
	require.NoError(t, json.Unmarshal(data, &parsed))
	assert.Equal(t, mautrix.LoginErrorKindUserAccount, parsed.LoginErrorKind)
	assert.Equal(t, "M_FORBIDDEN", parsed.ErrCode)
}

func TestRespError_LoginErrorKind_OmittedWhenUnset(t *testing.T) {
	orig := mautrix.MForbidden.WithMessage("meow")
	data, err := json.Marshal(&orig)
	require.NoError(t, err)
	var raw map[string]any
	require.NoError(t, json.Unmarshal(data, &raw))
	_, ok := raw["com.beeper.login_error_kind"]
	assert.False(t, ok)

	var parsed mautrix.RespError
	require.NoError(t, json.Unmarshal(data, &parsed))
	assert.Equal(t, mautrix.LoginErrorKind(""), parsed.LoginErrorKind)
}
