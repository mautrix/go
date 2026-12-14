// Copyright (c) 2026 Nick Mills-Barrett
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package mediaproxy

import (
	"bytes"
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mau.fi/util/random"

	"maunium.net/go/mautrix/crypto/attachment"
)

func TestGetMediaResponseData_WithEncryption_ContentLength(t *testing.T) {
	ptSegLen := attachment.FLOEParams.PtSegLen()
	sizes := []int{1, 100, ptSegLen - 1, ptSegLen, ptSegLen + 1, 2 * ptSegLen, 3*ptSegLen + 17}
	for _, size := range sizes {
		t.Run(fmt.Sprintf("FLOE/%d", size), func(t *testing.T) {
			data := random.Bytes(size)
			crypto := attachment.NewFLOEFile().ToStandard()
			resp := GetMediaResponseRawData(data).WithEncryption(crypto).(*GetMediaResponseData)

			var buf bytes.Buffer
			n, err := resp.WriteTo(&buf)
			require.NoError(t, err)
			require.NoError(t, resp.Reader.Close())
			assert.Equal(t, n, resp.GetContentLength())

			decrypted, err := crypto.ToFLOE().DecryptInPlace(buf.Bytes())
			require.NoError(t, err)
			assert.Equal(t, data, decrypted)
		})
		t.Run(fmt.Sprintf("AES256CTR/%d", size), func(t *testing.T) {
			resp := GetMediaResponseRawData(random.Bytes(size)).WithEncryption(attachment.NewEncryptedFile()).(*GetMediaResponseData)
			n, err := resp.WriteTo(io.Discard)
			require.NoError(t, err)
			assert.Equal(t, n, resp.GetContentLength())
		})
	}
}

func TestGetMediaResponseData_WithEncryption_UnknownLength(t *testing.T) {
	resp := &GetMediaResponseData{Reader: io.NopCloser(bytes.NewReader([]byte("hello")))}
	assert.Zero(t, resp.WithEncryption(attachment.NewFLOEFile().ToStandard()).(*GetMediaResponseData).GetContentLength())
}
