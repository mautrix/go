// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package event_test

import (
	"encoding/json/v2"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"maunium.net/go/mautrix/event"
	"maunium.net/go/mautrix/id"
)

const (
	forwardHeader     = "↷ Forwarded from @tulir:maunium.net"
	senderLink        = `<a href="https://matrix.to/#/@tulir:maunium.net">tulir</a>`
	forwardHTMLHeader = `↷ Forwarded from ` + senderLink + ` - <a href="https://matrix.to/#/%21room/$event">view original message</a>`
)

func parseForwardEvent(t *testing.T, typ event.Type, content string) *event.Event {
	t.Helper()
	evt := &event.Event{
		Type:      typ,
		ID:        "$event",
		RoomID:    "!room",
		Sender:    "@tulir:maunium.net",
		Timestamp: 1797079860118,
	}
	require.NoError(t, json.Unmarshal([]byte(content), &evt.Content))
	require.NoError(t, evt.Content.ParseRaw(typ))
	return evt
}

func TestEvent_ToForward_Nil(t *testing.T) {
	var evt *event.Event
	fwd := evt.ToForward()
	require.Nil(t, fwd)
	assert.Nil(t, fwd.WrapInContent())
}

func TestEvent_ToForward(t *testing.T) {
	evt := parseForwardEvent(t, event.EventMessage, `{
		"msgtype":"m.text",
		"body":"> <@cat:example.com> hi\n\nmeow",
		"format":"org.matrix.custom.html",
		"formatted_body":"<mx-reply>hi</mx-reply><b>meow</b>",
		"m.relates_to":{"m.in_reply_to":{"event_id":"$cat"}}
	}`)
	fwd := evt.ToForward()
	assert.Equal(t, evt.ID, fwd.EventID)
	assert.Equal(t, evt.RoomID, fwd.RoomID)
	assert.Equal(t, evt.Sender, fwd.Sender)
	assert.Equal(t, evt.Timestamp, fwd.Timestamp.UnixMilli())
	wrapped := fwd.WrapInContent()
	assert.Same(t, fwd, wrapped.MSC4553Forwarded)
	assert.Nil(t, fwd.Content.RelatesTo)
	assert.Equal(t, "meow", fwd.Content.Body)
	assert.Equal(t, "<b>meow</b>", fwd.Content.FormattedBody)
	original := evt.Content.AsMessage()
	assert.Equal(t, "> <@cat:example.com> hi\n\nmeow", original.Body)
	assert.Equal(t, "<mx-reply>hi</mx-reply><b>meow</b>", original.FormattedBody)
	assert.Equal(t, id.EventID("$cat"), original.RelatesTo.GetReplyTo())
}

func TestMSC4553Forwarded_WrapInContent(t *testing.T) {
	for _, tc := range []struct {
		name, content, text, html string
	}{
		{"Text", `{"msgtype":"m.text","body":"meow"}`, "meow", "meow"},
		{"Emote", `{"msgtype":"m.emote","body":"meows"}`, "* @tulir:maunium.net meows", "* @tulir:maunium.net meows"},
		{"Edit", `{"msgtype":"m.text","body":"* meow","m.new_content":{"msgtype":"m.text","body":"meow"}}`, "meow", "meow"},
		{"Unknown", `{"msgtype":"org.example.cat","body":"<cat>"}`, "<cat>", "&lt;cat&gt;"},
		{
			"FormattedEmote",
			`{"msgtype":"m.emote","body":"meows","format":"org.matrix.custom.html","formatted_body":"<b>meows</b>"}`,
			"* @tulir:maunium.net meows",
			"<em>* <strong>" + senderLink + "</strong> <b>meows</b></em>",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fwd := parseForwardEvent(t, event.EventMessage, tc.content).ToForward()
			wrapped := fwd.WrapInContent()
			assert.Equal(t, event.MsgText, wrapped.MsgType)
			assert.Equal(t, forwardHeader+"\n"+tc.text, wrapped.Body)
			assert.Equal(t, event.FormatHTML, wrapped.Format)
			assert.Equal(t, "<strong>"+forwardHTMLHeader+"</strong><br><blockquote>"+tc.html+"</blockquote>", wrapped.FormattedBody)
			wrapped.MinimizeForwardedFallback()
			assert.Equal(t, forwardHeader, wrapped.Body)
			assert.Equal(t, forwardHTMLHeader, wrapped.FormattedBody)
			assert.Same(t, fwd, wrapped.MSC4553Forwarded)
		})
	}
}

func TestMSC4553Forwarded_MentionsAndPreviews(t *testing.T) {
	fwd := parseForwardEvent(t, event.EventMessage, `{
		"msgtype":"m.text",
		"body":"tulir[⭐️] https://example.com",
		"format":"org.matrix.custom.html",
		"formatted_body":"<a href=\"https://matrix.to/#/%40tulir%3Astarstruck.systems\">tulir[⭐️]</a> https://example.com",
		"m.mentions":{"user_ids":["@tulir:starstruck.systems"]},
		"com.beeper.linkpreviews":[{"matched_url":"https://example.com","og:title":"Example Domain"}]
	}`).ToForward()
	wrapped := fwd.WrapInContent()
	assert.Equal(t, &event.Mentions{}, wrapped.Mentions)
	assert.Equal(t, []id.UserID{"@tulir:starstruck.systems"}, fwd.Content.Mentions.UserIDs)
	assert.Len(t, wrapped.BeeperLinkPreviews, 1)
	assert.Equal(t, fwd.Content.BeeperLinkPreviews, wrapped.BeeperLinkPreviews)
	assert.Equal(t, forwardHeader+"\n"+fwd.Content.Body, wrapped.Body)
	assert.Equal(t, "<strong>"+forwardHTMLHeader+"</strong><br><blockquote>"+fwd.Content.FormattedBody+"</blockquote>", wrapped.FormattedBody)
}

func TestMSC4553Forwarded_Image(t *testing.T) {
	fwd := parseForwardEvent(t, event.EventMessage, `{
		"msgtype":"m.image",
		"body":"5745156166864754.webp",
		"filename":"5745156166864754.webp",
		"info":{"h":374,"w":498,"size":537180,"mimetype":"image/webp","is_animated":true},
		"url":"mxc://klipy.mau.dev/4e7bea9f7a3371424e6c16ebc93252fe1405E5U5v7w0EdZbz4hnNiln"
	}`).ToForward()
	wrapped := fwd.WrapInContent()
	assert.Equal(t, event.MsgImage, wrapped.MsgType)
	assert.Equal(t, forwardHeader, wrapped.Body)
	assert.Equal(t, forwardHTMLHeader, wrapped.FormattedBody)
	assert.Equal(t, fwd.Content.URL, wrapped.URL)
	assert.Equal(t, fwd.Content.Info, wrapped.Info)
	assert.Equal(t, id.ContentURIString("mxc://klipy.mau.dev/4e7bea9f7a3371424e6c16ebc93252fe1405E5U5v7w0EdZbz4hnNiln"), fwd.Content.URL)
}

func TestMSC4553Forwarded_EncryptedImageWithCaption(t *testing.T) {
	fwd := parseForwardEvent(t, event.EventMessage, `{
		"msgtype":"m.image",
		"body":"meow 2",
		"filename":"cat.jpeg",
		"file":{
			"hashes":{"sha256":"B0As5fGf8CUYsHdHLrzlTvg0YuZexZpKCpxkmqdXh8I"},
			"iv":"rw6cH8sZQTUAAAAAAAAAAA",
			"key":{"alg":"A256CTR","ext":true,"k":"v0lzRgPC7HJk-gOY46PK_QQMlj9hnSfb_ROH6Nfc1fI","key_ops":["encrypt","decrypt"],"kty":"oct"},
			"url":"mxc://maunium.net/vWOrvDtGaNlEakAERupvUgOe",
			"v":"v2"
		},
		"info":{"h":640,"w":479,"mimetype":"image/jpeg","size":27253,"xyz.amorgan.blurhash": "LFEVH69aM{s.~pIoRjj]V?j@a#WC"}
	}`).ToForward()
	wrapped := fwd.WrapInContent()
	assert.Equal(t, event.MsgImage, wrapped.MsgType)
	assert.Equal(t, "cat.jpeg", wrapped.FileName)
	assert.Equal(t, forwardHeader+"\nmeow 2", wrapped.Body)
	assert.Equal(t, "<strong>"+forwardHTMLHeader+"</strong><br><blockquote>meow 2</blockquote>", wrapped.FormattedBody)
	require.NotNil(t, wrapped.File)
	require.NotNil(t, wrapped.Info)
	assert.Equal(t, fwd.Content.File, wrapped.File)
	assert.Equal(t, fwd.Content.Info, wrapped.Info)
	wrapped.MinimizeForwardedFallback()
	assert.Equal(t, event.MsgText, wrapped.MsgType)
	assert.Equal(t, forwardHeader, wrapped.Body)
	assert.Equal(t, forwardHTMLHeader, wrapped.FormattedBody)
	assert.Nil(t, wrapped.File)
	assert.Nil(t, wrapped.Info)
	assert.NotNil(t, fwd.Content.File)
	assert.NotNil(t, fwd.Content.Info)
}

func TestMSC4553Forwarded_Sticker(t *testing.T) {
	fwd := parseForwardEvent(t, event.EventSticker, `{
		"body":"mautrix_headpat",
		"url":"mxc://maunium.net/vedMktLcoLibQzskbATZzjQd",
		"info":{"h":250,"w":250,"mimetype":"image/webp","size":59640}
	}`).ToForward()
	wrapped := fwd.WrapInContent()
	wrapped.MinimizeForwardedFallback()
	assert.Empty(t, wrapped.MsgType)
	assert.Empty(t, wrapped.Body)
	assert.Empty(t, wrapped.FormattedBody)
	assert.Equal(t, fwd.Content.URL, wrapped.URL)
	assert.Equal(t, fwd.Content.Info, wrapped.Info)
	assert.Equal(t, "mautrix_headpat", fwd.Content.Body)
}

func TestMSC4553Forwarded_Location(t *testing.T) {
	fwd := parseForwardEvent(t, event.EventMessage, `{
		"msgtype":"m.location","body":"Location","geo_uri":"geo:60.16747175138932,24.947592615972106"
	}`).ToForward()
	wrapped := fwd.WrapInContent()
	assert.Equal(t, event.MsgLocation, wrapped.MsgType)
	assert.Empty(t, wrapped.Body)
	assert.Empty(t, wrapped.FormattedBody)
	assert.Equal(t, fwd.Content.GeoURI, wrapped.GeoURI)
	wrapped.MinimizeForwardedFallback()
	assert.Equal(t, event.MsgText, wrapped.MsgType)
	assert.Empty(t, wrapped.GeoURI)
	assert.Equal(t, forwardHeader, wrapped.Body)
	assert.Equal(t, "geo:60.16747175138932,24.947592615972106", fwd.Content.GeoURI)
}

func TestMSC4553Forwarded_FallbackLimit(t *testing.T) {
	body := strings.Repeat("meow ", 2000)
	for _, tc := range []struct {
		name, text, html string
		include          bool
	}{
		{"BelowLimit", body, body[:9999], true},
		{"AtLimit", body, body, false},
		{"OverLimit", strings.Repeat("meow ", 5000), "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := &event.MessageEventContent{MsgType: event.MsgText, Body: tc.text}
			if tc.html != "" {
				content.Format = event.FormatHTML
				content.FormattedBody = tc.html
			}
			fwd := &event.MSC4553Forwarded{Content: content}
			wrapped := fwd.WrapInContent()
			if tc.include {
				assert.Equal(t, "↷ Forwarded message\n"+tc.text, wrapped.Body)
				assert.Equal(t, "<strong>↷ Forwarded message</strong><br><blockquote>"+tc.html+"</blockquote>", wrapped.FormattedBody)
			} else {
				assert.Equal(t, "↷ Forwarded message", wrapped.Body)
				assert.Equal(t, "↷ Forwarded message", wrapped.FormattedBody)
			}
			assert.Equal(t, tc.text, wrapped.MSC4553Forwarded.Content.Body)
			assert.Equal(t, tc.html, wrapped.MSC4553Forwarded.Content.FormattedBody)
		})
	}
}
