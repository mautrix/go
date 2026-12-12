// Copyright (c) 2026 Tulir Asokan
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package event

import (
	"fmt"
	"html"

	"go.mau.fi/util/jsontime"
	"go.mau.fi/util/ptr"

	"maunium.net/go/mautrix/id"
)

type MSC4553Forwarded struct {
	eventType     Type
	EventID       id.EventID          `json:"event_id,omitempty"`
	RoomID        id.RoomID           `json:"room_id,omitempty"`
	RoomName      string              `json:"room_name,omitempty"`
	RoomAvatarURL id.ContentURIString `json:"room_avatar_url,omitempty"`
	Sender        id.UserID           `json:"sender,omitempty"`
	Timestamp     jsontime.UnixMilli  `json:"origin_server_ts,omitzero"`

	Content *MessageEventContent `json:"content"`
}

func (evt *Event) ToForward() *MSC4553Forwarded {
	if evt == nil {
		return nil
	}
	content := ptr.Clone(evt.Content.AsMessage())
	content.RemoveReplyFallback()
	return &MSC4553Forwarded{
		eventType: evt.Type,
		EventID:   evt.ID,
		RoomID:    evt.RoomID,
		Sender:    evt.Sender,
		Timestamp: jsontime.UMInt(evt.Timestamp),
		Content:   content,
	}
}

func (fwd *MSC4553Forwarded) GetContent() *MessageEventContent {
	if fwd != nil && fwd.Content != nil {
		return fwd.Content
	}
	return nil
}

func (fwd *MSC4553Forwarded) senderLink() string {
	return fmt.Sprintf(`<a href="%s">%s</a>`, html.EscapeString(fwd.Sender.URI().MatrixToURL()), html.EscapeString(fwd.Sender.Localpart()))
}

func (fwd *MSC4553Forwarded) fallbackHeader() (string, string) {
	header, htmlHeader := "↷ Forwarded message", "↷ Forwarded message"
	if fwd.Sender != "" {
		header = "↷ Forwarded from " + fwd.Sender.String()
		htmlHeader = "↷ Forwarded from " + fwd.senderLink()
	}
	if fwd.RoomID != "" && fwd.EventID != "" {
		link := fwd.RoomID.EventURI(fwd.EventID).MatrixToURL()
		htmlHeader += fmt.Sprintf(` - <a href="%s">view original message</a>`, html.EscapeString(link))
	}
	return header, htmlHeader
}

func (content *MessageEventContent) MinimizeForwardedFallback() {
	if content == nil || content.MSC4553Forwarded == nil || content.MsgType == "" {
		return
	}
	content.Body, content.FormattedBody = content.MSC4553Forwarded.fallbackHeader()
	content.Format = FormatHTML
	content.BeeperLinkPreviews = nil
	content.LinkPreviews = nil
	if !content.MsgType.IsText() {
		content.MsgType = MsgText
		content.URL = ""
		content.GeoURI = ""
		content.File = nil
		content.Info = nil
		content.GalleryItems = nil
		content.UnstableGalleryItems = nil
	}
}

func (fwd *MSC4553Forwarded) WrapInContent() *MessageEventContent {
	if fwd == nil {
		return nil
	}
	if fwd.Content.NewContent != nil {
		fwd.Content = fwd.Content.NewContent
	}
	fwd.Content.RelatesTo = nil
	original := fwd.Content
	wrapped := MessageEventContent{
		MsgType:            original.MsgType,
		MSC4553Forwarded:   fwd,
		Mentions:           &Mentions{},
		BeeperLinkPreviews: original.BeeperLinkPreviews,
		LinkPreviews:       original.LinkPreviews,
	}
	var text, htmlText string
	recognizedMsgtype := true
	switch original.MsgType {
	case MsgImage, MsgVideo, MsgAudio, MsgFile, MsgUnstableGallery:
		text = original.GetCaption()
		htmlText = original.GetFormattedCaption()
	case MsgText, MsgNotice:
		text = original.Body
		htmlText = original.FormattedBody
	case MsgEmote:
		wrapped.MsgType = MsgText
		actor, actorHTML := "Sender", "Sender"
		if fwd.Sender != "" {
			actor, actorHTML = fwd.Sender.String(), fwd.senderLink()
		}
		text = fmt.Sprintf("* %s %s", actor, original.Body)
		if original.FormattedBody != "" {
			htmlText = fmt.Sprintf("<em>* <strong>%s</strong> %s</em>", actorHTML, original.FormattedBody)
		}
	default:
		if fwd.eventType == EventSticker || original.MsgType == MsgLocation {
			wrapped.GeoURI = original.GeoURI
			wrapped.URL = original.URL
			wrapped.File = original.File
			wrapped.Info = original.Info
			// Don't add the header for stickers and location messages, as they can't have proper captions
			return &wrapped
		}
		recognizedMsgtype = false
		wrapped.MsgType = MsgText
		text = original.Body
	}
	if htmlText == "" {
		htmlText = TextToHTML(text)
	}

	header, htmlHeader := fwd.fallbackHeader()
	wrapped.Body = header
	wrapped.FormattedBody = htmlHeader
	wrapped.Format = FormatHTML
	if recognizedMsgtype && len(text)+len(htmlText) < 20000 {
		if text != "" || htmlText != "" {
			wrapped.Body += "\n" + text
			wrapped.FormattedBody = "<strong>" + htmlHeader + "</strong><br><blockquote>" + htmlText + "</blockquote>"
		}
		if wrapped.MsgType.IsMedia() || wrapped.MsgType == MsgUnstableGallery {
			wrapped.FileName = original.GetFileName()
			wrapped.URL = original.URL
			wrapped.File = original.File
			wrapped.Info = original.Info
			wrapped.GalleryItems = original.GalleryItems
			wrapped.UnstableGalleryItems = original.UnstableGalleryItems
		}
	} else if !wrapped.MsgType.IsText() {
		wrapped.MsgType = MsgText
	}
	return &wrapped
}
