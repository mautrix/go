package event

import (
	"fmt"
	"html"

	"maunium.net/go/mautrix/id"
)

type MSC4553Forwarded struct {
	EventID        id.EventID          `json:"event_id,omitempty"`
	RoomID         id.RoomID           `json:"room_id,omitempty"`
	RoomName       string              `json:"room_name,omitempty"`
	RoomAvatarURL  id.ContentURIString `json:"room_avatar_url,omitempty"`
	Sender         id.UserID           `json:"sender,omitempty"`
	OriginServerTS int64               `json:"origin_server_ts,omitzero"`

	Content *MessageEventContent `json:"content,omitzero"`
}

func (content *MessageEventContent) AddForwardedFallback() {
	if content.NewContent != nil && content.NewContent != content {
		content.NewContent.AddForwardedFallback()
	}
	fwd := content.MSC4553Forwarded
	if fwd == nil || fwd.Content != nil {
		return
	}
	original := *content
	original.RelatesTo = nil
	original.NewContent = nil
	original.MSC4553Forwarded = nil
	original.BeeperPerMessageProfile = nil
	fwd.Content = &original
	if content.Mentions == nil {
		content.Mentions = &Mentions{}
	}

	var text, htmlText string
	switch content.MsgType {
	case MsgText, MsgNotice, MsgEmote:
		text = original.Body
	case MsgImage, MsgVideo, MsgAudio, MsgFile:
		text = original.GetCaption()
		content.FileName = original.GetFileName()
	default:
		return
	}
	if text != "" {
		htmlText = original.GetFormattedCaption()
		if htmlText == "" {
			htmlText = TextToHTML(text)
		}
	}

	var senderLink string
	if fwd.Sender != "" {
		senderLink = fmt.Sprintf(`<a href="%s">%s</a>`, html.EscapeString(fwd.Sender.URI().MatrixToURL()), html.EscapeString(fwd.Sender.String()))
	}
	if content.MsgType == MsgEmote && text != "" {
		content.MsgType = MsgText
		actor, actorHTML := "Sender", "Sender"
		if fwd.Sender != "" {
			actor, actorHTML = fwd.Sender.String(), senderLink
		}
		text = actor + " " + text
		htmlText = fmt.Sprintf("<em><strong>%s</strong> %s</em>", actorHTML, htmlText)
	}

	header, htmlHeader := "Forwarded message", "Forwarded message"
	if fwd.Sender != "" {
		header = "Forwarded from " + fwd.Sender.String()
		htmlHeader = "Forwarded from " + senderLink
	}
	if fwd.RoomID != "" && fwd.EventID != "" {
		link := fwd.RoomID.EventURI(fwd.EventID).MatrixToURL()
		header += " - view original message: " + link
		htmlHeader += fmt.Sprintf(` - <a href="%s">view original message</a>`, html.EscapeString(link))
	}
	content.Body = header
	content.Format = FormatHTML
	content.FormattedBody = "<strong>" + htmlHeader + "</strong>"
	if text != "" {
		content.Body += "\n" + text
		content.FormattedBody += "<br><blockquote>" + htmlText + "</blockquote>"
	}
}
