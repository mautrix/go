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

func (fwd *MSC4553Forwarded) senderLink() string {
	return fmt.Sprintf(`<a href="%s">%s</a>`, html.EscapeString(fwd.Sender.URI().MatrixToURL()), html.EscapeString(fwd.Sender.String()))
}

func (fwd *MSC4553Forwarded) fallbackHeader() (string, string) {
	header, htmlHeader := "Forwarded message", "Forwarded message"
	if fwd.Sender != "" {
		header = "Forwarded from " + fwd.Sender.String()
		htmlHeader = "Forwarded from " + fwd.senderLink()
	}
	if fwd.RoomID != "" && fwd.EventID != "" {
		link := fwd.RoomID.EventURI(fwd.EventID).MatrixToURL()
		header += " - view original message: " + link
		htmlHeader += fmt.Sprintf(` - <a href="%s">view original message</a>`, html.EscapeString(link))
	}
	return header, htmlHeader
}

func (content *MessageEventContent) AddForwardedFallback() {
	content.addForwardedFallback(false)
}

func (content *MessageEventContent) AddMinimalForwardedFallback() {
	content.addForwardedFallback(true)
}

func (content *MessageEventContent) addForwardedFallback(minimal bool) {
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
	if minimal {
		text = ""
		content.BeeperLinkPreviews = nil
		content.BridgedEmojis = nil
		content.ImageSourcePacks = nil
	} else if text != "" {
		htmlText = original.GetFormattedCaption()
	}
	if content.MsgType == MsgEmote {
		content.MsgType = MsgText
		if text != "" {
			actor, actorHTML := "Sender", "Sender"
			if fwd.Sender != "" {
				actor, actorHTML = fwd.Sender.String(), fwd.senderLink()
			}
			text = actor + " " + text
			if htmlText != "" {
				htmlText = fmt.Sprintf("<em><strong>%s</strong> %s</em>", actorHTML, htmlText)
			}
		}
	}

	header, htmlHeader := fwd.fallbackHeader()
	content.Body = header
	if text != "" {
		content.Body += "\n" + text
	}
	if htmlText != "" {
		content.Format = FormatHTML
		content.FormattedBody = "<strong>" + htmlHeader + "</strong><br><blockquote>" + htmlText + "</blockquote>"
	} else {
		content.Format = ""
		content.FormattedBody = ""
	}
}
