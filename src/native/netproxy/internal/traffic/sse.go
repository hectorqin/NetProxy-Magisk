package traffic

import (
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	sseEventLimit     = 64
	sseEventDataLimit = 4096
	sseLineLimit      = 8192
)

type SSEDetail struct {
	Events       []SSEEvent `json:"events"`
	CommentCount int        `json:"comment_count,omitzero"`
	Truncated    bool       `json:"truncated,omitzero"`
}

type SSEEvent struct {
	Index     int    `json:"index"`
	Event     string `json:"event,omitempty"`
	ID        string `json:"id,omitempty"`
	Data      string `json:"data,omitempty"`
	Retry     *int64 `json:"retry,omitempty"`
	Size      int    `json:"size"`
	OffsetMS  *int64 `json:"offset_ms,omitempty"`
	Truncated bool   `json:"truncated,omitzero"`
}

func sseContentType(headers http.Header) bool {
	kind, _, _ := mime.ParseMediaType(headers.Get("Content-Type"))
	return strings.EqualFold(kind, "text/event-stream")
}

type sseCapture struct {
	startedAt    time.Time
	encoding     string
	detail       SSEDetail
	checkedBOM   bool
	lastCR       bool
	line         []byte
	lineOverflow bool
	nextIndex    int
	curEvent     string
	curID        string
	curData      []byte
	curRetry     *int64
	curSize      int
	curTruncated bool
	hasData      bool
	hasFields    bool
}

func newSSECapture(headers http.Header, startedAt time.Time) *sseCapture {
	if !sseContentType(headers) {
		return nil
	}
	if startedAt.IsZero() {
		startedAt = time.Now()
	}
	encoding := strings.ToLower(strings.TrimSpace(headers.Get("Content-Encoding")))
	return &sseCapture{startedAt: startedAt, encoding: encoding, detail: SSEDetail{Events: []SSEEvent{}}}
}

func (c *sseCapture) compressed() bool {
	return c.encoding != "" && c.encoding != "identity"
}

func (c *sseCapture) offer(p []byte) {
	if c.compressed() || len(p) == 0 {
		return
	}
	c.feedBytes(p, max(0, time.Since(c.startedAt).Milliseconds()), true)
}

func (c *sseCapture) feedBytes(p []byte, offsetMS int64, hasOffset bool) {
	for _, b := range p {
		if c.lastCR {
			c.lastCR = false
			if b == '\n' {
				continue
			}
		}
		if b == '\r' || b == '\n' {
			if b == '\r' {
				c.lastCR = true
			}
			c.consumeLine(offsetMS, hasOffset)
			continue
		}
		if len(c.line) < sseLineLimit {
			c.line = append(c.line, b)
		} else {
			c.lineOverflow = true
		}
	}
}

func (c *sseCapture) consumeLine(offsetMS int64, hasOffset bool) {
	raw := c.line
	overflow := c.lineOverflow
	c.line = c.line[:0]
	c.lineOverflow = false
	if !c.checkedBOM {
		c.checkedBOM = true
		if len(raw) >= 3 && raw[0] == 0xef && raw[1] == 0xbb && raw[2] == 0xbf {
			raw = raw[3:]
		}
	}
	if len(raw) == 0 && !overflow {
		c.dispatch(offsetMS, hasOffset)
		return
	}
	if len(raw) > 0 && raw[0] == ':' {
		c.detail.CommentCount++
		return
	}
	line := string(raw)
	field, value, hasColon := strings.Cut(line, ":")
	if hasColon && strings.HasPrefix(value, " ") {
		value = value[1:]
	}
	switch field {
	case "event":
		c.curEvent = strings.Clone(validPrefix(value, 128))
		c.curTruncated = c.curTruncated || overflow || len(value) > 128
		c.hasFields = true
	case "id":
		if !strings.ContainsRune(value, '\x00') {
			c.curID = strings.Clone(validPrefix(value, 256))
			c.curTruncated = c.curTruncated || overflow || len(value) > 256
			c.hasFields = true
		}
	case "retry":
		if !overflow && value != "" && strings.IndexFunc(value, func(r rune) bool { return r < '0' || r > '9' }) < 0 {
			if retry, err := strconv.ParseInt(value, 10, 64); err == nil && retry >= 0 {
				c.curRetry = &retry
				c.hasFields = true
			}
		}
	case "data":
		if c.hasData {
			c.curSize++
			if len(c.curData) < sseEventDataLimit {
				c.curData = append(c.curData, '\n')
			} else {
				c.curTruncated = true
			}
		}
		c.curSize += len(value)
		n := min(len(value), sseEventDataLimit-len(c.curData))
		if n > 0 {
			c.curData = append(c.curData, value[:n]...)
		}
		if overflow || n < len(value) {
			c.curTruncated = true
		}
		c.hasData = true
		c.hasFields = true
	}
}

func (c *sseCapture) dispatch(offsetMS int64, hasOffset bool) {
	if !c.hasFields {
		return
	}
	// 按 WHATWG Server-Sent Events 规范，缺少 data 字段的块（如纯 id/retry 控制帧）在空行时不派发事件。
	if !c.hasData {
		c.resetCurrent()
		return
	}
	c.nextIndex++
	if len(c.detail.Events) >= sseEventLimit {
		c.detail.Truncated = true
	} else {
		eventName := c.curEvent
		if eventName == "" {
			eventName = "message"
		}
		dataBytes := c.curData
		if c.curTruncated {
			for i := len(dataBytes) - 1; i >= max(0, len(dataBytes)-utf8.UTFMax); i-- {
				if utf8.RuneStart(dataBytes[i]) {
					if !utf8.FullRune(dataBytes[i:]) {
						dataBytes = dataBytes[:i]
					}
					break
				}
			}
		}
		var retryCopy *int64
		if c.curRetry != nil {
			v := *c.curRetry
			retryCopy = &v
		}
		var offsetCopy *int64
		if hasOffset {
			v := offsetMS
			offsetCopy = &v
		}
		c.detail.Events = append(c.detail.Events, SSEEvent{
			Index:     c.nextIndex,
			Event:     eventName,
			ID:        c.curID,
			Data:      strings.ToValidUTF8(string(dataBytes), "?"),
			Retry:     retryCopy,
			Size:      c.curSize,
			OffsetMS:  offsetCopy,
			Truncated: c.curTruncated,
		})
	}
	c.resetCurrent()
}

func (c *sseCapture) resetCurrent() {
	c.curEvent = ""
	c.curID = ""
	c.curData = c.curData[:0]
	c.curRetry = nil
	c.curSize = 0
	c.curTruncated = false
	c.hasData = false
	c.hasFields = false
}

func (c *sseCapture) snapshot(rawCompressed []byte, rawTruncated, streamIncomplete bool) *SSEDetail {
	if c.compressed() {
		parsed := &sseCapture{startedAt: c.startedAt, detail: SSEDetail{Events: []SSEEvent{}}}
		if preview, ok := decodedBody(rawCompressed, c.encoding, true); ok {
			parsed.feedBytes(preview, 0, false)
			if len(parsed.line) > 0 || parsed.hasFields || rawTruncated || streamIncomplete || len(preview) > captureBodyLimit {
				parsed.detail.Truncated = true
			}
		} else if len(rawCompressed) > 0 {
			parsed.detail.Truncated = true
		}
		return &parsed.detail
	}
	out := SSEDetail{
		Events:       make([]SSEEvent, len(c.detail.Events)),
		CommentCount: c.detail.CommentCount,
		Truncated:    c.detail.Truncated || streamIncomplete || len(c.line) > 0 || c.hasFields,
	}
	copy(out.Events, c.detail.Events)
	return &out
}

func sseDetailSize(detail *SSEDetail) int {
	if detail == nil {
		return 0
	}
	size := 64
	for _, ev := range detail.Events {
		size += 96 + len(ev.Event) + len(ev.ID) + len(ev.Data)
	}
	return size
}
