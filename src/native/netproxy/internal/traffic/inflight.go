package traffic

import (
	"crypto/rand"
	"net/http"
	"slices"
	"sync"
	"time"
)

const maxInFlightCaptures = 64

type activeCapture struct {
	id               string
	owner            *session
	gen              uint64
	startedAt        time.Time
	mu               sync.Mutex
	registered       bool
	entry            Entry
	url              string
	urlTruncated     bool
	reqMessage       CapturedMessage
	reqHeaders       http.Header
	reqContentLength int64
	reqReader        *captureReader
	resMessage       CapturedMessage
	resHeaders       http.Header
	resContentLength int64
	resHead          bool
	resSet           bool
	resBody          *bodyCapture
	rewrites         []RewriteMatch
	breakpoints      []BreakpointAudit
	ws               *webSocketCapture
}

func newActiveCapture(
	owner *session,
	startedAt time.Time,
	entry Entry,
	url string,
	urlTruncated bool,
	reqMessage CapturedMessage,
	reqHeaders http.Header,
	reqContentLength int64,
	reqReader *captureReader,
	resHead bool,
) *activeCapture {
	var gen uint64
	if owner != nil && owner.controller != nil {
		gen = owner.controller.currentGen()
	}
	return &activeCapture{
		id:               rand.Text(),
		owner:            owner,
		gen:              gen,
		startedAt:        startedAt,
		entry:            entry,
		url:              url,
		urlTruncated:     urlTruncated,
		reqMessage:       reqMessage,
		reqHeaders:       reqHeaders,
		reqContentLength: reqContentLength,
		reqReader:        reqReader,
		resMessage:       CapturedMessage{Headers: http.Header{}},
		resHead:          resHead,
	}
}

func (a *activeCapture) updateAudit(entry Entry, rewrites []RewriteMatch, breakpoints []BreakpointAudit) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entry = entry
	a.rewrites = slices.Clone(rewrites)
	a.breakpoints = slices.Clone(breakpoints)
}

func (a *activeCapture) setResponse(status int, headers http.Header, contentLength int64, body *bodyCapture) {
	msg := captureMessage(headers)
	clonedHeaders := headers.Clone()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entry.Status = status
	a.resMessage = msg
	a.resHeaders = clonedHeaders
	a.resContentLength = contentLength
	a.resBody = body
	a.resSet = true
}

func (a *activeCapture) setWebSocket(status int, headers http.Header, ws *webSocketCapture) {
	msg := captureMessage(headers)
	clonedHeaders := headers.Clone()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entry.Status = status
	a.resMessage = msg
	a.resHeaders = clonedHeaders
	a.ws = ws
	a.resSet = true
}

type inFlightMeta struct {
	entry        Entry
	responseType int
}

func (a *activeCapture) snapshotEntry(now time.Time) Entry {
	a.mu.Lock()
	entry := a.entry
	a.mu.Unlock()
	entry.ID = a.id
	entry.Streaming = true
	entry.DurationMS = max(0, now.Sub(a.startedAt).Milliseconds())
	return entry
}

func (a *activeCapture) snapshotMeta(now time.Time) inFlightMeta {
	a.mu.Lock()
	entry := a.entry
	resSet := a.resSet
	resHead := a.resHead
	resLen := a.resContentLength
	resHeaders := a.resHeaders
	resBody := a.resBody
	hasWS := a.ws != nil
	a.mu.Unlock()

	entry.ID = a.id
	entry.Streaming = true
	entry.DurationMS = max(0, now.Sub(a.startedAt).Milliseconds())

	respType := len(responseTypeNames) - 1
	if !hasWS && resSet && !resHead && sseContentType(resHeaders) {
		respType = slices.Index(responseTypeNames[:], "text")
	} else if !hasWS && resSet && !resHead && entry.Method != "HEAD" &&
		entry.Status != 204 && entry.Status != 304 && !(entry.Status >= 100 && entry.Status < 200) {
		var captured int64
		if resBody != nil {
			captured = resBody.totalBytes()
		}
		if max(max(0, resLen), captured) > 0 {
			respType = classifyResponseMediaType(resHeaders.Get("Content-Type"), "")
		}
	}
	return inFlightMeta{entry: entry, responseType: respType}
}

func (a *activeCapture) snapshotRecord(now time.Time) Record {
	return a.buildRecord(now, true, false)
}

func (a *activeCapture) finalizeOnStop(now time.Time) Record {
	return a.buildRecord(now, false, true)
}

func (a *activeCapture) buildRecord(now time.Time, streaming, interrupted bool) Record {
	a.mu.Lock()
	entry := a.entry
	url := a.url
	urlTruncated := a.urlTruncated
	reqMsg := a.reqMessage
	reqHeaders := a.reqHeaders
	reqLen := a.reqContentLength
	reqReader := a.reqReader
	resMsg := a.resMessage
	resHeaders := a.resHeaders
	resLen := a.resContentLength
	resHead := a.resHead
	resSet := a.resSet
	resBody := a.resBody
	rewrites := slices.Clone(a.rewrites)
	breakpoints := slices.Clone(a.breakpoints)
	ws := a.ws
	a.mu.Unlock()

	entry.ID = a.id
	entry.Streaming = streaming
	entry.DurationMS = max(0, now.Sub(a.startedAt).Milliseconds())

	if reqReader != nil {
		incomplete := (reqLen < 0 || interrupted) && !reqReader.eof.Load()
		reqMsg.setBody(reqReader.body.body(reqHeaders, reqLen, incomplete))
		reqMsg.setGRPC(&reqReader.body, incomplete)
	} else {
		reqMsg.setBody((&bodyCapture{}).body(reqHeaders, 0, false))
	}

	detail := &HTTPDetail{
		URL:          url,
		URLTruncated: urlTruncated,
		Request:      reqMsg,
		Response:     resMsg,
		Rewrites:     rewrites,
		Breakpoints:  breakpoints,
	}
	if ws != nil {
		detail.WebSocket = ws.snapshot()
		detail.Response.setBody((&bodyCapture{}).body(resHeaders, 0, false))
	} else if resSet && resBody != nil && !resHead {
		detail.Response.setBody(resBody.body(resHeaders, max(0, resLen), interrupted))
		detail.Response.setGRPC(resBody, interrupted)
		detail.setSSE(resBody, interrupted)
	}
	return Record{Entry: entry, HTTP: detail}
}

func (c *Controller) registerInFlight(owner *session, active *activeCapture) {
	if active == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session != owner || active.gen != c.clearGen || len(c.inFlight) >= maxInFlightCaptures {
		return
	}
	active.mu.Lock()
	already := active.registered
	active.registered = true
	active.mu.Unlock()
	if !already {
		c.inFlight = append(c.inFlight, active)
	}
}

func (c *Controller) unregisterInFlight(id string) {
	if id == "" {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.removeInFlightLocked(id)
}

func (c *Controller) removeInFlightLocked(id string) {
	for i, active := range c.inFlight {
		if active.id == id {
			c.inFlight = slices.Delete(c.inFlight, i, i+1)
			return
		}
	}
}

func (c *Controller) snapshotInFlightItems(batchID string) []*activeCapture {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session == nil || (batchID != "" && (c.batch == nil || c.batch.ID != batchID)) || len(c.inFlight) == 0 {
		return nil
	}
	return slices.Clone(c.inFlight)
}

func (c *Controller) snapshotInFlightMeta(batchID string) []inFlightMeta {
	items := c.snapshotInFlightItems(batchID)
	if len(items) == 0 {
		return nil
	}
	now := time.Now()
	metas := make([]inFlightMeta, 0, len(items))
	for i := len(items) - 1; i >= 0; i-- {
		metas = append(metas, items[i].snapshotMeta(now))
	}
	return metas
}

func (c *Controller) snapshotInFlightHosts(batchID string) []string {
	items := c.snapshotInFlightItems(batchID)
	if len(items) == 0 {
		return nil
	}
	hosts := make([]string, 0, len(items))
	for i := len(items) - 1; i >= 0; i-- {
		items[i].mu.Lock()
		host := items[i].entry.Host
		items[i].mu.Unlock()
		hosts = append(hosts, host)
	}
	return hosts
}

func (c *Controller) matchInFlightEntries(batchID, host string, types ResponseTypes, lowerQuery string, limit int) []Entry {
	items := c.snapshotInFlightItems(batchID)
	if len(items) == 0 || limit <= 0 {
		return nil
	}
	now := time.Now()
	var matched []Entry
	for i := len(items) - 1; i >= 0 && len(matched) < limit; i-- {
		item := items[i]
		meta := item.snapshotMeta(now)
		if (host != "" && historyHost(meta.entry.Host) != host) || !types.matches(meta.responseType) {
			continue
		}
		if entryMatchesQuery(meta.entry, item.url, lowerQuery) {
			matched = append(matched, meta.entry)
			continue
		}
		rec := item.snapshotRecord(now)
		ok, hint := recordMatchesQuery(rec, lowerQuery)
		if !ok {
			continue
		}
		entry := rec.Entry
		entry.MatchHint = hint
		matched = append(matched, entry)
	}
	return matched
}

func (c *Controller) snapshotInFlightRecords(batchID string) []Record {
	items := c.snapshotInFlightItems(batchID)
	if len(items) == 0 {
		return nil
	}
	now := time.Now()
	records := make([]Record, 0, len(items))
	for i := len(items) - 1; i >= 0; i-- {
		records = append(records, items[i].snapshotRecord(now))
	}
	return records
}
