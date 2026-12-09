package traffic

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Fanju6/NetProxy-Magisk/src/native/netproxy/internal/paths"
)

func TestProtobufDeepDecodingPlainHTTPAndGRPCWeb(t *testing.T) {
	// 构造包含负数 varint、float32、多行 UTF-8、深度嵌套与 packed repeated varint 的 Protobuf 消息。
	var nested []byte
	neg42 := int64(-42)
	nested = appendProtoVarintField(nested, 1, uint64(neg42))
	nested = appendProtoFixed32Field(nested, 2, math.Float32bits(3.5))
	nested = appendProtoBytesField(nested, 3, []byte("line1\nline2"))
	// packed repeated: [1, 2, 300] (首字节 0x01 的 field=0，不会误判为嵌套消息)
	var packed []byte
	packed = binary.AppendUvarint(packed, 1)
	packed = binary.AppendUvarint(packed, 2)
	packed = binary.AppendUvarint(packed, 300)
	nested = appendProtoBytesField(nested, 4, packed)

	root := nested
	for range 4 {
		root = appendProtoBytesField(nil, 1, root)
	}

	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	if _, err := zw.Write(root); err != nil || zw.Close() != nil {
		t.Fatal("failed to gzip protobuf")
	}

	var capBody bodyCapture
	headers := http.Header{
		"Content-Type":     {"application/x-protobuf"},
		"Content-Encoding": {"gzip"},
	}
	capBody.initMedia(headers, nil)
	_, _ = capBody.Write(gz.Bytes())
	msg := captureMessage(headers)
	msg.setGRPC(&capBody, false)
	if msg.GRPC == nil || msg.GRPC.Protocol != "protobuf" || len(msg.GRPC.Messages) != 1 || !msg.GRPC.Messages[0].Compressed || msg.GRPC.Messages[0].Truncated {
		t.Fatalf("unexpected plain protobuf decode: %+v", msg.GRPC)
	}
	leaf := msg.GRPC.Messages[0].Fields
	for range 4 {
		if len(leaf) != 1 || len(leaf[0].Fields) == 0 {
			t.Fatalf("expected 5 levels of nesting, stopped at: %+v", leaf)
		}
		leaf = leaf[0].Fields
	}
	if len(leaf) != 4 ||
		!strings.Contains(leaf[0].Value, "(-42)") ||
		!strings.Contains(leaf[1].Value, "f32=3.5") ||
		leaf[2].Value != "line1\nline2" ||
		leaf[3].Value != "packed [1, 2, 300]" {
		t.Fatalf("unexpected decoded leaf fields: %+v", leaf)
	}

	// 验证 gRPC-Web-Text Base64 分段帧与 0x80 内联尾帧解析。
	var dataFrame bytes.Buffer
	dataFrame.WriteByte(0)
	_ = binary.Write(&dataFrame, binary.BigEndian, uint32(len(nested)))
	dataFrame.Write(nested)

	trailerPayload := []byte("grpc-status: 7\r\ngrpc-message: permission%20denied\r\n")
	var trailerFrame bytes.Buffer
	trailerFrame.WriteByte(0x80)
	_ = binary.Write(&trailerFrame, binary.BigEndian, uint32(len(trailerPayload)))
	trailerFrame.Write(trailerPayload)

	webText := base64.StdEncoding.EncodeToString(dataFrame.Bytes()) + "\r\n" +
		base64.StdEncoding.EncodeToString(trailerFrame.Bytes())

	var webCap bodyCapture
	webHeaders := http.Header{"Content-Type": {"application/grpc-web-text+proto"}}
	webCap.initMedia(webHeaders, nil)
	for i := 0; i < len(webText); i += 5 {
		_, _ = webCap.Write([]byte(webText[i:min(i+5, len(webText))]))
	}
	webMsg := captureMessage(webHeaders)
	webMsg.setGRPC(&webCap, false)
	if webMsg.GRPC == nil || webMsg.GRPC.Protocol != "grpc-web" || webMsg.GRPC.Status != "7" ||
		webMsg.GRPC.Message != "permission denied" || len(webMsg.GRPC.Messages) != 1 || webMsg.GRPC.Truncated {
		t.Fatalf("unexpected grpc-web-text decode: %+v", webMsg.GRPC)
	}
}

func TestWebSocketBinaryProtobufAndHexPreview(t *testing.T) {
	var protoPayload []byte
	protoPayload = appendProtoVarintField(protoPayload, 1, 99)
	protoPayload = appendProtoBytesField(protoPayload, 2, []byte("ws-proto"))

	var wire bytes.Buffer
	// 帧 1: 二进制 Protobuf 消息 (FIN + opcode 2)
	wire.Write([]byte{0x82, byte(len(protoPayload))})
	wire.Write(protoPayload)
	// 帧 2: 非 Protobuf 原始二进制消息 (FIN + opcode 2, tag=0 非法字段号)
	rawBin := []byte{0x00, 0xde, 0xad, 0xbe, 0xef}
	wire.Write([]byte{0x82, byte(len(rawBin))})
	wire.Write(rawBin)

	capture := &webSocketCapture{}
	capture.relay(io.Discard, &wire, "receive")
	msgs := capture.detail.Messages
	if len(msgs) != 2 {
		t.Fatalf("expected 2 binary ws messages, got %+v", msgs)
	}
	if len(msgs[0].Fields) != 2 || msgs[0].Fields[0].Value != "99" || msgs[0].Fields[1].Value != "ws-proto" {
		t.Fatalf("expected protobuf fields on binary ws message: %+v", msgs[0])
	}
	if len(msgs[1].Fields) != 0 || msgs[1].Preview != "00 de ad be ef" {
		t.Fatalf("expected hex preview on raw binary ws message: %+v", msgs[1])
	}
}

func TestSSEParserAndLiveInFlightStreamVisibility(t *testing.T) {
	c := New(paths.New(t.TempDir()))
	s := &session{ctx: t.Context(), controller: c, scriptSlots: make(chan struct{}, 1)}
	c.session = s
	batch := &savedBatch{Batch: Batch{ID: "BBBBBBBBBBBBBBBBBBBBBBBBBB", StartedAt: time.Now().UTC(), Running: true}}
	c.batch = batch
	c.history.start(batch)
	c.writer = c.history.writer(batch)
	defer func() {
		c.mu.Lock()
		c.finishBatchLocked()
		c.mu.Unlock()
	}()

	chunkSent := make(chan struct{})
	releaseStream := make(chan struct{})
	pr, pw := io.Pipe()

	go func() {
		_, _ = io.WriteString(pw, ": keepalive\r\nevent: delta\r\nid: evt-1\r\nretry: 1500\r\ndata: {\"token\":\"hello\"}\r\n\r\n")
		close(chunkSent)
		<-releaseStream
		_, _ = io.WriteString(pw, "data: lineA\ndata: lineB\n\n")
		_ = pw.Close()
	}()

	req := httptest.NewRequest(http.MethodGet, "https://stream.example.test/v1/chat", nil)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.proxyHTTP(rec, req, time.Now(), breakpointTransport(func(*http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode:    http.StatusOK,
				Header:        http.Header{"Content-Type": {"text/event-stream; charset=utf-8"}},
				Body:          pr,
				ContentLength: -1,
			}, nil
		}), flow{Outbound: "Proxy"}, 1, nil)
	}()

	<-chunkSent
	deadline := time.Now().Add(2 * time.Second)
	var liveID string
	for time.Now().Before(deadline) {
		page, ok := c.HistoryPage(PageRequest{Query: "hello", Limit: 20})
		if ok && len(page.Entries) == 1 && page.Entries[0].Streaming && page.Entries[0].MatchHint == "sse" {
			liveID = page.Entries[0].ID
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if liveID == "" {
		t.Fatal("in-flight SSE stream was not visible or searchable before completion")
	}

	liveRecord, ok := c.Record(liveID)
	if !ok || !liveRecord.Streaming || liveRecord.HTTP == nil || liveRecord.HTTP.SSE == nil ||
		len(liveRecord.HTTP.SSE.Events) != 1 || liveRecord.HTTP.SSE.CommentCount != 1 ||
		liveRecord.HTTP.SSE.Events[0].Event != "delta" || liveRecord.HTTP.SSE.Events[0].ID != "evt-1" ||
		liveRecord.HTTP.SSE.Events[0].OffsetMS == nil ||
		liveRecord.HTTP.SSE.Events[0].Retry == nil || *liveRecord.HTTP.SSE.Events[0].Retry != 1500 {
		t.Fatalf("unexpected live SSE detail: %+v", liveRecord.HTTP)
	}

	close(releaseStream)
	<-done

	// 等待异步历史写入落盘并校验同一 ID 从流式平滑收敛为已完成记录。
	for time.Now().Before(time.Now().Add(2 * time.Second)) {
		finalRec, found := c.Record(liveID)
		if found && !finalRec.Streaming && finalRec.HTTP != nil && finalRec.HTTP.SSE != nil && len(finalRec.HTTP.SSE.Events) == 2 {
			if finalRec.HTTP.SSE.Events[1].Event != "message" || finalRec.HTTP.SSE.Events[1].Data != "lineA\nlineB" {
				t.Fatalf("unexpected second SSE event: %+v", finalRec.HTTP.SSE.Events[1])
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("finalized SSE record did not preserve ID or second event")
}

func TestHistoryFullTextQueryPaginationAndHints(t *testing.T) {
	layout := paths.New(t.TempDir())
	c := New(layout)
	batch := &savedBatch{Batch: Batch{ID: "CCCCCCCCCCCCCCCCCCCCCCCCCC", StartedAt: time.Now().UTC()}}
	c.history.start(batch)

	records := []Record{
		{
			Entry: Entry{ID: "DDDDDDDDDDDDDDDDDDDDDDDDDD", Method: "GET", Host: "api.example.test", Target: "/v1/items", Status: 200},
			HTTP: &HTTPDetail{
				URL:      "https://api.example.test/v1/items",
				Request:  CapturedMessage{Headers: http.Header{"Authorization": {"Bearer SpecialToken123"}}},
				Response: CapturedMessage{Body: CapturedBody{Format: "text", Data: `{"items":[]}`, Size: 12}},
			},
		},
		{
			Entry: Entry{ID: "EEEEEEEEEEEEEEEEEEEEEEEEEE", Method: "POST", Host: "api.example.test", Target: "/v1/noise", Status: 200},
			HTTP: &HTTPDetail{
				URL:      "https://api.example.test/v1/noise",
				Response: CapturedMessage{Body: CapturedBody{Format: "text", Data: `{"ok":true}`, Size: 11}},
			},
		},
		{
			Entry: Entry{ID: "FFFFFFFFFFFFFFFFFFFFFFFFFF", Method: "POST", Host: "api.example.test", Target: "/v1/order", Status: 201},
			HTTP: &HTTPDetail{
				URL:      "https://api.example.test/v1/order",
				Response: CapturedMessage{Body: CapturedBody{Format: "text", Data: `{"note":"contains specialtoken123 in body"}`, Size: 43}},
			},
		},
	}
	for _, r := range records {
		if err := c.history.append(batch, r); err != nil {
			t.Fatal(err)
		}
	}
	c.history.finish(batch)

	firstPage, ok := c.HistoryPage(PageRequest{Batch: batch.ID, Query: "SPECIALTOKEN123", Limit: 1})
	if !ok || len(firstPage.Entries) != 1 || firstPage.Entries[0].ID != "FFFFFFFFFFFFFFFFFFFFFFFFFF" ||
		firstPage.Entries[0].MatchHint != "response.body" || firstPage.Before != "3" {
		t.Fatalf("unexpected first search page: %+v", firstPage)
	}
	olderPage, ok := c.HistoryPage(PageRequest{Batch: batch.ID, Query: "specialtoken123", Before: 3, Limit: 2})
	if !ok || len(olderPage.Entries) != 1 || olderPage.Entries[0].ID != "DDDDDDDDDDDDDDDDDDDDDDDDDD" ||
		olderPage.Entries[0].MatchHint != "request.header" || olderPage.Before != "" {
		t.Fatalf("unexpected older search page: %+v", olderPage)
	}
}

func TestOversizedDetailDoesNotUnderflowRingBuffer(t *testing.T) {
	c := New(paths.New(t.TempDir()))
	s := &session{ctx: t.Context(), controller: c}
	c.session = s

	// 构造超过 captureDetailBudget (8 MiB) 的极端 HTTPDetail，验证环形缓冲不会出现负数下标或死循环。
	big := strings.Repeat("x", 256)
	fields := make([]ProtoField, 512)
	for i := range fields {
		fields[i] = ProtoField{Number: 1, Wire: 2, Value: big}
	}
	msgs := make([]WebSocketFrame, 64)
	for i := range msgs {
		msgs[i] = WebSocketFrame{Direction: "receive", Opcode: 2, Size: 1024, Fields: fields}
	}
	detail := &HTTPDetail{
		URL:       "wss://ws.example.test/huge",
		WebSocket: &WebSocketDetail{Frames: msgs, Messages: msgs},
	}
	if detail.size() <= captureDetailBudget {
		t.Fatalf("expected synthetic detail > %d bytes, got %d", captureDetailBudget, detail.size())
	}

	id := c.recordMediaDetail(s, Entry{Method: "GET", Host: "ws.example.test", Status: 101}, detail, nil, nil)
	if id == "" || c.count != 1 || c.detailBytes > captureDetailBudget {
		t.Fatalf("unexpected ring buffer state after oversized record: id=%q count=%d bytes=%d", id, c.count, c.detailBytes)
	}
}

func TestIncrementalPageNeverDropsPersistedRecordsUnderHeavyInFlightLoad(t *testing.T) {
	c := New(paths.New(t.TempDir()))
	s := &session{ctx: t.Context(), controller: c}
	c.session = s
	batch := &savedBatch{Batch: Batch{ID: "GGGGGGGGGGGGGGGGGGGGGGGGGG", StartedAt: time.Now().UTC(), Running: true}}
	c.batch = batch
	c.history.start(batch)

	const persistedTotal = 80
	for i := range persistedTotal {
		id := base32TestID(1000 + i)
		err := c.history.append(batch, Record{
			Entry: Entry{ID: id, Method: "GET", Host: "api.example.test", Target: "/done", Status: 200},
			HTTP:  &HTTPDetail{URL: "https://api.example.test/done"},
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for i := range 70 {
		act := newActiveCapture(s, time.Now(), Entry{Method: "GET", Host: "api.example.test", Target: "/live", Status: 200},
			"https://api.example.test/live", false, CapturedMessage{Headers: http.Header{}}, http.Header{}, 0, nil, false)
		act.id = base32TestID(5000 + i)
		c.registerInFlight(s, act)
	}

	collected := make(map[string]bool)
	var since uint64
	for range 4 {
		page, ok := c.HistoryPage(PageRequest{
			Batch: batch.ID, Since: since, Incremental: true, Limit: MaxHistoryPage,
		})
		if !ok {
			t.Fatal("HistoryPage incremental failed")
		}
		for _, e := range page.Entries {
			if !e.Streaming {
				collected[e.ID] = true
			}
		}
		if page.Since == "" {
			break
		}
		var nextSince uint64
		for _, ch := range page.Since {
			nextSince = nextSince*10 + uint64(ch-'0')
		}
		if nextSince == since {
			break
		}
		since = nextSince
	}
	if len(collected) != persistedTotal {
		t.Fatalf("expected all %d persisted records via incremental cursor, got %d", persistedTotal, len(collected))
	}
}

func TestContainsFoldMixedCJKAndASCIIAndPackedVarintsRange(t *testing.T) {
	rec := Record{
		Entry: Entry{ID: "HHHHHHHHHHHHHHHHHHHHHHHHHH", Method: "POST", Host: "api.example.test", Status: 200},
		HTTP: &HTTPDetail{
			URL:      "https://api.example.test/v1/order",
			Response: CapturedMessage{Body: CapturedBody{Format: "text", Data: `{"msg":"订单NP-2048创建成功","auth":"Token令牌ABC"}`, Size: 60}},
		},
	}
	for _, q := range []string{"订单np-2048", "订单NP-2048", "token令牌abc", "TOKEN令牌ABC"} {
		matched, hint := recordMatchesQuery(rec, normalizeSearchQuery(q))
		if !matched || hint != "response.body" {
			t.Fatalf("expected mixed CJK+ASCII query %q to match response.body, got matched=%v hint=%q", q, matched, hint)
		}
	}

	// 验证 formatPackedVarints 拒绝超过 2^40 的正大整数，但保留小负数 varint。
	var hugePos []byte
	hugePos = binary.AppendUvarint(hugePos, 1)
	hugePos = binary.AppendUvarint(hugePos, 1<<50)
	if got, ok := formatPackedVarints(hugePos); ok {
		t.Fatalf("expected >2^40 positive varint to be rejected, got %q", got)
	}
	var smallNeg []byte
	neg5 := int64(-5)
	smallNeg = binary.AppendUvarint(smallNeg, uint64(neg5))
	smallNeg = binary.AppendUvarint(smallNeg, 7)
	if got, ok := formatPackedVarints(smallNeg); !ok || got != "packed [-5, 7]" {
		t.Fatalf("expected small negative varint to be accepted, got %q (ok=%v)", got, ok)
	}
}

func TestStopCapturePreservesActiveStreamInBatch(t *testing.T) {
	c := New(paths.New(t.TempDir()))
	ctx, cancel := httptest.NewRequest(http.MethodGet, "https://stream.example.test/events", nil).Context(), func() {}
	_ = cancel
	s := &session{ctx: ctx, cancel: func() {}, controller: c, scriptSlots: make(chan struct{}, 1)}
	c.session = s
	batch := &savedBatch{Batch: Batch{ID: "IIIIIIIIIIIIIIIIIIIIIIIIII", StartedAt: time.Now().UTC(), Running: true}}
	c.batch = batch
	c.history.start(batch)
	c.writer = c.history.writer(batch)

	resHeaders := http.Header{"Content-Type": {"text/event-stream"}}
	var resBody bodyCapture
	resBody.initMediaAt(resHeaders, nil, time.Now())
	_, _ = resBody.Write([]byte("event: ping\ndata: alive\n\n"))

	act := newActiveCapture(s, time.Now(), Entry{Method: "GET", Host: "stream.example.test", Target: "/events", Status: 200},
		"https://stream.example.test/events", false, CapturedMessage{Headers: http.Header{}}, http.Header{}, 0, nil, false)
	act.setResponse(200, resHeaders, -1, &resBody)
	c.registerInFlight(s, act)

	c.mu.Lock()
	c.session = nil
	c.finishBatchLocked()
	c.mu.Unlock()

	persisted, ok := c.Record(act.id)
	if !ok || persisted.Streaming || persisted.HTTP == nil || persisted.HTTP.SSE == nil ||
		len(persisted.HTTP.SSE.Events) != 1 || !persisted.HTTP.SSE.Truncated {
		t.Fatalf("expected active SSE stream to be finalized into batch on stop, got ok=%v rec=%+v", ok, persisted)
	}
	page, ok := c.HistoryPage(PageRequest{Batch: batch.ID, Limit: 10})
	if !ok || len(page.Entries) != 1 || page.Entries[0].ID != act.id || page.Entries[0].Streaming {
		t.Fatalf("expected finalized stream in batch history page, got %+v", page)
	}
}

func TestSSEEmptyDataCompressedOffsetInterruptedGRPCAndClearGeneration(t *testing.T) {
	// 1. WHATWG SSE: 无 data 块不派发事件；gzip 压缩 SSE 省略逐事件 offset_ms。
	var gzSSE bytes.Buffer
	zw := gzip.NewWriter(&gzSSE)
	_, _ = io.WriteString(zw, "id: heartbeat-only\nretry: 3000\n\nevent: update\ndata: payload\n\n")
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	sseHeaders := http.Header{
		"Content-Type":     {"text/event-stream"},
		"Content-Encoding": {"gzip"},
	}
	var compressedSSE bodyCapture
	compressedSSE.initMediaAt(sseHeaders, nil, time.Now())
	_, _ = compressedSSE.Write(gzSSE.Bytes())
	sseDetail := compressedSSE.sseSnapshot(false)
	if sseDetail == nil || len(sseDetail.Events) != 1 || sseDetail.Events[0].Event != "update" ||
		sseDetail.Events[0].Data != "payload" || sseDetail.Events[0].OffsetMS != nil {
		t.Fatalf("unexpected compressed SSE detail: %+v", sseDetail)
	}

	// 2. 在帧边界被中断的 gRPC 流应标记 Truncated=true。
	var grpcFrame bytes.Buffer
	msgBytes := appendProtoVarintField(nil, 1, 7)
	grpcFrame.WriteByte(0)
	_ = binary.Write(&grpcFrame, binary.BigEndian, uint32(len(msgBytes)))
	grpcFrame.Write(msgBytes)

	grpcHeaders := http.Header{"Content-Type": {"application/grpc"}}
	var grpcBody bodyCapture
	grpcBody.initMediaAt(grpcHeaders, nil, time.Now())
	_, _ = grpcBody.Write(grpcFrame.Bytes())
	interruptedGRPC := grpcBody.grpcSnapshot(grpcHeaders, nil, true)
	if interruptedGRPC == nil || len(interruptedGRPC.Messages) != 1 || !interruptedGRPC.Truncated {
		t.Fatalf("expected interrupted gRPC stream on frame boundary to mark Truncated, got %+v", interruptedGRPC)
	}

	// 3. Clear() 推进代际，清空前已启动的流在随后结束时不会重新出现，清空后的新流正常记录。
	c := New(paths.New(t.TempDir()))
	s := &session{ctx: t.Context(), cancel: func() {}, controller: c}
	c.session = s
	batch := &savedBatch{Batch: Batch{ID: "JJJJJJJJJJJJJJJJJJJJJJJJJJ", StartedAt: time.Now().UTC(), Running: true}}
	c.batch = batch
	c.history.start(batch)
	c.writer = c.history.writer(batch)
	defer func() {
		c.mu.Lock()
		c.finishBatchLocked()
		c.mu.Unlock()
	}()

	preClear := newActiveCapture(s, time.Now(), Entry{Method: "GET", Host: "old.example.test", Status: 200},
		"https://old.example.test/sse", false, CapturedMessage{Headers: http.Header{}}, http.Header{}, 0, nil, false)
	c.registerInFlight(s, preClear)
	if err := c.Clear(); err != nil {
		t.Fatal(err)
	}
	if id := c.recordActiveDetail(preClear, preClear.entry, &HTTPDetail{URL: preClear.url}, nil, nil); id != "" {
		t.Fatalf("expected pre-clear stream completion to be ignored, got id=%q", id)
	}
	postClear := newActiveCapture(s, time.Now(), Entry{Method: "GET", Host: "new.example.test", Status: 200},
		"https://new.example.test/ok", false, CapturedMessage{Headers: http.Header{}}, http.Header{}, 0, nil, false)
	if id := c.recordActiveDetail(postClear, postClear.entry, &HTTPDetail{URL: postClear.url}, nil, nil); id == "" {
		t.Fatal("expected post-clear stream to be recorded")
	}

	// 4. 全文检索在 context 已取消时显式返回错误而非不完整空页。
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, ok, err := c.HistoryPageContext(canceledCtx, PageRequest{Query: "new", Limit: 10}); err == nil || ok {
		t.Fatalf("expected canceled HistoryPageContext to fail, got ok=%v err=%v", ok, err)
	}
}

func base32TestID(n int) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	var b [26]byte
	for i := 25; i >= 0; i-- {
		b[i] = alphabet[n%32]
		n /= 32
	}
	return string(b[:])
}

func appendProtoVarintField(dst []byte, field uint32, value uint64) []byte {
	dst = binary.AppendUvarint(dst, uint64(field<<3))
	return binary.AppendUvarint(dst, value)
}

func appendProtoFixed32Field(dst []byte, field uint32, value uint32) []byte {
	dst = binary.AppendUvarint(dst, uint64(field<<3|5))
	return binary.LittleEndian.AppendUint32(dst, value)
}

func appendProtoBytesField(dst []byte, field uint32, value []byte) []byte {
	dst = binary.AppendUvarint(dst, uint64(field<<3|2))
	dst = binary.AppendUvarint(dst, uint64(len(value)))
	return append(dst, value...)
}
