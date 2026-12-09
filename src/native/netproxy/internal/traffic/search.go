package traffic

import (
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"
)

const MaxSearchQueryBytes = 512

func normalizeSearchQuery(query string) string {
	return strings.ToLower(strings.TrimSpace(query))
}

func entryMatchesQuery(entry Entry, fullURL, lowerQuery string) bool {
	if lowerQuery == "" {
		return true
	}
	hostTarget := entry.Host + entry.Target
	scheme := "http://"
	if entry.TLS == "decrypted" {
		scheme = "https://"
	}
	return containsFold(hostTarget, lowerQuery) || containsFold(scheme+hostTarget, lowerQuery) ||
		(fullURL != "" && containsFold(fullURL, lowerQuery)) ||
		containsFold(entry.Method, lowerQuery) ||
		(entry.Status > 0 && strings.Contains(strconv.Itoa(entry.Status), lowerQuery)) ||
		containsFold(entry.Outbound, lowerQuery) ||
		containsFold(entry.PassthroughReason, lowerQuery) ||
		(entry.SourceApp != nil && containsFold(entry.SourceApp.Package, lowerQuery)) ||
		(entry.Exit != nil && (containsFold(entry.Exit.Package, lowerQuery) || containsFold(entry.Exit.Process, lowerQuery)))
}

// recordMatchesQuery 在抓包记录的 URL、元数据、头字段、正文及结构化协议帧中执行大小写不敏感匹配。
// 当在 URL/主机之外的深层字段命中时，返回对应的 match_hint 供列表展示匹配来源。
func recordMatchesQuery(record Record, lowerQuery string) (bool, string) {
	if lowerQuery == "" {
		return true, ""
	}
	var fullURL string
	if record.HTTP != nil {
		fullURL = record.HTTP.URL
	}
	if entryMatchesQuery(record.Entry, fullURL, lowerQuery) {
		return true, ""
	}
	detail := record.HTTP
	if detail == nil {
		return false, ""
	}
	if headersMatchQuery(detail.Request.Headers, lowerQuery) || headersMatchQuery(detail.Request.Trailers, lowerQuery) {
		return true, "request.header"
	}
	if headersMatchQuery(detail.Response.Headers, lowerQuery) || headersMatchQuery(detail.Response.Trailers, lowerQuery) {
		return true, "response.header"
	}
	if grpcMatchesQuery(detail.Request.GRPC, lowerQuery) || grpcMatchesQuery(detail.Response.GRPC, lowerQuery) {
		return true, "protobuf"
	}
	if sseMatchesQuery(detail.SSE, lowerQuery) {
		return true, "sse"
	}
	if webSocketMatchesQuery(detail.WebSocket, lowerQuery) {
		return true, "websocket"
	}
	if bodyMatchesQuery(detail.Request.Body, lowerQuery) {
		return true, "request.body"
	}
	if bodyMatchesQuery(detail.Response.Body, lowerQuery) {
		return true, "response.body"
	}
	return false, ""
}

func headersMatchQuery(headers http.Header, lowerQuery string) bool {
	for name, values := range headers {
		if containsFold(name, lowerQuery) {
			return true
		}
		for _, value := range values {
			if containsFold(value, lowerQuery) {
				return true
			}
		}
	}
	return false
}

func bodyMatchesQuery(body CapturedBody, lowerQuery string) bool {
	if body.Data == "" {
		return false
	}
	if body.Format == "text" {
		return containsFold(body.Data, lowerQuery)
	}
	if body.Format == "base64" {
		if containsFold(body.Data, lowerQuery) {
			return true
		}
		raw, err := base64.StdEncoding.DecodeString(body.Data)
		if err != nil || len(raw) == 0 {
			return false
		}
		sample := raw[:min(len(raw), 4096)]
		return containsFold(string(sample), lowerQuery) || strings.Contains(hex.EncodeToString(sample), lowerQuery)
	}
	return false
}

func grpcMatchesQuery(grpc *GRPCDetail, lowerQuery string) bool {
	if grpc == nil {
		return false
	}
	if containsFold(grpc.Status, lowerQuery) || containsFold(grpc.Message, lowerQuery) {
		return true
	}
	for _, msg := range grpc.Messages {
		if protoFieldsMatchQuery(msg.Fields, lowerQuery) {
			return true
		}
	}
	return false
}

func protoFieldsMatchQuery(fields []ProtoField, lowerQuery string) bool {
	for _, f := range fields {
		if containsFold(f.Value, lowerQuery) || protoFieldsMatchQuery(f.Fields, lowerQuery) {
			return true
		}
	}
	return false
}

func sseMatchesQuery(sse *SSEDetail, lowerQuery string) bool {
	if sse == nil {
		return false
	}
	for _, ev := range sse.Events {
		if containsFold(ev.Event, lowerQuery) || containsFold(ev.ID, lowerQuery) || containsFold(ev.Data, lowerQuery) {
			return true
		}
	}
	return false
}

func webSocketMatchesQuery(ws *WebSocketDetail, lowerQuery string) bool {
	if ws == nil {
		return false
	}
	for _, list := range [][]WebSocketFrame{ws.Messages, ws.Frames} {
		for _, frame := range list {
			if containsFold(frame.Text, lowerQuery) || containsFold(frame.Preview, lowerQuery) ||
				protoFieldsMatchQuery(frame.Fields, lowerQuery) {
				return true
			}
		}
	}
	return false
}

// containsFold 对常见 ASCII、中日韩及无大小写折叠字符执行零堆分配子串匹配，避免扫描大量抓包正文时重复分配内存。
func containsFold(s, lowerSubstr string) bool {
	if lowerSubstr == "" {
		return true
	}
	if len(s) < len(lowerSubstr) {
		return false
	}
	hasCasedASCII := false
	hasCasedNonASCII := false
	for _, r := range lowerSubstr {
		if r < utf8.RuneSelf {
			if r >= 'a' && r <= 'z' {
				hasCasedASCII = true
			}
		} else if strings.ToUpper(string(r)) != string(r) {
			hasCasedNonASCII = true
			break
		}
	}
	if hasCasedNonASCII {
		return strings.Contains(strings.ToLower(s), lowerSubstr)
	}
	if !hasCasedASCII {
		return strings.Contains(s, lowerSubstr)
	}
	// UTF-8 多字节序列的所有字节均 >= 0x80，不会落入 ASCII 'A'..'Z'，因此纯 ASCII 与中英混合词均可按字节折叠匹配。
	first := lowerSubstr[0]
	limit := len(s) - len(lowerSubstr)
	for i := 0; i <= limit; i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != first {
			continue
		}
		match := true
		for j := 1; j < len(lowerSubstr); j++ {
			b := s[i+j]
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if b != lowerSubstr[j] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}
