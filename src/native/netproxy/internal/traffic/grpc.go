package traffic

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/andybalholm/brotli"
)

const (
	grpcMessageLimit      = 32
	grpcMessageBytes      = 32 << 10
	protoFieldBudget      = 256
	grpcStreamFieldBudget = 1024
	protoMaxDepth         = 6
	protoStringLimit      = 256
	protoBytesHexLimit    = 64
)

type GRPCDetail struct {
	Protocol  string        `json:"protocol,omitempty"`
	Messages  []GRPCMessage `json:"messages"`
	Truncated bool          `json:"truncated,omitempty"`
	Status    string        `json:"status,omitempty"`
	Message   string        `json:"message,omitempty"`
}

type GRPCMessage struct {
	Size       uint32       `json:"size"`
	Compressed bool         `json:"compressed,omitempty"`
	Truncated  bool         `json:"truncated,omitempty"`
	Fields     []ProtoField `json:"fields,omitempty"`
}

type ProtoField struct {
	Number uint32       `json:"number"`
	Wire   byte         `json:"wire"`
	Value  string       `json:"value,omitempty"`
	Fields []ProtoField `json:"fields,omitempty"`
}

func grpcContentType(header http.Header) bool {
	kind, _, _ := mime.ParseMediaType(header.Get("Content-Type"))
	return kind == "application/grpc" || strings.HasPrefix(kind, "application/grpc+")
}

func grpcWebContentType(header http.Header) (framed, base64Text bool) {
	kind, _, _ := mime.ParseMediaType(header.Get("Content-Type"))
	switch {
	case kind == "application/grpc-web" || strings.HasPrefix(kind, "application/grpc-web+"):
		return true, false
	case kind == "application/grpc-web-text" || strings.HasPrefix(kind, "application/grpc-web-text+"):
		return true, true
	default:
		return false, false
	}
}

func protobufBodyContentType(header http.Header) bool {
	if grpcContentType(header) {
		return false
	}
	if framed, _ := grpcWebContentType(header); framed {
		return false
	}
	kind, _, _ := mime.ParseMediaType(header.Get("Content-Type"))
	if strings.Contains(kind, "json") || strings.HasPrefix(kind, "text/") {
		return false
	}
	switch kind {
	case "application/x-protobuf", "application/protobuf", "application/vnd.google.protobuf",
		"application/proto", "application/x-google-protobuf":
		return true
	default:
		return strings.HasSuffix(kind, "+proto") || strings.HasSuffix(kind, "+protobuf")
	}
}

type grpcCapture struct {
	detail      GRPCDetail
	encoding    string
	fieldBudget int
	base64Text  bool
	b64         [4]byte
	b64Len      int
	b64Invalid  bool
	header      [5]byte
	headerLen   int
	remaining   uint32
	data        []byte
	webStatus   string
	webMessage  string
}

func newGRPCCapture(headers http.Header) *grpcCapture {
	encoding := strings.ToLower(strings.TrimSpace(headers.Get("Grpc-Encoding")))
	if encoding == "" {
		encoding = strings.ToLower(strings.TrimSpace(headers.Get("Content-Encoding")))
	}
	if grpcContentType(headers) {
		return &grpcCapture{encoding: encoding, fieldBudget: grpcStreamFieldBudget}
	}
	if framed, base64Text := grpcWebContentType(headers); framed {
		return &grpcCapture{
			detail:      GRPCDetail{Protocol: "grpc-web"},
			encoding:    encoding,
			fieldBudget: grpcStreamFieldBudget,
			base64Text:  base64Text,
		}
	}
	return nil
}

func (c *grpcCapture) offer(p []byte) {
	if !c.base64Text {
		c.offerFramed(p)
		return
	}
	if c.b64Invalid {
		return
	}
	var decoded [3]byte
	for _, b := range p {
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			continue
		}
		c.b64[c.b64Len] = b
		c.b64Len++
		if c.b64Len == 4 {
			n, err := base64.StdEncoding.Decode(decoded[:], c.b64[:])
			c.b64Len = 0
			if err != nil {
				c.b64Invalid = true
				c.detail.Truncated = true
				return
			}
			c.offerFramed(decoded[:n])
		}
	}
}

func (c *grpcCapture) offerFramed(p []byte) {
	for len(p) > 0 {
		if len(c.detail.Messages) == grpcMessageLimit {
			c.detail.Truncated = true
			return
		}
		if c.headerLen < len(c.header) {
			n := copy(c.header[c.headerLen:], p)
			p = p[n:]
			c.headerLen += n
			if c.headerLen < len(c.header) {
				return
			}
			c.remaining = binary.BigEndian.Uint32(c.header[1:])
		}
		n := min(uint64(len(p)), uint64(c.remaining))
		if binary.BigEndian.Uint32(c.header[1:]) <= grpcMessageBytes {
			c.data = append(c.data, p[:n]...)
		}
		p = p[n:]
		c.remaining -= uint32(n)
		if c.remaining == 0 {
			c.complete()
		}
	}
}

func (c *grpcCapture) complete() {
	flag := c.header[0]
	size := binary.BigEndian.Uint32(c.header[1:])
	// gRPC-Web 使用 0x80/0x81 帧在内联正文中传输尾字段，不能当作普通 Protobuf 消息解析。
	if flag&0x80 != 0 {
		compressed := flag&0x01 == 1
		truncated := size > grpcMessageBytes || flag&^0x81 != 0
		data := c.data
		if compressed && !truncated {
			var ok bool
			data, ok = decompressProtoPayload(data, c.encoding, grpcMessageBytes)
			truncated = !ok
		}
		if !truncated {
			c.parseWebTrailers(data)
		} else {
			c.detail.Truncated = true
		}
		c.headerLen, c.data = 0, c.data[:0]
		return
	}
	m := GRPCMessage{Size: size, Compressed: flag == 1, Truncated: size > grpcMessageBytes || flag > 1}
	data := c.data
	if m.Compressed && !m.Truncated {
		var ok bool
		data, ok = decompressProtoPayload(data, c.encoding, grpcMessageBytes)
		m.Truncated = !ok
	}
	if !m.Truncated {
		msgBudget := min(protoFieldBudget, c.fieldBudget)
		budget := msgBudget
		var ok bool
		m.Fields, ok = protoFields(data, 0, &budget)
		c.fieldBudget -= msgBudget - budget
		m.Truncated = !ok
	}
	c.detail.Messages = append(c.detail.Messages, m)
	c.headerLen, c.data = 0, c.data[:0]
}

func (c *grpcCapture) parseWebTrailers(data []byte) {
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSuffix(line, "\r")
		if line == "" {
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "grpc-status":
			c.webStatus = value
		case "grpc-message":
			c.webMessage = value
		}
	}
}

func (c *grpcCapture) snapshot(headers, trailers http.Header, incomplete bool) *GRPCDetail {
	detail := c.detail
	detail.Messages = make([]GRPCMessage, len(c.detail.Messages))
	copy(detail.Messages, c.detail.Messages)
	detail.Truncated = detail.Truncated || incomplete || c.headerLen != 0 || c.b64Len != 0 || c.b64Invalid
	status, message := trailers.Get("Grpc-Status"), trailers.Get("Grpc-Message")
	if status == "" {
		status, message = headers.Get("Grpc-Status"), headers.Get("Grpc-Message")
	}
	if status == "" && c.webStatus != "" {
		status, message = c.webStatus, c.webMessage
	}
	detail.Status = validPrefix(status, 16)
	if decoded, err := url.PathUnescape(message); err == nil {
		message = decoded
	}
	detail.Message = strings.ToValidUTF8(validPrefix(message, 256), "?")
	return &detail
}

func decodeProtobufBody(raw []byte, total int64, headers http.Header, incomplete bool) *GRPCDetail {
	if total == 0 && len(raw) == 0 {
		return nil
	}
	encoding := strings.ToLower(strings.TrimSpace(headers.Get("Content-Encoding")))
	compressed := encoding != "" && encoding != "identity"
	truncated := incomplete || total > grpcMessageBytes || len(raw) > grpcMessageBytes
	data := raw[:min(len(raw), grpcMessageBytes)]
	if compressed && !truncated {
		var ok bool
		data, ok = decompressProtoPayload(data, encoding, grpcMessageBytes)
		truncated = !ok
	}
	var fields []ProtoField
	if !truncated {
		budget := protoFieldBudget
		var ok bool
		fields, ok = protoFields(data, 0, &budget)
		truncated = !ok
	}
	msgSize := uint32(min(max(total, int64(len(raw))), math.MaxUint32))
	return &GRPCDetail{
		Protocol: "protobuf",
		Messages: []GRPCMessage{{
			Size:       msgSize,
			Compressed: compressed,
			Truncated:  truncated,
			Fields:     fields,
		}},
	}
}

func decompressProtoPayload(data []byte, encoding string, limit int) ([]byte, bool) {
	var reader io.ReadCloser
	var err error
	switch strings.ToLower(strings.TrimSpace(encoding)) {
	case "", "identity":
		return data, len(data) <= limit
	case "gzip", "x-gzip":
		reader, err = gzip.NewReader(bytes.NewReader(data))
	case "deflate":
		reader, err = zlib.NewReader(bytes.NewReader(data))
		if err == zlib.ErrHeader {
			reader, err = flate.NewReader(bytes.NewReader(data)), nil
		}
	case "br":
		reader = io.NopCloser(brotli.NewReader(bytes.NewReader(data)))
	default:
		return nil, false
	}
	if err != nil {
		return nil, false
	}
	defer reader.Close()
	out, err := io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	return out, err == nil && len(out) <= limit
}

func protoFields(data []byte, depth int, budget *int) ([]ProtoField, bool) {
	var fields []ProtoField
	for len(data) > 0 {
		key, n := binary.Uvarint(data)
		if n <= 0 || *budget <= 0 || key>>3 == 0 || key>>3 >= 1<<29 {
			return fields, false
		}
		*budget--
		f := ProtoField{Number: uint32(key >> 3), Wire: byte(key & 7)}
		data = data[n:]
		switch f.Wire {
		case 0:
			value, n := binary.Uvarint(data)
			if n <= 0 {
				return fields, false
			}
			f.Value = formatProtoVarint(value)
			data = data[n:]
		case 1:
			if len(data) < 8 {
				return fields, false
			}
			f.Value, data = formatProtoFixed64(data[:8]), data[8:]
		case 5:
			if len(data) < 4 {
				return fields, false
			}
			f.Value, data = formatProtoFixed32(data[:4]), data[4:]
		case 2:
			length, n := binary.Uvarint(data)
			if n <= 0 || length > uint64(len(data)-n) {
				return fields, false
			}
			value := data[n : n+int(length)]
			data = data[n+int(length):]
			if isPrintableProtoUTF8(value) {
				f.Value = validPrefix(string(value), protoStringLimit)
			} else {
				if depth < protoMaxDepth && len(value) > 0 {
					nestedBudget := *budget
					if nested, ok := protoFields(value, depth+1, &nestedBudget); ok && len(nested) > 0 {
						*budget, f.Fields = nestedBudget, nested
					}
				}
				if len(f.Fields) == 0 {
					if packed, ok := formatPackedVarints(value); ok {
						f.Value = packed
					} else {
						f.Value = "0x" + hex.EncodeToString(value[:min(protoBytesHexLimit, len(value))])
					}
				}
			}
		default:
			return fields, false
		}
		fields = append(fields, f)
	}
	return fields, true
}

func formatProtoVarint(value uint64) string {
	unsigned := strconv.FormatUint(value, 10)
	if int64(value) < 0 {
		return unsigned + " (" + strconv.FormatInt(int64(value), 10) + ")"
	}
	return unsigned
}

func formatProtoFixed32(raw []byte) string {
	hexStr := hex.EncodeToString(raw)
	u32 := binary.LittleEndian.Uint32(raw)
	if u32 == 0 {
		return "0x" + hexStr + " (0)"
	}
	i32 := int32(u32)
	f32 := float64(math.Float32frombits(u32))
	if sensibleProtoFloat(f32) {
		return fmt.Sprintf("0x%s (i32=%d, f32=%s)", hexStr, i32, strconv.FormatFloat(f32, 'g', 6, 32))
	}
	return fmt.Sprintf("0x%s (i32=%d)", hexStr, i32)
}

func formatProtoFixed64(raw []byte) string {
	hexStr := hex.EncodeToString(raw)
	u64 := binary.LittleEndian.Uint64(raw)
	if u64 == 0 {
		return "0x" + hexStr + " (0)"
	}
	i64 := int64(u64)
	f64 := math.Float64frombits(u64)
	if sensibleProtoFloat(f64) {
		return fmt.Sprintf("0x%s (i64=%d, f64=%s)", hexStr, i64, strconv.FormatFloat(f64, 'g', 9, 64))
	}
	return fmt.Sprintf("0x%s (i64=%d)", hexStr, i64)
}

func sensibleProtoFloat(v float64) bool {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return false
	}
	abs := math.Abs(v)
	return abs >= 1e-6 && abs < 1e15
}

func isPrintableProtoUTF8(value []byte) bool {
	if !utf8.Valid(value) {
		return false
	}
	return strings.IndexFunc(string(value), func(r rune) bool {
		return !unicode.IsPrint(r) && r != '\n' && r != '\r' && r != '\t'
	}) < 0
}

func formatPackedVarints(data []byte) (string, bool) {
	if len(data) < 2 || len(data) > 256 {
		return "", false
	}
	const maxPreview = 16
	var items []string
	count := 0
	rest := data
	for len(rest) > 0 {
		v, n := binary.Uvarint(rest)
		if n <= 0 {
			return "", false
		}
		signed := int64(v)
		if signed < -(1<<40) || signed > 1<<40 {
			return "", false
		}
		count++
		if len(items) < maxPreview {
			if signed < 0 {
				items = append(items, strconv.FormatInt(signed, 10))
			} else {
				items = append(items, strconv.FormatUint(v, 10))
			}
		}
		rest = rest[n:]
	}
	if count < 2 {
		return "", false
	}
	if count > maxPreview {
		items = append(items, "…")
	}
	return "packed [" + strings.Join(items, ", ") + "]", true
}

func grpcDetailSize(detail *GRPCDetail) int {
	if detail == nil {
		return 0
	}
	size := 64 + len(detail.Protocol) + len(detail.Status) + len(detail.Message)
	for _, m := range detail.Messages {
		size += 64 + protoFieldsSize(m.Fields)
	}
	return size
}

func protoFieldsSize(fields []ProtoField) int {
	size := 0
	for _, f := range fields {
		size += 32 + len(f.Value) + protoFieldsSize(f.Fields)
	}
	return size
}
