package traffic

import (
	"bytes"
	"compress/flate"
	"io"
	"net/http"
	"strings"
	"testing"
)

type webSocketReplyWriter struct {
	remaining int
	reply     func()
}

func (w *webSocketReplyWriter) Write(p []byte) (int, error) {
	w.remaining -= len(p)
	if w.remaining == 0 {
		w.reply()
	}
	return len(p), nil
}

func TestWebSocketCaptureOrdersByObservationBeforeForwarding(t *testing.T) {
	for _, directions := range [][2]string{{"send", "receive"}, {"receive", "send"}} {
		t.Run(directions[0]+"_first", func(t *testing.T) {
			for _, replies := range []int{1, wsFrameLimit} {
				first := []byte{0x81, 1, 'a'}
				reply := []byte{0x81, 1, 'b'}
				capture := &webSocketCapture{}
				dst := &webSocketReplyWriter{remaining: len(first), reply: func() {
					capture.relay(io.Discard, bytes.NewReader(bytes.Repeat(reply, replies)), directions[1])
				}}
				capture.relay(dst, bytes.NewReader(first), directions[0])
				frames := capture.detail.Frames
				if len(frames) != min(1+replies, wsFrameLimit) || capture.detail.Truncated != (replies == wsFrameLimit) {
					t.Fatalf("unexpected retention for %d replies: %+v", replies, capture.detail)
				}
				if frames[0].Direction != directions[0] || frames[0].Text != "a" ||
					frames[1].Direction != directions[1] || frames[1].Text != "b" {
					t.Fatalf("observed frame was recorded after its reply: %+v", frames[:2])
				}
			}
		})
	}
}

func TestWebSocketCaptureFragmentedDeflateAndClose(t *testing.T) {
	var compressed bytes.Buffer
	zip, err := flate.NewWriter(&compressed, flate.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	defer zip.Close()
	first := strings.Repeat("capture fragment ", 7)
	second := first + "again"
	compress := func(message string) []byte {
		compressed.Reset()
		if _, err := io.WriteString(zip, message); err != nil {
			t.Fatal(err)
		}
		if err := zip.Flush(); err != nil {
			t.Fatal(err)
		}
		return bytes.Clone(compressed.Bytes()[:compressed.Len()-4])
	}
	fragmented, following := compress(first), compress(second)
	wire := []byte{0x41, 1, fragmented[0], 0x89, 0}
	wire = append(wire, 0x80, byte(len(fragmented)-1))
	wire = append(wire, fragmented[1:]...)
	wire = append(wire, 0xc1, byte(len(following)))
	wire = append(wire, following...)
	wire = append(wire, 0x88, 5, 3, 232, 'b', 'y', 'e')
	capture := &webSocketCapture{}
	capture.configure(http.Header{"Sec-Websocket-Extensions": {"permessage-deflate"}})
	var forwarded bytes.Buffer
	capture.relay(&forwarded, bytes.NewReader(wire), "receive")
	if !bytes.Equal(forwarded.Bytes(), wire) {
		t.Fatal("relay modified compressed wire bytes")
	}
	if messages := capture.detail.Messages; len(messages) != 2 || messages[0].Text != first || messages[1].Text != second ||
		!messages[0].Compressed || !messages[1].Compressed || messages[0].Truncated || messages[1].Truncated {
		t.Fatalf("unexpected captured messages: %+v", messages)
	}
	if frames := capture.detail.Frames; len(frames) != 5 || frames[4].CloseCode == nil || *frames[4].CloseCode != 1000 || frames[4].Text != "bye" {
		t.Fatalf("unexpected close frame: %+v", frames)
	}
}
