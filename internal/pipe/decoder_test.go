package pipe

import (
	"encoding/json"
	"testing"
)

func TestDecodeFrameRejectsUnknownCommand(t *testing.T) {
	_, err := DecodeFrame([]byte(`{"command":"shell","fields":{}}`))
	if err != ErrUnknownCommand {
		t.Fatalf("got %v, want unknown command", err)
	}
}

func TestDecodeFrameRejectsUnknownField(t *testing.T) {
	request := Request{Command: "ping", Fields: map[string]any{"extra": true}}
	payload, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeFrame(payload); err == nil {
		t.Fatal("unknown field was accepted")
	}
}

func TestDecodeFrameRefusesPolicyChange(t *testing.T) {
	if _, err := DecodeFrame([]byte(`{"command":"set_policy","fields":{"access_mode":"allow_all"}}`)); err != ErrUnknownCommand {
		t.Fatalf("got %v, want unknown command", err)
	}
}

func FuzzDecodeFrame(f *testing.F) {
	f.Add([]byte(`{"command":"ping","fields":{}}`))
	f.Add([]byte(`{`))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = DecodeFrame(data)
	})
}
