package ipc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
)

func TestErrorString(t *testing.T) {
	e := &Error{Code: CodeBadArgs, Message: "неизвестный режим"}
	if got, want := e.Error(), "bad_args: неизвестный режим"; got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
}

func TestErrorfFormatsMessage(t *testing.T) {
	e := Errorf("bad_args", "режим %q, источников %d", "turbo", 5)
	if e.Code != "bad_args" {
		t.Fatalf("Code = %q", e.Code)
	}
	if want := `режим "turbo", источников 5`; e.Message != want {
		t.Fatalf("Message = %q, want %q", e.Message, want)
	}
}

func TestErrorfSatisfiesErrorInterface(t *testing.T) {
	var err error = Errorf(CodeInternal, "x")
	var e *Error
	if !errors.As(err, &e) || e.Code != CodeInternal {
		t.Fatalf("errors.As failed: %v", err)
	}
}

func TestResponseJSONShape(t *testing.T) {
	cases := []struct {
		name string
		resp Response
		want string
	}{
		{"ok with data", Response{ID: 1, OK: true, Data: json.RawMessage(`{}`)}, `{"id":1,"ok":true,"data":{}}`},
		{"ok without data", Response{ID: 2, OK: true}, `{"id":2,"ok":true}`},
		{"error", Response{ID: 3, Error: Errorf("bad_args", "...")}, `{"id":3,"ok":false,"error":{"code":"bad_args","message":"..."}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, err := json.Marshal(tc.resp)
			if err != nil {
				t.Fatal(err)
			}
			if string(b) != tc.want {
				t.Fatalf("got %s, want %s", b, tc.want)
			}
		})
	}
}

func TestRequestJSONShape(t *testing.T) {
	b, err := json.Marshal(Request{ID: 1, Cmd: "mode.set", Args: json.RawMessage(`{"mode":"max"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"id":1,"cmd":"mode.set","args":{"mode":"max"}}`; string(b) != want {
		t.Fatalf("got %s, want %s", b, want)
	}
	b, err = json.Marshal(Request{ID: 2, Cmd: "status.get"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"id":2,"cmd":"status.get"}`; string(b) != want {
		t.Fatalf("got %s, want %s", b, want)
	}
}

func TestEventJSONShape(t *testing.T) {
	b, err := json.Marshal(Event{Event: "stats", Data: json.RawMessage(`{"n":1}`)})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"event":"stats","data":{"n":1}}`; string(b) != want {
		t.Fatalf("got %s, want %s", b, want)
	}
}

func TestToErrorKeepsCodeOfWrappedError(t *testing.T) {
	err := fmt.Errorf("engine: set mode: %w", Errorf(CodeBadArgs, "плохой режим"))
	e := toError(err)
	if e.Code != CodeBadArgs || e.Message != "плохой режим" {
		t.Fatalf("toError = %+v", e)
	}
}

func TestToErrorPlainErrorBecomesInternal(t *testing.T) {
	e := toError(errors.New("boom"))
	if e.Code != CodeInternal || e.Message != "boom" {
		t.Fatalf("toError = %+v", e)
	}
}

// Spec 9 shows a successful response without a result as "data":{}.
func TestMarshalDataNilIsEmptyObject(t *testing.T) {
	raw, err := marshalData(nil)
	if err != nil || string(raw) != "{}" {
		t.Fatalf("marshalData(nil) = %q, %v, want {}", raw, err)
	}
	// A typed nil keeps its JSON encoding, so it still decodes into a slice
	// or pointer on the client.
	var s []int
	raw, err = marshalData(s)
	if err != nil || string(raw) != "null" {
		t.Fatalf("marshalData(nil slice) = %q, %v, want null", raw, err)
	}
}

func TestMarshalDataError(t *testing.T) {
	if _, err := marshalData(make(chan int)); err == nil {
		t.Fatal("expected an error for an unencodable value")
	}
}

func TestEncodeLineIsSingleLine(t *testing.T) {
	v := Response{
		ID:   7,
		OK:   true,
		Data: json.RawMessage("{\n  \"text\": \"a\\nb\"\n}"),
	}
	line, err := encodeLine(v)
	if err != nil {
		t.Fatal(err)
	}
	if line[len(line)-1] != '\n' {
		t.Fatalf("line does not end with a newline: %q", line)
	}
	if bytes.Count(line, []byte("\n")) != 1 {
		t.Fatalf("line contains interior newlines: %q", line)
	}
	var back Response
	if err := json.Unmarshal(line, &back); err != nil {
		t.Fatal(err)
	}
	var data struct{ Text string }
	if err := json.Unmarshal(back.Data, &data); err != nil || data.Text != "a\nb" {
		t.Fatalf("round trip lost data: %q, %v", back.Data, err)
	}
}
