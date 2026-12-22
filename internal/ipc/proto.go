// Package ipc implements the protocol between the fespeed GUI and the
// fespeed service (spec 9): newline-delimited JSON over the named pipe
// \\.\pipe\fespeed. Requests carry an id and are answered by a response with
// the same id; the server also pushes events to every connected client.
package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// PipeName is the named pipe the service listens on.
const PipeName = `\\.\pipe\fespeed`

// PipeSDDL is the security descriptor of the pipe: full access for SYSTEM and
// administrators, read/write without FILE_CREATE_PIPE_INSTANCE for
// interactive users, so a user process cannot host an instance of the pipe.
const PipeSDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;0x0012019B;;;IU)"

// Error codes used by this package. Handlers may use any other code.
const (
	CodeInternal   = "internal"    // handler failed with a non-*Error error or panicked
	CodeBadRequest = "bad_request" // the request line is not a valid request
	CodeBadArgs    = "bad_args"    // the arguments of a command are invalid
	CodeUnknownCmd = "unknown_cmd" // the command is not known
)

// maxLineBytes bounds one request line read by the server. A client that
// sends a longer line is disconnected.
const maxLineBytes = 1 << 20

// maxResponseBytes bounds one line read by the client. Responses such as
// flows.list grow with the number of live flows, so the bound only guards
// against a runaway server.
const maxResponseBytes = 64 << 20

// ErrClosed is returned by Client.Call when the connection has ended.
var ErrClosed = errors.New("ipc: connection closed")

// ErrUntrustedServer is returned by Dial when the pipe server process does
// not pass the verify callback.
var ErrUntrustedServer = errors.New("ipc: pipe server is not the fespeed service")

// Request is one command sent by a client.
type Request struct {
	ID   int64           `json:"id"`
	Cmd  string          `json:"cmd"`
	Args json.RawMessage `json:"args,omitempty"`
}

// Response answers the Request with the same ID.
type Response struct {
	ID    int64           `json:"id"`
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data,omitempty"`
	Error *Error          `json:"error,omitempty"`
}

// Error is a coded error carried in a Response. Handlers return it to choose
// the code the client sees.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Error implements the error interface.
func (e *Error) Error() string {
	if e == nil {
		return "<nil>"
	}
	return e.Code + ": " + e.Message
}

// Errorf builds an *Error with a formatted message.
func Errorf(code, format string, a ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, a...)}
}

// Event is a message pushed by the server without a request.
type Event struct {
	Event string          `json:"event"`
	Data  json.RawMessage `json:"data"`
}

// HandlerFunc serves one command. The returned value is encoded as the
// response data; a nil value is sent as "data":{} (spec 9). An error that
// is (or wraps) an *Error keeps its code; any other error is reported with
// code "internal". ctx ends when the client disconnects or the server closes.
type HandlerFunc func(ctx context.Context, cmd string, args json.RawMessage) (any, error)

// wireMsg is the union of Response and Event used when decoding on the
// client, where both kinds arrive on the same stream.
type wireMsg struct {
	ID    int64           `json:"id"`
	OK    bool            `json:"ok"`
	Data  json.RawMessage `json:"data"`
	Error *Error          `json:"error"`
	Event string          `json:"event"`
}

// toError converts a handler error to the *Error sent to the client.
func toError(err error) *Error {
	var e *Error
	if errors.As(err, &e) && e != nil {
		return &Error{Code: e.Code, Message: e.Message}
	}
	return &Error{Code: CodeInternal, Message: err.Error()}
}

// marshalData encodes a handler result. A nil result is the empty object of
// spec 9; a typed nil keeps its JSON encoding (null), which decodes into any
// pointer, slice or map on the client.
func marshalData(v any) (json.RawMessage, error) {
	if v == nil {
		return json.RawMessage(`{}`), nil
	}
	return json.Marshal(v)
}

// encodeLine encodes v as a single line terminated by '\n'. encoding/json
// never emits raw newlines: strings escape them and embedded RawMessage
// values are compacted.
func encodeLine(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
