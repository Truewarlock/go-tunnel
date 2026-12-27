package proto

import (
	"encoding/json"
	"fmt"
	"io"
)

// Error codes carried by an ERROR frame.
const (
	CodeUnauthorized     = "unauthorized"
	CodeSubdomainTaken   = "subdomain_taken"
	CodeSubdomainInvalid = "subdomain_invalid"
	CodeLimitExceeded    = "limit_exceeded"
	CodeBadRequest       = "bad_request"
)

// Hello is the client's opening message.
type Hello struct {
	Token      string `json:"token"`
	Subdomain  string `json:"subdomain"`
	HostHeader string `json:"host_header"`
}

// Welcome accepts a client.
type Welcome struct {
	URL       string `json:"url"`
	Subdomain string `json:"subdomain"`
}

// Error rejects a client. It implements the error interface.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func (e *Error) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Message) }

// WriteMessage writes a handshake message as a JSON frame of type t.
func WriteMessage(w io.Writer, t Type, msg any) error {
	p, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return WriteFrame(w, Frame{Type: t, Payload: p})
}

// ReadHello reads the client's HELLO. It never includes the payload in errors,
// because the payload holds the token.
func ReadHello(r io.Reader) (Hello, error) {
	var h Hello
	f, err := ReadFrame(r)
	if err != nil {
		return h, err
	}
	if f.Type != TypeHello {
		return h, fmt.Errorf("proto: expected HELLO, got %v", f.Type)
	}
	if json.Unmarshal(f.Payload, &h) != nil {
		return Hello{}, fmt.Errorf("proto: malformed HELLO")
	}
	return h, nil
}

// ReadReply reads the server's answer to HELLO. A rejection is returned as *Error.
func ReadReply(r io.Reader) (Welcome, error) {
	var w Welcome
	f, err := ReadFrame(r)
	if err != nil {
		return w, err
	}
	switch f.Type {
	case TypeWelcome:
		if err := json.Unmarshal(f.Payload, &w); err != nil {
			return Welcome{}, fmt.Errorf("proto: malformed WELCOME: %w", err)
		}
		return w, nil
	case TypeError:
		e := new(Error)
		if err := json.Unmarshal(f.Payload, e); err != nil {
			return w, fmt.Errorf("proto: malformed ERROR: %w", err)
		}
		return w, e
	}
	return w, fmt.Errorf("proto: expected WELCOME or ERROR, got %v", f.Type)
}
