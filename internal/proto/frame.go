// Package proto implements the tunnel wire format: a 12-byte big-endian header
// followed by a payload, plus the JSON handshake messages.
package proto

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	Version    = 1
	HeaderSize = 12
	MaxPayload = 65536
	MaxHello   = 4096
	pingSize   = 8
	windowSize = 4
)

// Type identifies the kind of a frame.
type Type uint8

const (
	TypeHello   Type = 1
	TypeWelcome Type = 2
	TypeError   Type = 3
	TypeOpen    Type = 4
	TypeData    Type = 5
	TypeWindow  Type = 6
	TypeFin     Type = 7
	TypeReset   Type = 8
	TypePing    Type = 9
	TypePong    Type = 10
)

var typeNames = [...]string{
	TypeHello: "HELLO", TypeWelcome: "WELCOME", TypeError: "ERROR", TypeOpen: "OPEN", TypeData: "DATA",
	TypeWindow: "WINDOW", TypeFin: "FIN", TypeReset: "RESET", TypePing: "PING", TypePong: "PONG",
}

func (t Type) String() string {
	if t >= TypeHello && t <= TypePong {
		return typeNames[t]
	}
	return fmt.Sprintf("Type(%d)", uint8(t))
}

// Errors reported for malformed frames. Each one is fatal to the session.
var (
	ErrVersion  = errors.New("proto: unsupported version")
	ErrFlags    = errors.New("proto: nonzero flags")
	ErrType     = errors.New("proto: unknown frame type")
	ErrStreamID = errors.New("proto: invalid stream ID for frame type")
	ErrLength   = errors.New("proto: invalid payload length for frame type")
	ErrCredit   = errors.New("proto: zero window credit")
)

// Frame is one protocol frame.
type Frame struct {
	Type     Type
	StreamID uint32
	Payload  []byte
}

// Window returns a WINDOW frame granting credit bytes.
func Window(streamID, credit uint32) Frame {
	return Frame{TypeWindow, streamID, binary.BigEndian.AppendUint32(nil, credit)}
}

// Credit returns the credit carried by a valid WINDOW frame.
func (f Frame) Credit() uint32 { return binary.BigEndian.Uint32(f.Payload) }

// check validates everything about a frame that its header determines.
func check(t Type, streamID, length uint32) error {
	if t < TypeHello || t > TypePong {
		return fmt.Errorf("%w: %d", ErrType, uint8(t))
	}
	onStream := t >= TypeOpen && t <= TypeReset
	if onStream != (streamID != 0) {
		return fmt.Errorf("%w: %v on stream %d", ErrStreamID, t, streamID)
	}
	var lo, hi uint32
	switch t {
	case TypeHello:
		lo, hi = 1, MaxHello
	case TypeWelcome, TypeError, TypeData:
		lo, hi = 1, MaxPayload
	case TypeWindow:
		lo, hi = windowSize, windowSize
	case TypePing, TypePong:
		lo, hi = pingSize, pingSize
	}
	if length < lo || length > hi {
		return fmt.Errorf("%w: %v with %d bytes", ErrLength, t, length)
	}
	return nil
}

func checkPayload(t Type, p []byte) error {
	if t == TypeWindow && binary.BigEndian.Uint32(p) == 0 {
		return ErrCredit
	}
	return nil
}

// ReadFrame reads and validates one frame. It returns io.EOF only if the
// input ends between frames. The payload is not allocated until the header,
// including the length, has been accepted.
func ReadFrame(r io.Reader) (Frame, error) {
	var h [HeaderSize]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return Frame{}, err
	}
	if h[0] != Version {
		return Frame{}, fmt.Errorf("%w: %d", ErrVersion, h[0])
	}
	if flags := binary.BigEndian.Uint16(h[2:]); flags != 0 {
		return Frame{}, fmt.Errorf("%w: %#04x", ErrFlags, flags)
	}
	f := Frame{Type: Type(h[1]), StreamID: binary.BigEndian.Uint32(h[4:])}
	length := binary.BigEndian.Uint32(h[8:])
	if err := check(f.Type, f.StreamID, length); err != nil {
		return Frame{}, err
	}
	if length == 0 {
		return f, nil
	}
	f.Payload = make([]byte, length)
	if _, err := io.ReadFull(r, f.Payload); err != nil {
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return Frame{}, err
	}
	if err := checkPayload(f.Type, f.Payload); err != nil {
		return Frame{}, err
	}
	return f, nil
}

// AppendFrame validates f and appends its encoding to b.
func AppendFrame(b []byte, f Frame) ([]byte, error) {
	if len(f.Payload) > MaxPayload {
		return b, fmt.Errorf("%w: %v with %d bytes", ErrLength, f.Type, len(f.Payload))
	}
	if err := check(f.Type, f.StreamID, uint32(len(f.Payload))); err != nil {
		return b, err
	}
	if err := checkPayload(f.Type, f.Payload); err != nil {
		return b, err
	}
	b = append(b, Version, byte(f.Type), 0, 0)
	b = binary.BigEndian.AppendUint32(b, f.StreamID)
	b = binary.BigEndian.AppendUint32(b, uint32(len(f.Payload)))
	return append(b, f.Payload...), nil
}

// WriteFrame validates f and writes it with a single Write call.
func WriteFrame(w io.Writer, f Frame) error {
	b, err := AppendFrame(make([]byte, 0, HeaderSize+len(f.Payload)), f)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}
