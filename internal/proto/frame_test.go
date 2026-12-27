package proto

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

func raw(version, typ byte, flags uint16, id, length uint32, payload []byte) []byte {
	b := []byte{version, typ}
	b = binary.BigEndian.AppendUint16(b, flags)
	b = binary.BigEndian.AppendUint32(b, id)
	b = binary.BigEndian.AppendUint32(b, length)
	return append(b, payload...)
}

func validFrames() []Frame {
	return []Frame{
		{TypeHello, 0, []byte(`{}`)},
		{TypeHello, 0, make([]byte, MaxHello)},
		{TypeWelcome, 0, []byte(`{}`)},
		{TypeError, 0, []byte(`{}`)},
		{TypeOpen, 1, nil},
		{TypeData, 1, []byte{0}},
		{TypeData, 1<<32 - 1, bytes.Repeat([]byte("x"), MaxPayload)},
		Window(7, 1),
		Window(7, 1<<32-1),
		{TypeFin, 2, nil},
		{TypeReset, 3, nil},
		{TypePing, 0, []byte("12345678")},
		{TypePong, 0, []byte("12345678")},
	}
}

func TestRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	for _, f := range validFrames() {
		if err := WriteFrame(&buf, f); err != nil {
			t.Fatalf("write %v: %v", f.Type, err)
		}
	}
	for _, want := range validFrames() {
		got, err := ReadFrame(&buf)
		if err != nil {
			t.Fatalf("read %v: %v", want.Type, err)
		}
		if got.Type != want.Type || got.StreamID != want.StreamID || !bytes.Equal(got.Payload, want.Payload) {
			t.Errorf("%v did not round-trip", want.Type)
		}
	}
	if _, err := ReadFrame(&buf); err != io.EOF {
		t.Errorf("at end: got %v, want io.EOF", err)
	}
}

func TestEncoding(t *testing.T) {
	got, err := AppendFrame(nil, Frame{TypeData, 0x01020304, []byte("hi")})
	want := []byte{1, 5, 0, 0, 1, 2, 3, 4, 0, 0, 0, 2, 'h', 'i'}
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("got %v, %v; want %v", got, err, want)
	}
}

func TestReadRejects(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want error
	}{
		{"version 0", raw(0, 9, 0, 0, 8, make([]byte, 8)), ErrVersion},
		{"version 2", raw(2, 9, 0, 0, 8, make([]byte, 8)), ErrVersion},
		{"flags low", raw(1, 9, 1, 0, 8, make([]byte, 8)), ErrFlags},
		{"flags high", raw(1, 9, 0x8000, 0, 8, make([]byte, 8)), ErrFlags},
		{"type 0", raw(1, 0, 0, 0, 0, nil), ErrType},
		{"type 11", raw(1, 11, 0, 0, 0, nil), ErrType},
		{"zero credit", raw(1, 6, 0, 1, 4, make([]byte, 4)), ErrCredit},
		{"empty", nil, io.EOF},
		{"short header", raw(1, 9, 0, 0, 8, nil)[:5], io.ErrUnexpectedEOF},
		{"missing payload", raw(1, 9, 0, 0, 8, nil), io.ErrUnexpectedEOF},
		{"short payload", raw(1, 9, 0, 0, 8, []byte("123")), io.ErrUnexpectedEOF},
	}
	for typ := TypeHello; typ <= TypePong; typ++ {
		id, badID := uint32(0), uint32(1)
		if typ >= TypeOpen && typ <= TypeReset {
			id, badID = 1, 0
		}
		var lengths []uint32
		switch typ {
		case TypeHello:
			lengths = []uint32{0, MaxHello + 1}
		case TypeWelcome, TypeError, TypeData:
			lengths = []uint32{0, MaxPayload + 1, 1<<32 - 1}
		case TypeWindow:
			lengths = []uint32{0, 3, 5}
		case TypePing, TypePong:
			lengths = []uint32{0, 7, 9}
		default:
			lengths = []uint32{1, 1<<32 - 1}
		}
		add := func(name string, id, n uint32, want error) {
			tests = append(tests, struct {
				name string
				in   []byte
				want error
			}{typ.String() + " " + name, raw(1, byte(typ), 0, id, n, nil), want})
		}
		add("bad stream ID", badID, 0, ErrStreamID)
		for _, n := range lengths {
			add("bad length", id, n, ErrLength)
		}
	}
	for _, tt := range tests {
		if _, err := ReadFrame(bytes.NewReader(tt.in)); !errors.Is(err, tt.want) {
			t.Errorf("%s: got %v, want %v", tt.name, err, tt.want)
		}
	}
}

func TestWriteRejects(t *testing.T) {
	for _, f := range []Frame{
		{TypeData, 1, nil},
		{TypeData, 1, make([]byte, MaxPayload+1)},
		{TypeData, 0, []byte("x")},
		{TypeOpen, 1, []byte("x")},
		{TypePing, 0, []byte("x")},
		{TypeHello, 0, make([]byte, MaxHello+1)},
		{99, 0, nil},
		Window(1, 0),
	} {
		var buf bytes.Buffer
		if err := WriteFrame(&buf, f); err == nil || buf.Len() != 0 {
			t.Errorf("%v: err=%v, wrote %d bytes", f.Type, err, buf.Len())
		}
	}
}

// headerOnly fails the test if anything is read past the header.
type headerOnly struct {
	t *testing.T
	r io.Reader
}

func (h headerOnly) Read(p []byte) (int, error) {
	n, err := h.r.Read(p)
	if err == io.EOF {
		h.t.Error("read past the header of an oversized frame")
	}
	return n, err
}

func TestLengthRejectedBeforePayload(t *testing.T) {
	in := raw(1, byte(TypeData), 0, 1, 1<<32-1, nil)
	if _, err := ReadFrame(headerOnly{t, bytes.NewReader(in)}); !errors.Is(err, ErrLength) {
		t.Fatalf("got %v, want ErrLength", err)
	}
	r := bytes.NewReader(in)
	allocated := testing.Benchmark(func(b *testing.B) {
		b.ReportAllocs()
		for range b.N {
			r.Reset(in)
			ReadFrame(r)
		}
	}).AllocedBytesPerOp()
	if allocated > 4096 {
		t.Errorf("allocated %d bytes for a rejected frame", allocated)
	}
}

func TestHandshake(t *testing.T) {
	var buf bytes.Buffer
	hello := Hello{"secret-token", "demo", "localhost"}
	if err := WriteMessage(&buf, TypeHello, hello); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadHello(&buf); err != nil || got != hello {
		t.Fatalf("hello: got %+v, %v", got, err)
	}
	welcome := Welcome{"https://demo.example.com", "demo"}
	if err := WriteMessage(&buf, TypeWelcome, welcome); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadReply(&buf); err != nil || got != welcome {
		t.Fatalf("welcome: got %+v, %v", got, err)
	}
	if err := WriteMessage(&buf, TypeError, &Error{CodeUnauthorized, "no"}); err != nil {
		t.Fatal(err)
	}
	var e *Error
	if _, err := ReadReply(&buf); !errors.As(err, &e) || e.Code != CodeUnauthorized {
		t.Fatalf("error: got %v", err)
	}
}

func TestHandshakeRejects(t *testing.T) {
	var buf bytes.Buffer
	WriteFrame(&buf, Frame{TypeHello, 0, []byte(`{"token":"secret-token",]`)})
	if _, err := ReadHello(&buf); err == nil || strings.Contains(err.Error(), "secret-token") {
		t.Errorf("malformed HELLO: got %v", err)
	}
	ping := Frame{TypePing, 0, make([]byte, 8)}
	WriteFrame(&buf, ping)
	if _, err := ReadHello(&buf); err == nil {
		t.Error("PING accepted as HELLO")
	}
	WriteFrame(&buf, ping)
	if _, err := ReadReply(&buf); err == nil {
		t.Error("PING accepted as a reply")
	}
	if err := WriteMessage(&buf, TypeHello, Hello{Token: strings.Repeat("x", MaxHello)}); !errors.Is(err, ErrLength) {
		t.Errorf("oversized HELLO: got %v", err)
	}
}

func FuzzReadFrame(f *testing.F) {
	for _, fr := range validFrames() {
		if len(fr.Payload) <= MaxHello {
			b, _ := AppendFrame(nil, fr)
			f.Add(b)
		}
	}
	f.Add(raw(1, byte(TypeData), 0, 1, 1<<32-1, nil))
	f.Fuzz(func(t *testing.T, in []byte) {
		r := bytes.NewReader(in)
		fr, err := ReadFrame(r)
		if err != nil {
			return
		}
		out, err := AppendFrame(nil, fr)
		if err != nil {
			t.Fatalf("accepted frame does not encode: %v", err)
		}
		if consumed := in[:len(in)-r.Len()]; !bytes.Equal(out, consumed) {
			t.Fatalf("re-encoding differs: %x != %x", out, consumed)
		}
	})
}
