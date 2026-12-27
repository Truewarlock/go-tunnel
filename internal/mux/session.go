// Package mux carries many bidirectional streams over one connection.
//
// All state of a session and its streams is guarded by Session.mu, which is
// never held during network I/O. One goroutine reads frames and one writes
// them. Everything a stream wants to send is recorded as pending state on that
// stream; the writer visits streams with pending work in round-robin order.
// The reader therefore never waits for anything except the network.
package mux

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/Truewarlock/go-tunnel/internal/proto"
)

const (
	initialWindow   = 262144
	windowThreshold = 131072
	maxWindow       = math.MaxInt32
	maxDataFrame    = 32 * 1024
	maxSendBuffer   = 64 * 1024 // unsent bytes buffered per stream
	batchSize       = 64 * 1024 // the writer stops collecting frames at this size
	maxReplies      = 1024
)

var (
	ErrStreamReset   = errors.New("mux: stream reset")
	ErrStreamClosed  = fmt.Errorf("mux: stream closed: %w", net.ErrClosed)
	ErrSessionClosed = fmt.Errorf("mux: session closed: %w", net.ErrClosed)
	ErrProtocol      = errors.New("mux: protocol violation")
)

// Config tunes a session. Zero fields take their defaults.
type Config struct {
	PingInterval time.Duration // default 15s
	IdleTimeout  time.Duration // default 45s
	WriteTimeout time.Duration // default 30s
	MaxStreams   int           // default 1024
}

func (c Config) withDefaults() Config {
	if c.PingInterval <= 0 {
		c.PingInterval = 15 * time.Second
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = 45 * time.Second
	}
	if c.WriteTimeout <= 0 {
		c.WriteTimeout = 30 * time.Second
	}
	if c.MaxStreams <= 0 {
		c.MaxStreams = 1024
	}
	return c
}

// Session multiplexes streams over a connection.
type Session struct {
	conn   net.Conn
	cfg    Config
	server bool
	done   chan struct{}

	acceptReady chan struct{} // holds a token while acceptQueue may be non-empty

	mu          sync.Mutex
	wake        *sync.Cond // wakes the writer
	err         error      // non-nil once closed
	streams     map[uint32]*Stream
	lastID      uint32
	acceptQueue []*Stream
	replies     []proto.Frame // PONG and RESET frames queued by the reader
	ready       []*Stream     // streams with pending frames
	pings       uint64
	pingPending bool
}

// NewServer returns a session that opens streams.
func NewServer(conn net.Conn, cfg Config) *Session { return newSession(conn, cfg, true) }

// NewClient returns a session that accepts streams.
func NewClient(conn net.Conn, cfg Config) *Session { return newSession(conn, cfg, false) }

func newSession(conn net.Conn, cfg Config, server bool) *Session {
	s := &Session{
		conn:        conn,
		cfg:         cfg.withDefaults(),
		server:      server,
		done:        make(chan struct{}),
		acceptReady: make(chan struct{}, 1),
		streams:     make(map[uint32]*Stream),
	}
	s.wake = sync.NewCond(&s.mu)
	go s.readLoop()
	go s.writeLoop()
	go s.pingLoop()
	return s
}

// Open starts a stream. It does not wait for the peer.
func (s *Session) Open(ctx context.Context) (*Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case !s.server:
		return nil, errors.New("mux: only the server opens streams")
	case s.err != nil:
		return nil, s.err
	case s.lastID == math.MaxUint32:
		return nil, errors.New("mux: stream IDs exhausted")
	}
	s.lastID++
	st := s.addStream(s.lastID)
	st.openPending = true
	st.schedule()
	return st, nil
}

// Accept waits for the peer to open a stream.
func (s *Session) Accept(ctx context.Context) (*Stream, error) {
	if s.server {
		return nil, errors.New("mux: only the client accepts streams")
	}
	for {
		s.mu.Lock()
		if s.err != nil {
			defer s.mu.Unlock()
			return nil, s.err
		}
		if len(s.acceptQueue) > 0 {
			st := s.acceptQueue[0]
			s.acceptQueue = slices.Delete(s.acceptQueue, 0, 1)
			if len(s.acceptQueue) > 0 {
				s.signalAccept()
			}
			s.mu.Unlock()
			return st, nil
		}
		s.mu.Unlock()
		select {
		case <-s.acceptReady:
		case <-s.done:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// Close ends the session at once. Data not yet sent is lost.
func (s *Session) Close() error {
	s.shutdown(ErrSessionClosed)
	return nil
}

// Done is closed when the session ends.
func (s *Session) Done() <-chan struct{} { return s.done }

// Err returns why the session ended, or nil while it is running.
func (s *Session) Err() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.err
}

func (s *Session) shutdown(err error) {
	s.mu.Lock()
	if s.err != nil {
		s.mu.Unlock()
		return
	}
	s.err = err
	close(s.done)
	for _, st := range s.streams {
		st.stopTimers()
		st.wakeAll()
	}
	clear(s.streams)
	s.acceptQueue, s.replies, s.ready = nil, nil, nil
	s.wake.Broadcast()
	s.mu.Unlock()
	s.conn.Close()
}

// The methods below, up to the loops, require s.mu.

func (s *Session) addStream(id uint32) *Stream {
	st := &Stream{s: s, id: id, sendCredit: initialWindow, recvCredit: initialWindow}
	st.canRead = sync.NewCond(&s.mu)
	st.canWrite = sync.NewCond(&s.mu)
	s.streams[id] = st
	return st
}

func (s *Session) signalAccept() {
	select {
	case s.acceptReady <- struct{}{}:
	default:
	}
}

// reply queues a frame on behalf of the reader without blocking.
func (s *Session) reply(f proto.Frame) error {
	if len(s.replies) >= maxReplies {
		return fmt.Errorf("%w: too many frames that need a reply", ErrProtocol)
	}
	s.replies = append(s.replies, f)
	s.wake.Signal()
	return nil
}

func (s *Session) pingLoop() {
	t := time.NewTicker(s.cfg.PingInterval)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-t.C:
			s.mu.Lock()
			s.pingPending = true
			s.wake.Signal()
			s.mu.Unlock()
		}
	}
}

// idleReader fails when no byte arrives for the timeout.
type idleReader struct {
	conn    net.Conn
	timeout time.Duration
}

func (r idleReader) Read(p []byte) (int, error) {
	if err := r.conn.SetReadDeadline(time.Now().Add(r.timeout)); err != nil {
		return 0, err
	}
	n, err := r.conn.Read(p)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		err = fmt.Errorf("no data for %v: %w", r.timeout, err)
	}
	return n, err
}

func (s *Session) readLoop() {
	r := bufio.NewReaderSize(idleReader{s.conn, s.cfg.IdleTimeout}, batchSize)
	for {
		f, err := proto.ReadFrame(r)
		if err == io.EOF {
			err = errors.New("mux: connection closed by peer")
		} else if err != nil {
			err = fmt.Errorf("mux: read: %w", err)
		} else {
			err = s.handle(f)
		}
		if err != nil {
			s.shutdown(err)
			return
		}
	}
}

// handle processes one frame. An error ends the session.
func (s *Session) handle(f proto.Frame) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	switch f.Type {
	case proto.TypePing:
		return s.reply(proto.Frame{Type: proto.TypePong, Payload: f.Payload})
	case proto.TypePong:
		return nil
	case proto.TypeOpen:
		return s.handleOpen(f.StreamID)
	case proto.TypeData, proto.TypeWindow, proto.TypeFin, proto.TypeReset:
	default:
		return fmt.Errorf("%w: %v after the handshake", ErrProtocol, f.Type)
	}

	if f.StreamID > s.lastID {
		return fmt.Errorf("%w: %v for unopened stream %d", ErrProtocol, f.Type, f.StreamID)
	}
	st := s.streams[f.StreamID]
	if st == nil {
		return nil // already closed
	}
	switch f.Type {
	case proto.TypeData:
		n := len(f.Payload)
		if n > st.recvCredit || st.recvFin {
			return st.abort()
		}
		st.recvCredit -= n
		st.recvBuf.Write(f.Payload)
		st.canRead.Broadcast()
	case proto.TypeWindow:
		if int64(st.sendCredit)+int64(f.Credit()) > maxWindow {
			return st.abort()
		}
		st.sendCredit += int(f.Credit())
		st.canWrite.Broadcast()
	case proto.TypeFin:
		st.recvFin = true
		st.canRead.Broadcast()
		st.removeIfFinished()
	case proto.TypeReset:
		st.terminate()
	}
	return nil
}

func (s *Session) handleOpen(id uint32) error {
	if s.server {
		return fmt.Errorf("%w: OPEN from the client", ErrProtocol)
	}
	if id <= s.lastID {
		return fmt.Errorf("%w: OPEN %d after %d", ErrProtocol, id, s.lastID)
	}
	s.lastID = id
	if len(s.streams) >= s.cfg.MaxStreams {
		return s.reply(proto.Frame{Type: proto.TypeReset, StreamID: id})
	}
	s.acceptQueue = append(s.acceptQueue, s.addStream(id))
	s.signalAccept()
	return nil
}

func (s *Session) writeLoop() {
	buf := make([]byte, 0, batchSize+maxDataFrame+4*proto.HeaderSize)
	for {
		var err error
		buf, err = s.nextBatch(buf[:0])
		if err == nil {
			err = s.conn.SetWriteDeadline(time.Now().Add(s.cfg.WriteTimeout))
		}
		if err == nil {
			_, err = s.conn.Write(buf)
		}
		if err != nil {
			s.shutdown(fmt.Errorf("mux: write: %w", err))
			return
		}
	}
}

// nextBatch waits for pending frames and encodes some of them into buf.
func (s *Session) nextBatch(buf []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.err == nil && len(s.replies) == 0 && !s.pingPending && len(s.ready) == 0 {
		s.wake.Wait()
	}
	if s.err != nil {
		return buf, s.err
	}
	var err error
	for _, f := range s.replies {
		if buf, err = proto.AppendFrame(buf, f); err != nil {
			return buf, err
		}
	}
	s.replies = s.replies[:0]
	if s.pingPending {
		s.pingPending = false
		s.pings++
		ping := proto.Frame{Type: proto.TypePing, Payload: binary.BigEndian.AppendUint64(nil, s.pings)}
		if buf, err = proto.AppendFrame(buf, ping); err != nil {
			return buf, err
		}
	}
	for len(s.ready) > 0 && len(buf) < batchSize {
		st := s.ready[0]
		s.ready[0] = nil
		s.ready = s.ready[1:]
		st.scheduled = false
		if buf, err = st.appendPending(buf); err != nil {
			return buf, err
		}
	}
	return buf, nil
}
