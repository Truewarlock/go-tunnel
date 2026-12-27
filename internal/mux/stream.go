package mux

import (
	"bytes"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/Truewarlock/go-tunnel/internal/proto"
)

// Stream is one bidirectional byte stream. It implements net.Conn.
type Stream struct {
	s  *Session
	id uint32

	// All fields below are guarded by s.mu.
	canRead, canWrite           *sync.Cond
	readDeadline, writeDeadline deadline

	closed bool // Close was called
	reset  bool // RESET was sent or received

	recvBuf    bytes.Buffer
	recvCredit int // bytes the peer may still send
	consumed   int // bytes read but not yet returned as credit
	recvFin    bool

	sendBuf    bytes.Buffer // already paid for with credit
	sendCredit int
	writing    bool // a Write call is in progress
	sendFin    bool // no more writes; FIN follows sendBuf

	// Frames for the writer goroutine, besides sendBuf.
	scheduled     bool // in s.ready
	openPending   bool
	resetPending  bool
	finSent       bool
	windowPending uint32
}

var _ net.Conn = (*Stream)(nil)

// Read implements net.Conn. It returns io.EOF after the peer's FIN.
func (st *Stream) Read(p []byte) (int, error) {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		switch {
		case st.closed:
			return 0, ErrStreamClosed
		case st.reset:
			return 0, ErrStreamReset
		case st.readDeadline.expired:
			return 0, os.ErrDeadlineExceeded
		case len(p) == 0:
			return 0, nil
		case st.recvBuf.Len() > 0:
			n, _ := st.recvBuf.Read(p)
			st.returnCredit(n)
			return n, nil
		case st.recvFin:
			return 0, io.EOF
		case s.err != nil:
			return 0, s.err
		}
		st.canRead.Wait()
	}
}

func (st *Stream) returnCredit(n int) {
	st.consumed += n
	if st.consumed < windowThreshold || st.recvFin || st.s.err != nil {
		return
	}
	st.recvCredit += st.consumed
	st.windowPending += uint32(st.consumed)
	st.consumed = 0
	st.schedule()
}

// Write implements net.Conn. It returns once all of p is buffered or sent.
func (st *Stream) Write(p []byte) (int, error) {
	s := st.s
	s.mu.Lock()
	defer s.mu.Unlock()
	// Keep concurrent calls from interleaving their data.
	for st.writing {
		if err := st.writeErr(); err != nil {
			return 0, err
		}
		st.canWrite.Wait()
	}
	st.writing = true
	defer func() {
		st.writing = false
		st.canWrite.Broadcast()
	}()

	written := 0
	for {
		if err := st.writeErr(); err != nil {
			return written, err
		}
		if len(p) == 0 {
			return written, nil
		}
		n := min(len(p), st.sendCredit, maxSendBuffer-st.sendBuf.Len())
		if n <= 0 {
			st.canWrite.Wait()
			continue
		}
		st.sendBuf.Write(p[:n])
		st.sendCredit -= n
		p = p[n:]
		written += n
		st.schedule()
	}
}

func (st *Stream) writeErr() error {
	switch {
	case st.closed:
		return ErrStreamClosed
	case st.reset:
		return ErrStreamReset
	case st.sendFin:
		return ErrStreamClosed
	case st.s.err != nil:
		return st.s.err
	case st.writeDeadline.expired:
		return os.ErrDeadlineExceeded
	}
	return nil
}

// CloseWrite sends FIN after any buffered data. Reads continue to work.
func (st *Stream) CloseWrite() error {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	switch {
	case st.closed:
		return ErrStreamClosed
	case st.reset:
		return ErrStreamReset
	case st.sendFin:
		return nil
	case st.s.err != nil:
		return st.s.err
	}
	st.finish()
	return nil
}

func (st *Stream) finish() {
	if !st.sendFin {
		st.sendFin = true
		st.schedule()
		st.canWrite.Broadcast()
	}
}

// Close releases the stream. If the peer has finished sending and everything
// was read, it ends cleanly with FIN; otherwise it sends RESET.
func (st *Stream) Close() error {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	if st.closed {
		return nil
	}
	st.closed = true
	if !st.reset && st.s.err == nil {
		if st.recvFin && st.recvBuf.Len() == 0 {
			st.finish()
		} else {
			st.sendReset()
		}
	}
	st.recvBuf = bytes.Buffer{}
	st.stopTimers()
	st.wakeAll()
	return nil
}

// Reset aborts both directions and discards buffered data.
func (st *Stream) Reset() error {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	if !st.reset && st.s.err == nil {
		st.sendReset()
	}
	return nil
}

func (st *Stream) LocalAddr() net.Addr  { return st.s.conn.LocalAddr() }
func (st *Stream) RemoteAddr() net.Addr { return st.s.conn.RemoteAddr() }

func (st *Stream) SetDeadline(t time.Time) error      { return st.setDeadlines(t, true, true) }
func (st *Stream) SetReadDeadline(t time.Time) error  { return st.setDeadlines(t, true, false) }
func (st *Stream) SetWriteDeadline(t time.Time) error { return st.setDeadlines(t, false, true) }

func (st *Stream) setDeadlines(t time.Time, read, write bool) error {
	st.s.mu.Lock()
	defer st.s.mu.Unlock()
	if st.closed {
		return ErrStreamClosed
	}
	if read {
		st.readDeadline.set(t, st.canRead)
	}
	if write {
		st.writeDeadline.set(t, st.canWrite)
	}
	return nil
}

// deadline marks itself expired and wakes waiters when its time passes.
type deadline struct {
	timer   *time.Timer
	expired bool
}

// set requires the session mutex, which is also cond.L.
func (d *deadline) set(t time.Time, cond *sync.Cond) {
	d.stop()
	d.expired = false
	if !t.IsZero() {
		if wait := time.Until(t); wait <= 0 {
			d.expired = true
		} else {
			var timer *time.Timer
			timer = time.AfterFunc(wait, func() {
				cond.L.Lock()
				defer cond.L.Unlock()
				if d.timer == timer { // not replaced in the meantime
					d.expired = true
					cond.Broadcast()
				}
			})
			d.timer = timer
		}
	}
	cond.Broadcast()
}

func (d *deadline) stop() {
	if d.timer != nil {
		d.timer.Stop()
		d.timer = nil
	}
}

// The methods below require s.mu.

func (st *Stream) stopTimers() {
	st.readDeadline.stop()
	st.writeDeadline.stop()
}

func (st *Stream) wakeAll() {
	st.canRead.Broadcast()
	st.canWrite.Broadcast()
}

// schedule tells the writer that the stream has pending frames.
func (st *Stream) schedule() {
	if !st.scheduled {
		st.scheduled = true
		st.s.ready = append(st.s.ready, st)
		st.s.wake.Signal()
	}
}

// terminate ends both directions locally and forgets the stream.
func (st *Stream) terminate() {
	st.reset = true
	st.recvBuf = bytes.Buffer{}
	st.sendBuf = bytes.Buffer{}
	st.stopTimers()
	st.wakeAll()
	delete(st.s.streams, st.id)
	if i := slices.Index(st.s.acceptQueue, st); i >= 0 {
		st.s.acceptQueue = slices.Delete(st.s.acceptQueue, i, i+1)
	}
}

// sendReset terminates the stream and leaves RESET to the writer, after OPEN.
func (st *Stream) sendReset() {
	if st.s.streams[st.id] == st {
		st.resetPending = true
		st.schedule()
	}
	st.terminate()
}

// abort terminates the stream because the peer broke its rules.
func (st *Stream) abort() error {
	st.terminate()
	return st.s.reply(proto.Frame{Type: proto.TypeReset, StreamID: st.id})
}

func (st *Stream) removeIfFinished() {
	if st.finSent && st.recvFin {
		delete(st.s.streams, st.id)
	}
}

// appendPending encodes the stream's next frames, with at most one DATA frame.
func (st *Stream) appendPending(buf []byte) ([]byte, error) {
	var err error
	add := func(f proto.Frame) {
		if err == nil {
			buf, err = proto.AppendFrame(buf, f)
		}
	}
	if st.openPending {
		st.openPending = false
		add(proto.Frame{Type: proto.TypeOpen, StreamID: st.id})
	}
	if st.resetPending {
		st.resetPending = false
		add(proto.Frame{Type: proto.TypeReset, StreamID: st.id})
	}
	if st.reset {
		return buf, err
	}
	if st.windowPending > 0 {
		add(proto.Window(st.id, st.windowPending))
		st.windowPending = 0
	}
	if st.sendBuf.Len() > 0 {
		add(proto.Frame{Type: proto.TypeData, StreamID: st.id, Payload: st.sendBuf.Next(maxDataFrame)})
		st.canWrite.Broadcast()
	}
	if st.sendBuf.Len() > 0 {
		st.schedule()
	} else if st.sendFin && !st.finSent {
		st.finSent = true
		add(proto.Frame{Type: proto.TypeFin, StreamID: st.id})
		st.removeIfFinished()
	}
	return buf, err
}
