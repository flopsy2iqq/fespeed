package tun

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// fakeSession imitates a Wintun session: a packet queue plus a manual-reset
// read event that is reset when the queue runs dry, like the driver does.
type fakeSession struct {
	mu       sync.Mutex
	queue    [][]byte
	event    windows.Handle
	released int
	sent     [][]byte
	allocErr error
	recvErr  error
	ended    atomic.Int32
}

func newFakeSession(t *testing.T) *fakeSession {
	t.Helper()
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatalf("CreateEvent: %v", err)
	}
	t.Cleanup(func() { windows.CloseHandle(ev) })
	return &fakeSession{event: ev}
}

func (f *fakeSession) push(p []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queue = append(f.queue, p)
	windows.SetEvent(f.event)
}

func (f *fakeSession) ReceivePacket() ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.recvErr != nil {
		return nil, f.recvErr
	}
	if len(f.queue) == 0 {
		windows.ResetEvent(f.event)
		return nil, windows.ERROR_NO_MORE_ITEMS
	}
	p := f.queue[0]
	f.queue = f.queue[1:]
	return p, nil
}

func (f *fakeSession) ReleaseReceivePacket([]byte) {
	f.mu.Lock()
	f.released++
	f.mu.Unlock()
}

func (f *fakeSession) AllocateSendPacket(n int) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.allocErr != nil {
		return nil, f.allocErr
	}
	return make([]byte, n), nil
}

func (f *fakeSession) SendPacket(p []byte) {
	f.mu.Lock()
	f.sent = append(f.sent, p)
	f.mu.Unlock()
}

func (f *fakeSession) ReadWaitEvent() windows.Handle { return f.event }

func (f *fakeSession) End() { f.ended.Add(1) }

type fakeAdapter struct {
	closed atomic.Int32
	err    error
}

func (a *fakeAdapter) Close() error { a.closed.Add(1); return a.err }

func newTestDevice(t *testing.T) (*Device, *fakeSession, *fakeAdapter) {
	t.Helper()
	sess := newFakeSession(t)
	ad := &fakeAdapter{}
	d, err := newDevice(sess, ad, netip.MustParsePrefix("172.19.0.0/30"), 1400, 0x1234)
	if err != nil {
		t.Fatalf("newDevice: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	return d, sess, ad
}

func TestDeviceAccessors(t *testing.T) {
	d, _, _ := newTestDevice(t)
	if d.Addr().String() != "172.19.0.1" || d.DNSAddr().String() != "172.19.0.2" {
		t.Fatalf("Addr/DNSAddr = %s/%s", d.Addr(), d.DNSAddr())
	}
	if d.Prefix().String() != "172.19.0.0/30" || d.LUID() != 0x1234 || d.MTU() != 1400 {
		t.Fatalf("Prefix/LUID/MTU = %s/%#x/%d", d.Prefix(), d.LUID(), d.MTU())
	}
}

func TestDeviceReadPacketCopiesAndReleases(t *testing.T) {
	d, sess, _ := newTestDevice(t)
	pkt := []byte{0x45, 0, 0, 20, 1, 2, 3, 4}
	sess.push(pkt)
	buf := make([]byte, 1500)
	n, err := d.ReadPacket(buf)
	if err != nil {
		t.Fatalf("ReadPacket: %v", err)
	}
	if !bytes.Equal(buf[:n], pkt) {
		t.Fatalf("ReadPacket = %x, want %x", buf[:n], pkt)
	}
	sess.mu.Lock()
	released := sess.released
	sess.mu.Unlock()
	if released != 1 {
		t.Fatalf("released %d packets, want 1", released)
	}
}

func TestDeviceReadPacketBlocksUntilPacket(t *testing.T) {
	d, sess, _ := newTestDevice(t)
	got := make(chan []byte, 1)
	go func() {
		buf := make([]byte, 1500)
		n, err := d.ReadPacket(buf)
		if err != nil {
			got <- nil
			return
		}
		got <- buf[:n]
	}()
	select {
	case <-got:
		t.Fatal("ReadPacket returned without a packet")
	case <-time.After(50 * time.Millisecond):
	}
	sess.push([]byte{1, 2, 3})
	select {
	case p := <-got:
		if !bytes.Equal(p, []byte{1, 2, 3}) {
			t.Fatalf("ReadPacket = %x", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadPacket did not wake up")
	}
}

func TestDeviceCloseUnblocksRead(t *testing.T) {
	d, sess, ad := newTestDevice(t)
	errc := make(chan error, 1)
	go func() {
		_, err := d.ReadPacket(make([]byte, 1500))
		errc <- err
	}()
	time.Sleep(30 * time.Millisecond)
	if err := d.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	select {
	case err := <-errc:
		if !errors.Is(err, os.ErrClosed) {
			t.Fatalf("ReadPacket after Close = %v, want os.ErrClosed", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadPacket still blocked after Close")
	}
	if err := d.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if sess.ended.Load() != 1 || ad.closed.Load() != 1 {
		t.Fatalf("session ended %d times, adapter closed %d times; want 1 and 1", sess.ended.Load(), ad.closed.Load())
	}
	if _, err := d.ReadPacket(make([]byte, 10)); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("ReadPacket on closed device = %v", err)
	}
	if err := d.WritePacket([]byte{1}); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("WritePacket on closed device = %v", err)
	}
	if err := d.RemoveCaptureRoutes(); err != nil {
		t.Fatalf("RemoveCaptureRoutes on closed device = %v, want nil (routes vanish with the adapter)", err)
	}
	if err := d.AddCaptureRoutes(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("AddCaptureRoutes on closed device = %v", err)
	}
}

func TestDeviceCloseIgnoresAdapterCloseResult(t *testing.T) {
	// WintunCloseAdapter returns VOID; the error wintun-go derives from the
	// stale RAX/GetLastError means nothing and must not fail Close.
	d, sess, ad := newTestDevice(t)
	ad.err = windows.ERROR_NO_MORE_ITEMS
	if err := d.Close(); err != nil {
		t.Fatalf("Close = %v, want nil", err)
	}
	if sess.ended.Load() != 1 || ad.closed.Load() != 1 {
		t.Fatalf("session ended %d times, adapter closed %d times; want 1 and 1", sess.ended.Load(), ad.closed.Load())
	}
}

func TestDeviceReadHandleEOF(t *testing.T) {
	d, sess, _ := newTestDevice(t)
	sess.recvErr = windows.ERROR_HANDLE_EOF
	if _, err := d.ReadPacket(make([]byte, 10)); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("ReadPacket = %v, want os.ErrClosed", err)
	}
}

func TestDeviceWritePacket(t *testing.T) {
	d, sess, _ := newTestDevice(t)
	pkt := []byte{0x45, 9, 8, 7}
	if err := d.WritePacket(pkt); err != nil {
		t.Fatalf("WritePacket: %v", err)
	}
	pkt[1] = 0 // the device must have copied the packet
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if len(sess.sent) != 1 || !bytes.Equal(sess.sent[0], []byte{0x45, 9, 8, 7}) {
		t.Fatalf("sent = %x", sess.sent)
	}
}

func TestDeviceWriteDropsWhenRingFull(t *testing.T) {
	d, sess, _ := newTestDevice(t)
	sess.allocErr = windows.ERROR_BUFFER_OVERFLOW
	if err := d.WritePacket([]byte{1, 2}); err != nil {
		t.Fatalf("WritePacket with full ring = %v, want nil (drop)", err)
	}
	if len(sess.sent) != 0 {
		t.Fatalf("sent = %x, want nothing", sess.sent)
	}
}

func TestDeviceConcurrentUseAndClose(t *testing.T) {
	d, sess, _ := newTestDevice(t)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			buf := make([]byte, 64)
			for {
				if _, err := d.ReadPacket(buf); err != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			for {
				if err := d.WritePacket([]byte{1, 2, 3}); err != nil {
					return
				}
				sess.push([]byte{4, 5, 6})
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	d.Close()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("readers or writers still running after Close")
	}
}
