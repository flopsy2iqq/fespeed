package links

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

// Coalescing of change notifications: a signal follows the last event of a
// burst by watchDelay, and at most watchMaxWait after its first event.
const (
	watchDelay   = 300 * time.Millisecond
	watchMaxWait = time.Second
)

// Watcher reports interface, unicast address and route changes.
type Watcher struct {
	co      *coalescer
	ifCB    *winipcfg.InterfaceChangeCallback
	addrCB  *winipcfg.UnicastAddressChangeCallback
	routeCB *winipcfg.RouteChangeCallback

	closeOnce sync.Once
	closeErr  error
}

// Watch registers interface, unicast-address and route change callbacks
// (winipcfg, IPv4 and IPv6) and coalesces them (300 ms debounce, at most 1 s
// delay under a continuous stream) into Changes(). No signal is sent for the
// state at registration time; call List first.
func Watch() (*Watcher, error) {
	w := &Watcher{co: newCoalescer(watchDelay, watchMaxWait)}
	var err error
	w.ifCB, err = winipcfg.RegisterInterfaceChangeCallback(
		func(winipcfg.MibNotificationType, *winipcfg.MibIPInterfaceRow) { w.co.kick() })
	if err != nil {
		w.Close()
		return nil, fmt.Errorf("links: register interface change callback: %w", err)
	}
	w.addrCB, err = winipcfg.RegisterUnicastAddressChangeCallback(
		func(winipcfg.MibNotificationType, *winipcfg.MibUnicastIPAddressRow) { w.co.kick() })
	if err != nil {
		w.Close()
		return nil, fmt.Errorf("links: register address change callback: %w", err)
	}
	w.routeCB, err = winipcfg.RegisterRouteChangeCallback(
		func(winipcfg.MibNotificationType, *winipcfg.MibIPforwardRow2) { w.co.kick() })
	if err != nil {
		w.Close()
		return nil, fmt.Errorf("links: register route change callback: %w", err)
	}
	return w, nil
}

// Changes delivers one value after a burst of changes. The channel has
// capacity 1, so a slow reader sees one pending signal for any number of
// changes. It is never closed; after Close it simply stays silent.
func (w *Watcher) Changes() <-chan struct{} { return w.co.out }

// Close unregisters the callbacks. It is idempotent.
func (w *Watcher) Close() error {
	w.closeOnce.Do(func() {
		var errs []error
		if w.ifCB != nil {
			if err := w.ifCB.Unregister(); err != nil {
				errs = append(errs, fmt.Errorf("links: unregister interface change callback: %w", err))
			}
		}
		if w.addrCB != nil {
			if err := w.addrCB.Unregister(); err != nil {
				errs = append(errs, fmt.Errorf("links: unregister address change callback: %w", err))
			}
		}
		if w.routeCB != nil {
			if err := w.routeCB.Unregister(); err != nil {
				errs = append(errs, fmt.Errorf("links: unregister route change callback: %w", err))
			}
		}
		w.co.stop()
		w.closeErr = errors.Join(errs...)
	})
	return w.closeErr
}
