package gui

import "sync"

// Title and text of the hint shown once, the first time the user closes the
// window (spec 8, "Трей": «При первом закрытии — однократная подсказка, что
// fespeed продолжает работать»).
const (
	closeHintTitle = "fespeed"
	closeHintText  = "fespeed продолжает работать: значок остался в трее рядом с часами.\n\n" +
		"Щелчок по значку открывает окно. Пункт «Закрыть окно» в меню значка закрывает окно " +
		"вместе со значком, а служба fespeed работает и без них."
)

// closeHint shows the hint at most once per process, and only when take
// reports that this account has not seen it yet (take also records that it
// has now). show runs on its own goroutine so closing the window never waits
// for the hint to be dismissed. closed is safe for concurrent use.
type closeHint struct {
	once sync.Once
	take func() bool
	show func()
}

// closed is called whenever the window is closed to the tray.
func (h *closeHint) closed() {
	h.once.Do(func() {
		if h.take() {
			go h.show()
		}
	})
}
