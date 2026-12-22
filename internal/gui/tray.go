package gui

import (
	"fmt"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// trayLevel selects the tray icon (spec 8, "Трей").
type trayLevel int

const (
	trayOff       trayLevel = iota // grey: interception switched off
	trayPaused                     // grey with an amber dot: automatic pause
	trayNoService                  // grey with a red dot: no usable service
	trayDown                       // red: no source is Up or Limited
	trayPartial                    // yellow: one source Up, or only Limited ones
	trayOK                         // green: two or more sources Up
)

func (l trayLevel) String() string {
	switch l {
	case trayOff:
		return "off"
	case trayPaused:
		return "paused"
	case trayNoService:
		return "no-service"
	case trayDown:
		return "down"
	case trayPartial:
		return "partial"
	case trayOK:
		return "ok"
	}
	return fmt.Sprintf("trayLevel(%d)", int(l))
}

// trayView is everything the tray shows for one state.
type trayView struct {
	Level      trayLevel
	Tooltip    string
	PowerLabel string     // «Включить» or «Выключить»
	Controls   bool       // power and mode items are usable
	Mode       model.Mode // checked mode item
}

// Tray menu labels.
const (
	menuPowerOn  = "Включить"
	menuPowerOff = "Выключить"
	menuStable   = "Стабильно"
	menuMax      = "Максимум"
	menuOpen     = "Открыть"
	menuQuit     = "Закрыть окно"
)

var serviceTooltip = map[ServiceState]string{
	StateConnecting:   "подключение к службе",
	StateNotInstalled: "служба не установлена",
	StateStopped:      "служба остановлена",
	StateStarting:     "служба запускается",
	StateUnresponsive: "служба не отвечает",
	StateMismatch:     "нужно обновить службу",
	StateOutdated:     "служба обновлена, закройте это окно",
}

// pauseTooltip completes "перехват приостановлен: ..." (spec 8).
var pauseTooltip = map[model.PauseReason]string{
	model.PauseForwarding: "хот-спот/ICS",
	model.PauseOtherVPN:   "другой VPN",
	model.PauseAllDown:    "нет связи",
	model.PauseCrashLoop:  "служба падала",
	model.PauseLoop:       "трафик пошёл по кругу",
	model.PauseNoSources:  "источники не выбраны",
	model.PauseError:      "ошибка запуска",
	model.PauseDriver:     "драйвер Wintun повреждён",
}

// trayViewFor derives the tray from the service status and the last
// snapshot (nil when there is none).
func trayViewFor(st ServiceStatus, snap *model.Snapshot) trayView {
	v := trayView{Level: trayNoService, PowerLabel: menuPowerOn, Mode: model.ModeStable}
	if st.State != StateRunning || snap == nil {
		text, ok := serviceTooltip[st.State]
		switch {
		case !ok || st.State == StateRunning:
			text = serviceTooltip[StateConnecting]
		case st.State == StateStarting && st.Detail != "":
			text = st.Detail // "служба перезапускается" (spec 8)
		}
		v.Tooltip = "fespeed: " + text
		return v
	}

	v.Controls = true
	if snap.Mode.Valid() {
		v.Mode = snap.Mode
	}
	p := snap.Power
	if p.Wanted {
		v.PowerLabel = menuPowerOff
	}
	switch {
	case !p.Wanted:
		v.Level, v.Tooltip = trayOff, "fespeed: выключено"
		return v
	case !p.Active:
		v.Level = trayPaused
		switch text, ok := pauseTooltip[p.Reason]; {
		case p.Reason == model.PauseStarting:
			v.Tooltip = "fespeed: запуск"
		case ok:
			v.Tooltip = "fespeed: перехват приостановлен: " + text
		default:
			v.Tooltip = "fespeed: перехват приостановлен"
		}
		return v
	}

	up, limited := 0, 0
	for _, l := range snap.Links {
		if !l.Enabled || !l.Present {
			continue
		}
		switch l.State {
		case model.StateUp:
			up++
		case model.StateLimited:
			limited++
		}
	}
	switch {
	case up >= 2:
		v.Level, v.Tooltip = trayOK, fmt.Sprintf("fespeed: объединено, источников: %d", up)
	case up == 1:
		v.Level, v.Tooltip = trayPartial, "fespeed: работает один источник"
	case limited > 0:
		v.Level, v.Tooltip = trayPartial, "fespeed: связь ограничена"
	default:
		v.Level, v.Tooltip = trayDown, "fespeed: нет связи"
	}
	return v
}

// nextPower is the "on" argument of power.set for the power menu item.
func nextPower(snap *model.Snapshot) (on bool, ok bool) {
	if snap == nil {
		return false, false
	}
	return !snap.Power.Wanted, true
}

var kindTitle = map[model.LinkKind]string{
	model.KindEthernet: "Кабель",
	model.KindMobile:   "Телефон",
	model.KindWiFi:     "Wi-Fi",
	model.KindOther:    "Сеть",
}

// linkTitle names a source the way the window does (laneTitle in app.js).
func linkTitle(l model.LinkStats) string {
	t, ok := kindTitle[l.Kind]
	if !ok {
		t = kindTitle[model.KindOther]
	}
	if l.Kind == model.KindWiFi && l.SSID != "" {
		t += " " + l.SSID
	}
	return t
}

// maxHoldDown is the longest anti-flap hold-down of a source (spec 6.7: 0,
// then 5, 10, 20, 40 and at most 60 s when Down repeats within 5 minutes).
const maxHoldDown = 60 * time.Second

// linkNotifier turns successive snapshots into notifications for sources
// that went down or came back (spec 8: "Уведомление Windows, когда канал
// упал или вернулся (кроме выдержки п. 6.7)"). Probing is the start-up grace
// and never counts by itself: a source is announced lost only after it
// carried traffic (Up or Limited), and back only once it is Up after it was
// announced lost, so an unplugged phone that is plugged in again is reported
// once it is Up, and a lost source that reaches only Russian sites (Limited)
// is not back yet. While a source is in its anti-flap hold-down nothing about
// it is announced or learned, so a flapping source stays quiet and one still
// Down when the hold-down ends is announced then. Sources the user disabled
// and periods with interception off are ignored. Not safe for concurrent use.
type linkNotifier struct {
	now     func() time.Time           // time.Now; tests replace it
	wasLive map[model.LinkID]bool      // carried traffic since it was last announced lost
	lost    map[model.LinkID]bool      // announced lost, waiting to come back
	hold    map[model.LinkID]time.Time // in hold-down, at the latest until then
}

func newLinkNotifier() *linkNotifier {
	n := &linkNotifier{now: time.Now}
	n.reset()
	return n
}

// reset forgets every source, for example when the connection to the
// service is lost.
func (n *linkNotifier) reset() {
	n.wasLive = map[model.LinkID]bool{}
	n.lost = map[model.LinkID]bool{}
	n.hold = map[model.LinkID]time.Time{}
}

// linkState records a link.state event of the service. The event says
// whether the source was in its hold-down when its state changed, but not
// until when: an entry to Down starts a hold-down of at most maxHoldDown, and
// the next event outside the hold-down (Up, which the hold-down blocks, for
// one) ends it.
func (n *linkNotifier) linkState(ev linkStateEvent) {
	switch {
	case !ev.HoldDown:
		delete(n.hold, ev.ID)
	case ev.To == model.StateDown || !n.holding(ev.ID):
		n.hold[ev.ID] = n.now().Add(maxHoldDown)
	}
}

// holding reports whether source id is in its hold-down, forgetting a
// hold-down that is over.
func (n *linkNotifier) holding(id model.LinkID) bool {
	until, ok := n.hold[id]
	if ok && !n.now().Before(until) {
		delete(n.hold, id)
		ok = false
	}
	return ok
}

// update returns the notifications for snap.
func (n *linkNotifier) update(snap *model.Snapshot) []string {
	if snap == nil || !snap.Power.Wanted {
		n.reset()
		return nil
	}
	var out []string
	keep := make(map[model.LinkID]bool, len(snap.Links))
	for _, l := range snap.Links {
		if !l.Enabled {
			continue
		}
		keep[l.ID] = true
		if n.holding(l.ID) {
			// Spec 6.7: no notifications during the hold-down; the state
			// after it is compared with the one before it.
			continue
		}
		switch {
		case l.Present && l.State == model.StateUp:
			if n.lost[l.ID] {
				out = append(out, fmt.Sprintf("Источник «%s» снова работает", linkTitle(l)))
				delete(n.lost, l.ID)
			}
			n.wasLive[l.ID] = true
		case l.Present && l.State == model.StateLimited:
			// Limited carries traffic, but a source announced lost is back
			// only once it is Up; until then it cannot be lost again.
			if !n.lost[l.ID] {
				n.wasLive[l.ID] = true
			}
		case !n.wasLive[l.ID]:
		case !l.Present:
			out = append(out, fmt.Sprintf("Источник «%s» отключён", linkTitle(l)))
			n.wasLive[l.ID], n.lost[l.ID] = false, true
		case l.State == model.StateDown:
			out = append(out, fmt.Sprintf("Источник «%s» потерял связь", linkTitle(l)))
			n.wasLive[l.ID], n.lost[l.ID] = false, true
		}
	}
	for id := range n.wasLive {
		if !keep[id] {
			delete(n.wasLive, id)
		}
	}
	for id := range n.lost {
		if !keep[id] {
			delete(n.lost, id)
		}
	}
	for id := range n.hold {
		if !keep[id] {
			delete(n.hold, id)
		}
	}
	return out
}
