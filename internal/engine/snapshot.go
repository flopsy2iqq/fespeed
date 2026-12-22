package engine

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/config"
	"github.com/flopsy2iqq/fespeed/internal/links"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

// Warning texts (spec 8). They are shown in the GUI as they are.
const (
	textSpeedify        = "Speedify подключён и может перехватывать трафик. Отключите его, чтобы fespeed работал предсказуемо."
	textHotspot         = "Включена раздача интернета (мобильный хот-спот или ICS). Пока она включена, fespeed не перехватывает трафик."
	textEqualMetrics    = "У источников одинаковая метрика: трафик мимо fespeed Windows раздаёт как попало."
	textWifiMinimize    = "Windows отключает Wi-Fi, пока подключён кабель. Подключите Wi-Fi вручную или используйте USB-модем."
	textDNSUnprotected  = "DNS не защищён: не удалось включить фильтр Windows."
	textOtherVPN        = "Работает другой VPN (%s). fespeed приостановлен, пока он активен."
	textSourceMissing   = "Источник «%s» не найден."
	textLoop            = "Трафик пошёл по кругу, перехват приостановлен."
	textCrashLoop       = "Служба несколько раз упала подряд, перехват выключен до перезапуска."
	textDriver          = "Драйвер Wintun повреждён: Windows не может его установить (ошибка 0x1C). fespeed прекратил попытки. Почините драйвер (README, раздел «Драйвер Wintun повреждён») и нажмите «Повторить»."
	textConfigReset     = "Настройки сброшены: config.json не загружался. Старый файл сохранён как %s. Выберите источники заново."
	textConfigResetKept = "Настройки сброшены: config.json не загружался, а переименовать его не удалось (%v). Выберите источники заново."
)

// warnConfigReset is the warning code of a config.json that could not be
// loaded and was moved aside.
const warnConfigReset = "config-reset"

// osWarnings are the warning conditions read from Windows every 5 s.
type osWarnings struct {
	speedify     bool
	equalMetrics bool
	wifiMinimize bool
}

// checkOSWarnings refreshes the warning conditions that need system calls.
func (e *Engine) checkOSWarnings() {
	e.osWarn.speedify = e.sys.speedifyConnected()
	luids := e.usableLUIDs()
	e.osWarn.equalMetrics = len(luids) >= 2 && e.sys.equalMetrics(luids)
	wifi := false
	for _, rt := range e.rts {
		wifi = wifi || (rt.seen && rt.info.Kind == model.KindWiFi)
	}
	e.osWarn.wifiMinimize = false
	if wifi {
		active, err := e.sys.minimizeConnections()
		if err != nil {
			e.log.Debug("reading the WCM policy failed", "err", err)
		}
		e.osWarn.wifiMinimize = err == nil && active
	}
}

// updateWarnings recomputes the warning list and announces new warnings.
func (e *Engine) updateWarnings() {
	ws := e.composeWarnings()
	seen := make(map[string]bool, len(ws))
	for _, w := range ws {
		key := w.Code + "|" + string(w.Link)
		seen[key] = true
		if !e.warnedKeys[key] {
			e.emit(Event{Name: model.EventWarning, Data: w})
		}
	}
	e.warnedKeys = seen
	e.warnings = ws
}

func (e *Engine) composeWarnings() []model.Warning {
	now := e.now()
	ws := []model.Warning{}
	add := func(code, text string, link model.LinkID) {
		ws = append(ws, model.Warning{Code: code, Text: text, Link: link})
	}
	if e.o.ForcePause == model.PauseCrashLoop {
		add(model.WarnCrashLoop, textCrashLoop, "")
	}
	if e.ic == nil && e.pause.reason == model.PauseDriver {
		add(model.WarnDriver, textDriver, "")
	}
	if text := e.resetWarn.Load(); text != nil {
		add(warnConfigReset, *text, "")
	}
	if e.loopActive(now) || (e.ic == nil && e.pause.reason == model.PauseLoop) {
		add(model.WarnLoop, textLoop, "")
	}
	if e.vpnWho != "" {
		add(model.WarnOtherVPN, fmt.Sprintf(textOtherVPN, e.vpnWho), "")
	}
	if e.fwdLink != "" {
		add(model.WarnHotspot, textHotspot, e.fwdLink)
	}
	if e.ic != nil && e.ic.fw == nil {
		add(model.WarnDNSUnprotected, textDNSUnprotected, "")
	}
	for _, s := range e.config().Sources {
		if rt := e.rts[s.GUID]; s.Enabled && rt != nil && !rt.found {
			add(model.WarnSourceMissing, fmt.Sprintf(textSourceMissing, displayName(s, rt)), s.GUID)
		}
	}
	if e.osWarn.speedify {
		add(model.WarnSpeedify, textSpeedify, "")
	}
	if e.osWarn.equalMetrics {
		add(model.WarnEqualMetrics, textEqualMetrics, "")
	}
	if e.osWarn.wifiMinimize {
		add(model.WarnWifiMinimize, textWifiMinimize, "")
	}
	return ws
}

// displayName names a source for the user: its adapter alias when it was
// seen, else the stored description, else the GUID.
func displayName(s model.SourceConfig, rt *runtime) string {
	switch {
	case rt != nil && rt.seen && rt.info.Alias != "":
		return rt.info.Alias
	case s.Fingerprint.Description != "":
		return s.Fingerprint.Description
	}
	return string(s.GUID)
}

// publishSnapshot rebuilds the snapshot returned by Snapshot.
func (e *Engine) publishSnapshot(now time.Time) {
	s := e.buildSnapshot(now)
	e.snapMu.Lock()
	e.snap = s
	e.snapMu.Unlock()
}

func (e *Engine) buildSnapshot(now time.Time) model.Snapshot {
	cfg := e.config()
	s := model.Snapshot{
		Time:          now,
		Power:         e.powerState(cfg),
		Mode:          e.bal.Mode(),
		Links:         []model.LinkStats{},
		SensitiveLink: e.bal.Sensitive(),
		SensitivePin:  cfg.SensitiveLink,
		Warnings:      slices.Clone(e.warnings),
	}
	if s.Warnings == nil {
		s.Warnings = []model.Warning{}
	}
	s.FlowsSensitive, s.FlowsBulk = e.stats.Counts()
	for _, sc := range cfg.Sources {
		ls := e.linkStats(sc, now)
		s.Links = append(s.Links, ls)
		s.TotalRxBps += ls.RxBps
		s.TotalTxBps += ls.TxBps
		if s.SensitiveLink != "" && sc.GUID != s.SensitiveLink {
			s.SensitiveOther += e.stats.Link(sc.GUID).Sensitive
		}
	}
	return s
}

func (e *Engine) powerState(cfg config.Config) model.PowerState {
	p := model.PowerState{Wanted: cfg.Power, Active: e.ic != nil}
	if !p.Active {
		p.Reason, p.Detail = e.pause.reason, e.pause.detail
	}
	return p
}

func (e *Engine) linkStats(sc model.SourceConfig, now time.Time) model.LinkStats {
	ls := model.LinkStats{ID: sc.GUID, Enabled: sc.Enabled, Primary: sc.Primary, State: model.StateDown}
	var rt *runtime
	if sc.Enabled {
		rt = e.rts[sc.GUID]
		if rt == nil {
			ls.State = model.StateProbing // not resolved yet
		}
	}
	info, known := e.infoOf(sc.GUID, rt)
	if known {
		ls.Alias, ls.Description, ls.Kind = info.Alias, info.Description, info.Kind
		ls.SSID, ls.SignalPct = info.SSID, info.SignalPct
		ls.IPv4, ls.Gateway = addrString(info.IPv4), addrString(info.Gateway)
	} else {
		ls.Alias = displayName(sc, nil)
		ls.Description = sc.Fingerprint.Description
		ls.Kind = kindFromFingerprint(sc.Fingerprint)
	}
	if rt != nil {
		ls.Present = rt.found
		if !rt.found {
			// Last known address details are stale once the adapter is gone.
			ls.IPv4, ls.Gateway, ls.SSID, ls.SignalPct = "", "", "", 0
		}
		st := rt.m.State()
		ls.State, ls.Suspect = st, rt.m.Suspect()
		rs := rt.m.Foreign()
		if st == model.StateLimited {
			rs = rt.m.RU()
		}
		ls.SRTTMs, ls.JitterMs, ls.LossPct = millis(rs.SRTT()), millis(rs.Jitter()), rs.LossPct()
		ls.Flaps1h = rt.flaps(now)
		// The rules cover every seen source (blockLUIDs); the flag shows
		// them for an adapter that is present and has IPv6.
		ls.IPv6Blocked = e.ic != nil && e.ic.fw != nil && rt.found && info.HasGlobalIPv6 && slices.Contains(e.ic.v6, info.LUID)
	} else {
		ls.Present = e.isPresent(sc.GUID)
	}
	ls.StateName = ls.State.String()
	rates := e.stats.Link(sc.GUID)
	ls.RxBps, ls.TxBps = rates.Rx1, rates.Tx1
	ls.CapRxBps, ls.CapTxBps = rates.CapRx, rates.CapTx
	ls.Flows = rates.Flows
	return ls
}

// infoOf returns the latest OS view of a source.
func (e *Engine) infoOf(id model.LinkID, rt *runtime) (model.LinkInfo, bool) {
	if rt != nil && rt.seen {
		return rt.info, true
	}
	for _, info := range e.infos {
		if model.NormalizeLinkID(string(info.ID)) == id {
			return info, true
		}
	}
	return model.LinkInfo{}, false
}

func (e *Engine) isPresent(id model.LinkID) bool {
	_, ok := e.infoOf(id, nil)
	return ok
}

// kindFromFingerprint guesses the kind of an adapter that is not present.
func kindFromFingerprint(fp model.Fingerprint) model.LinkKind {
	k := links.KindOf(0, fp.Description, fp.ComponentID)
	if k != model.KindOther {
		return k
	}
	d := strings.ToLower(fp.Description)
	for _, w := range []string{"wireless", "wi-fi", "wifi", "wlan", "802.11"} {
		if strings.Contains(d, w) {
			return model.KindWiFi
		}
	}
	return k
}

func addrString(a interface {
	IsValid() bool
	String() string
}) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

func millis(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
