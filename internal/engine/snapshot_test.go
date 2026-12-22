package engine

import (
	"net/netip"
	"testing"
	"time"

	"github.com/flopsy2iqq/fespeed/internal/model"
	"github.com/flopsy2iqq/fespeed/internal/stats"
)

func flowMeta(link model.LinkID, class model.FlowClass) stats.FlowMeta {
	return stats.FlowMeta{
		Proto: model.ProtoTCP,
		Src:   netip.MustParseAddrPort("172.19.0.1:50000"),
		Dst:   netip.MustParseAddrPort("93.184.215.14:443"),
		Class: class,
		Link:  link,
	}
}

func TestSnapshotComposition(t *testing.T) {
	wifi := wifiInfo()
	f := newFakeOS(ethInfo(), phoneInfo())
	path := writeConfig(t,
		src(guidEth, true),
		src(guidPhone, false),
		model.SourceConfig{GUID: guidWifi, Enabled: true, Fingerprint: wifi.Fingerprint},
		model.SourceConfig{GUID: guidNew, Enabled: false, Fingerprint: model.Fingerprint{Description: "Старый модем"}},
	)
	te := newTest(t, f, Options{ConfigPath: path})
	te.start(t)
	te.round(t, guidEth, model.RoundBoth)

	fl := te.stats.StartFlow(flowMeta(guidEth, model.ClassBulk))
	defer fl.End()
	sens := te.stats.StartFlow(flowMeta(guidPhone, model.ClassSensitive))
	defer sens.End()
	te.clk.Add(time.Second)
	fl.AddRx(125000) // 1 Mbit in one second
	fl.AddTx(12500)
	te.tick()

	s := te.Snapshot()
	if len(s.Links) != 4 {
		t.Fatalf("links %+v", s.Links)
	}
	eth, phone, w, old := s.Links[0], s.Links[1], s.Links[2], s.Links[3]
	if eth.ID != guidEth || eth.Alias != "Ethernet 2" || eth.IPv4 != "192.168.1.10" || eth.Gateway != "192.168.1.1" ||
		!eth.Present || !eth.Enabled || !eth.Primary || eth.State != model.StateUp || eth.StateName != "up" || eth.Kind != model.KindEthernet {
		t.Fatalf("eth %+v", eth)
	}
	if eth.RxBps != 1e6 || eth.TxBps != 1e5 || eth.Flows != 1 || eth.CapRxBps <= 0 {
		t.Fatalf("eth rates %+v", eth)
	}
	if eth.SRTTMs != 40 {
		t.Fatalf("eth srtt %v, want the foreign round RTT", eth.SRTTMs)
	}
	if !phone.IPv6Blocked || eth.IPv6Blocked {
		t.Fatalf("IPv6 blocked: eth %v phone %v", eth.IPv6Blocked, phone.IPv6Blocked)
	}
	if w.Present || w.State != model.StateDown || w.Alias != "TP-Link Wireless USB Adapter" || w.Kind != model.KindWiFi || w.IPv4 != "" {
		t.Fatalf("absent wifi %+v", w)
	}
	if old.Enabled || old.State != model.StateDown || old.Alias != "Старый модем" {
		t.Fatalf("disabled %+v", old)
	}
	if s.TotalRxBps != 1e6 || s.FlowsBulk != 1 || s.FlowsSensitive != 1 {
		t.Fatalf("totals %+v", s)
	}
	if s.SensitiveLink == "" {
		t.Fatal("no S link")
	}
	other := 1 // the sensitive flow sits on the phone
	if s.SensitiveLink == guidPhone {
		other = 0
	}
	if s.SensitiveOther != other {
		t.Fatalf("S %s, other %d", s.SensitiveLink, s.SensitiveOther)
	}
	if !s.Power.Wanted || !s.Power.Active || s.Mode != model.ModeStable || !s.Time.Equal(te.clk.Now()) {
		t.Fatalf("snapshot %+v", s)
	}
	miss := findWarning(s, model.WarnSourceMissing)
	if miss == nil || miss.Link != guidWifi || miss.Text != "Источник «TP-Link Wireless USB Adapter» не найден." {
		t.Fatalf("warnings %+v", s.Warnings)
	}
	for _, w := range s.Warnings {
		if w.Code == model.WarnSourceMissing && w.Link == guidNew {
			t.Fatal("a disabled source is reported missing")
		}
	}
}

func TestOSWarnings(t *testing.T) {
	f := newFakeOS(ethInfo(), phoneInfo(), wifiInfo())
	f.speedify, f.equal, f.minimize = true, true, true
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true), src(guidPhone, false), src(guidWifi, false))})
	te.start(t)
	s := te.Snapshot()
	want := map[string]string{
		model.WarnSpeedify:     "Speedify подключён и может перехватывать трафик. Отключите его, чтобы fespeed работал предсказуемо.",
		model.WarnEqualMetrics: "У источников одинаковая метрика: трафик мимо fespeed Windows раздаёт как попало.",
		model.WarnWifiMinimize: "Windows отключает Wi-Fi, пока подключён кабель. Подключите Wi-Fi вручную или используйте USB-модем.",
	}
	for code, text := range want {
		w := findWarning(s, code)
		if w == nil || w.Text != text {
			t.Errorf("%s: %+v", code, w)
		}
	}
}

func TestEventsAndSubscribe(t *testing.T) {
	f := newFakeOS(ethInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	ch, cancel := te.Subscribe()
	slow, cancelSlow := te.Subscribe() // never read: must not block the engine
	defer cancelSlow()
	_ = slow

	te.start(t)
	var sawState, sawStats bool
	for !sawState || !sawStats {
		select {
		case ev := <-ch:
			switch ev.Name {
			case model.EventLinkState:
				c := ev.Data.(LinkStateEvent)
				if c.ID == guidEth && c.From == model.StateProbing && c.To == model.StateUp && c.ToName == "up" && c.Alias == "Ethernet 2" {
					sawState = true
				}
			case model.EventStats:
				if _, ok := ev.Data.(model.Snapshot); ok {
					sawStats = true
				}
			}
		case <-time.After(time.Second):
			t.Fatalf("events: state %v stats %v", sawState, sawStats)
		}
	}
	for range 200 {
		te.tick()
	}
	cancel()
	cancel()
	if _, ok := <-ch; ok {
		// Drain whatever was buffered before the cancel.
		for range ch {
		}
	}
}

func TestWarningEventOnNewWarning(t *testing.T) {
	f := newFakeOS(ethInfo())
	te := newTest(t, f, Options{ConfigPath: writeConfig(t, src(guidEth, true))})
	te.start(t)
	ch, cancel := te.Subscribe()
	defer cancel()
	f.mu.Lock()
	f.speedify = true
	f.mu.Unlock()
	te.clk.Add(5 * time.Second)
	te.tick()
	for {
		select {
		case ev := <-ch:
			if ev.Name == model.EventWarning {
				if w := ev.Data.(model.Warning); w.Code == model.WarnSpeedify {
					return
				}
			}
		case <-time.After(time.Second):
			t.Fatal("no warning event")
		}
	}
}
