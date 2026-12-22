package engine

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/flopsy2iqq/fespeed/internal/config"
	"github.com/flopsy2iqq/fespeed/internal/dialer"
	"github.com/flopsy2iqq/fespeed/internal/ipc"
	"github.com/flopsy2iqq/fespeed/internal/links"
	"github.com/flopsy2iqq/fespeed/internal/model"
)

// codeFailed is the IPC error code of a command that was valid but whose
// system call failed (Wi-Fi, process list, adapter list).
const codeFailed = "failed"

// Candidate panel timings (spec 6.12).
const (
	candidateCheckTimeout = 2 * time.Second
	candidateCheckMargin  = 500 * time.Millisecond
	candidateCacheFor     = 15 * time.Second
)

// Limits of command arguments. maxAppsPerList caps each process list: with
// names of maxExeLen bytes, even fully JSON-escaped, two full lists stay
// well under the 1 MiB that config.Store.Load reads.
const (
	maxExeLen      = 260
	maxProfileLen  = 256
	maxAppsPerList = 256
)

// reasonAdapterMissing is the candidate reason of a configured source whose
// adapter is absent.
const reasonAdapterMissing = "адаптер не найден"

// Handle implements every IPC command in internal/model (status.get,
// power.set, mode.set, sensitive.set, sources.candidates, sources.set,
// wifi.networks, wifi.connect, flows.list, apps.list, apps.add, apps.remove,
// processes.list). Bad input -> *ipc.Error code "bad_args"; unknown cmd ->
// "unknown_cmd". It is safe for concurrent use and works before Run starts:
// configuration changes take effect when the loop runs.
func (e *Engine) Handle(ctx context.Context, cmd string, args json.RawMessage) (any, error) {
	switch cmd {
	case model.CmdStatus:
		return e.cmdStatus(), nil
	case model.CmdPowerSet:
		return e.cmdPowerSet(args)
	case model.CmdModeSet:
		return e.cmdModeSet(args)
	case model.CmdSensitiveSet:
		return e.cmdSensitiveSet(args)
	case model.CmdSourcesCands:
		return e.cmdCandidates(ctx, args)
	case model.CmdSourcesSet:
		return e.cmdSourcesSet(args)
	case model.CmdWifiNetworks:
		return e.cmdWifiNetworks(args)
	case model.CmdWifiConnect:
		return e.cmdWifiConnect(args)
	case model.CmdFlowsList:
		flows := e.stats.Flows()
		if flows == nil {
			flows = []model.FlowInfo{}
		}
		return flows, nil
	case model.CmdAppsList:
		return e.config().Apps, nil
	case model.CmdAppsAdd:
		return e.cmdApps(args, true)
	case model.CmdAppsRemove:
		return e.cmdApps(args, false)
	case model.CmdProcessesList:
		ps, err := e.sys.processes()
		if err != nil {
			return nil, ipc.Errorf(codeFailed, "не удалось получить список программ: %v", err)
		}
		if ps == nil {
			ps = []model.ProcessInfo{}
		}
		return ps, nil
	}
	return nil, ipc.Errorf(ipc.CodeUnknownCmd, "неизвестная команда %q", cmd)
}

// decodeArgs decodes required arguments.
func decodeArgs(args json.RawMessage, v any) error {
	if len(strings.TrimSpace(string(args))) == 0 {
		return ipc.Errorf(ipc.CodeBadArgs, "нет аргументов")
	}
	if err := json.Unmarshal(args, v); err != nil {
		return ipc.Errorf(ipc.CodeBadArgs, "неверные аргументы: %v", err)
	}
	return nil
}

func (e *Engine) cmdStatus() model.Status {
	cfg := e.config()
	snap := e.Snapshot()
	return model.Status{
		Proto:    model.ProtoVersion,
		Build:    e.o.Build,
		Power:    snap.Power,
		Mode:     cfg.Mode,
		Sources:  cfg.Sources,
		Snapshot: snap,
	}
}

func (e *Engine) cmdPowerSet(args json.RawMessage) (any, error) {
	var a struct {
		On *bool `json:"on"`
	}
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if a.On == nil {
		return nil, ipc.Errorf(ipc.CodeBadArgs, "не указано on")
	}
	if _, err := e.updateConfig(func(c *config.Config) error { c.Power = *a.On; return nil }); err != nil {
		return nil, err
	}
	if *a.On {
		// Also while power is on already: that is "Повторить" in the window.
		e.askedOn.Store(true)
	}
	e.log.Info("power set", "on", *a.On)
	signal(e.reconfig)
	return nil, nil
}

func (e *Engine) cmdModeSet(args json.RawMessage) (any, error) {
	var a model.ModeArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if !a.Mode.Valid() {
		return nil, ipc.Errorf(ipc.CodeBadArgs, "неизвестный режим %q", a.Mode)
	}
	if _, err := e.updateConfig(func(c *config.Config) error { c.Mode = a.Mode; return nil }); err != nil {
		return nil, err
	}
	e.bal.SetMode(a.Mode)
	e.log.Info("mode set", "mode", string(a.Mode))
	signal(e.reconfig)
	return nil, nil
}

// cmdSensitiveSet pins the sensitive flows (games, calls, messengers) to a
// configured source, enabled or not, or returns them to the automatic choice
// of the most stable source with an empty GUID. The balancer uses the pinned
// source while it is a candidate and its own choice otherwise; removing the
// source from the list drops the pin (config.Normalize).
func (e *Engine) cmdSensitiveSet(args json.RawMessage) (any, error) {
	var a model.SensitiveArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	var id model.LinkID
	if strings.TrimSpace(string(a.GUID)) != "" {
		if id = model.NormalizeLinkID(strings.TrimSpace(string(a.GUID))); id == "" {
			return nil, ipc.Errorf(ipc.CodeBadArgs, "неверный GUID %q", a.GUID)
		}
	}
	next, err := e.updateConfig(func(c *config.Config) error {
		// Checked under the config lock: a concurrent sources.set may have
		// just removed the source.
		if id != "" && !slices.ContainsFunc(c.Sources, func(s model.SourceConfig) bool { return s.GUID == id }) {
			return ipc.Errorf(ipc.CodeBadArgs, "источник %s не выбран среди источников", id)
		}
		c.SensitiveLink = id
		return nil
	})
	if err != nil {
		return nil, err
	}
	e.bal.SetSensitivePin(next.SensitiveLink)
	e.log.Info("sensitive source set", "id", next.SensitiveLink)
	signal(e.reconfig)
	return nil, nil
}

// cmdSourcesSet replaces the source list (spec 6.12, 9). Every entry must be
// an adapter present now or an already configured source; at most
// model.MaxSources; exactly one enabled source ends up primary. Sources not
// listed are forgotten; listed disabled ones stay remembered.
func (e *Engine) cmdSourcesSet(args json.RawMessage) (any, error) {
	var a model.SourcesSetArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if len(a.Sources) > model.MaxSources {
		return nil, ipc.Errorf(ipc.CodeBadArgs, "источников не может быть больше %d", model.MaxSources)
	}
	infos, err := e.sys.listLinks()
	if err != nil {
		return nil, ipc.Errorf(codeFailed, "не удалось получить список адаптеров: %v", err)
	}
	cfg := e.config()
	var out []model.SourceConfig
	for _, s := range a.Sources {
		id := model.NormalizeLinkID(string(s.GUID))
		if id == "" {
			return nil, ipc.Errorf(ipc.CodeBadArgs, "неверный GUID %q", s.GUID)
		}
		if slices.ContainsFunc(out, func(o model.SourceConfig) bool { return o.GUID == id }) {
			return nil, ipc.Errorf(ipc.CodeBadArgs, "источник %s указан дважды", id)
		}
		info, present := findInfo(infos, id)
		i := slices.IndexFunc(cfg.Sources, func(c model.SourceConfig) bool { return c.GUID == id })
		if !present && i < 0 {
			return nil, ipc.Errorf(ipc.CodeBadArgs, "адаптер %s не найден", id)
		}
		var fp model.Fingerprint
		if i >= 0 {
			fp = cfg.Sources[i].Fingerprint
		}
		if present {
			if ok, reason := links.Eligible(info); !ok && forbiddenReason(reason) {
				return nil, ipc.Errorf(ipc.CodeBadArgs, "адаптер «%s» нельзя использовать: %s", info.Alias, reason)
			}
			fp = info.Fingerprint
		}
		out = append(out, model.SourceConfig{GUID: id, Enabled: s.Enabled, Primary: s.Primary && s.Enabled, Fingerprint: fp})
	}
	next, err := e.updateConfig(func(c *config.Config) error { c.Sources = out; return nil })
	if err != nil {
		return nil, err
	}
	// The user chose the sources again after a reset.
	e.resetWarn.Store(nil)
	e.log.Info("sources set", "sources", len(next.Sources))
	signal(e.reconfig)
	if next.Sources == nil {
		next.Sources = []model.SourceConfig{}
	}
	return next.Sources, nil
}

// forbiddenReason reports adapters that can never be sources: fespeed's own
// adapter, loopback and the virtual interface types of spec 6.12.
func forbiddenReason(reason string) bool {
	switch reason {
	case links.ReasonOwnAdapter, links.ReasonLoopback, links.ReasonVirtual, links.ReasonTunnel:
		return true
	}
	return false
}

func findInfo(infos []model.LinkInfo, id model.LinkID) (model.LinkInfo, bool) {
	for _, info := range infos {
		if model.NormalizeLinkID(string(info.ID)) == id {
			return info, true
		}
	}
	return model.LinkInfo{}, false
}

// candidateCheck is a cached "has internet" result for one adapter address.
type candidateCheck struct {
	at      time.Time
	ipv4    netip.Addr
	ifIndex uint32
	ok      bool
}

type candidateCache struct {
	mu sync.Mutex
	m  map[model.LinkID]candidateCheck
}

func (c *candidateCache) get(l dialer.Link, now time.Time) (ok, hit bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r, found := c.m[l.ID]
	if !found || r.ipv4 != l.IPv4 || r.ifIndex != l.IfIndex || now.Sub(r.at) >= candidateCacheFor || now.Before(r.at) {
		return false, false
	}
	return r.ok, true
}

func (c *candidateCache) put(l dialer.Link, now time.Time, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m[l.ID] = candidateCheck{at: now, ipv4: l.IPv4, ifIndex: l.IfIndex, ok: ok}
}

// cmdCandidates lists the adapters for the Sources panel (spec 6.12):
// eligible adapters, plus adapters that are up (or are Wi-Fi) but not
// eligible, with the reason, except those that can never be sources; overlays
// only with all; configured sources whose adapter is absent at the end.
// Internet is one bound probe, cached 15 s.
func (e *Engine) cmdCandidates(ctx context.Context, args json.RawMessage) (any, error) {
	var a model.CandidatesArgs
	if len(strings.TrimSpace(string(args))) > 0 {
		if err := decodeArgs(args, &a); err != nil {
			return nil, err
		}
	}
	infos, err := e.sys.listLinks()
	if err != nil {
		return nil, ipc.Errorf(codeFailed, "не удалось получить список адаптеров: %v", err)
	}
	cfg := e.config()
	out := []model.Candidate{}
	var check []int
	present := make(map[model.LinkID]bool)
	for _, info := range infos {
		id := model.NormalizeLinkID(string(info.ID))
		if id == "" {
			continue
		}
		present[id] = true
		info.ID = id
		i := slices.IndexFunc(cfg.Sources, func(s model.SourceConfig) bool { return s.GUID == id })
		selected := i >= 0
		ok, reason := links.Eligible(info)
		if !selected {
			// Adapters that can never be sources (fespeed's own, loopback,
			// IfType 53 and 131; spec 6.12) are not offered, not even with
			// all: sources.set refuses them.
			if !ok && forbiddenReason(reason) {
				continue
			}
			if !ok && !info.OperUp && info.Kind != model.KindWiFi {
				continue
			}
			if info.Hidden && !a.All || isWifiDirect(info) {
				continue
			}
		}
		c := model.Candidate{Info: info, Reason: reason, Selected: selected}
		if selected {
			c.Enabled, c.Primary = cfg.Sources[i].Enabled, cfg.Sources[i].Primary
		}
		if ok {
			check = append(check, len(out))
		}
		out = append(out, c)
	}

	now := e.now()
	// probe.Check bounds itself to 2 s; the margin lets its own verdict win,
	// so only a client that went away cuts a check short.
	ctx, cancel := context.WithTimeout(ctx, candidateCheckTimeout+candidateCheckMargin)
	defer cancel()
	var wg sync.WaitGroup
	for _, i := range check {
		info := out[i].Info
		l := dialer.Link{ID: info.ID, IPv4: info.IPv4, IfIndex: info.IfIndex}
		if ok, hit := e.cands.get(l, now); hit {
			out[i].Internet = ok
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok := e.sys.checkInternet(ctx, l)
			out[i].Internet = ok
			if ok || ctx.Err() == nil {
				// A check cut short by the caller proves nothing.
				e.cands.put(l, now, ok)
			}
		}()
	}
	wg.Wait()

	for _, s := range cfg.Sources {
		if present[s.GUID] {
			continue
		}
		out = append(out, model.Candidate{
			Info: model.LinkInfo{
				ID:          s.GUID,
				Alias:       displayName(s, nil),
				Description: s.Fingerprint.Description,
				Kind:        kindFromFingerprint(s.Fingerprint),
				Fingerprint: s.Fingerprint,
			},
			Reason:   reasonAdapterMissing,
			Selected: true,
			Enabled:  s.Enabled,
			Primary:  s.Primary,
		})
	}
	return out, nil
}

// isWifiDirect reports the Wi-Fi Direct virtual adapters Windows creates next
// to every Wi-Fi card; they are never internet sources.
func isWifiDirect(info model.LinkInfo) bool {
	return strings.Contains(strings.ToLower(info.Description), "wi-fi direct")
}

// wifiAdapter validates the guid of a Wi-Fi command: a present Wi-Fi adapter.
func (e *Engine) wifiAdapter(guid model.LinkID) (model.LinkID, error) {
	id := model.NormalizeLinkID(string(guid))
	if id == "" {
		return "", ipc.Errorf(ipc.CodeBadArgs, "неверный GUID %q", guid)
	}
	e.liveMu.RLock()
	info, ok := findInfo(e.pubInf, id)
	e.liveMu.RUnlock()
	if !ok {
		infos, err := e.sys.listLinks()
		if err != nil {
			return "", ipc.Errorf(codeFailed, "не удалось получить список адаптеров: %v", err)
		}
		info, ok = findInfo(infos, id)
	}
	if !ok {
		return "", ipc.Errorf(ipc.CodeBadArgs, "адаптер %s не найден", id)
	}
	if info.Kind != model.KindWiFi {
		return "", ipc.Errorf(ipc.CodeBadArgs, "адаптер «%s» не Wi-Fi", info.Alias)
	}
	return id, nil
}

func (e *Engine) cmdWifiNetworks(args json.RawMessage) (any, error) {
	var a model.WifiArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	id, err := e.wifiAdapter(a.GUID)
	if err != nil {
		return nil, err
	}
	nets, err := e.sys.wifiNetworks(id)
	if err != nil {
		return nil, ipc.Errorf(codeFailed, "не удалось получить список сетей: %v", err)
	}
	if nets == nil {
		nets = []model.WifiNetwork{}
	}
	return nets, nil
}

func (e *Engine) cmdWifiConnect(args json.RawMessage) (any, error) {
	var a model.WifiArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	id, err := e.wifiAdapter(a.GUID)
	if err != nil {
		return nil, err
	}
	if !validProfile(a.Profile) {
		return nil, ipc.Errorf(ipc.CodeBadArgs, "неверное имя профиля Wi-Fi")
	}
	if err := e.sys.wifiConnect(id, a.Profile); err != nil {
		return nil, ipc.Errorf(codeFailed, "не удалось подключиться: %v", err)
	}
	e.log.Info("wifi connect requested", "id", id)
	return nil, nil
}

func validProfile(p string) bool {
	if p == "" || len(p) > maxProfileLen || !utf8.ValidString(p) {
		return false
	}
	return !strings.ContainsFunc(p, unicode.IsControl)
}

// cmdApps adds an exe to one of the process lists (removing it from the
// other) or removes it.
func (e *Engine) cmdApps(args json.RawMessage, add bool) (any, error) {
	var a model.AppArgs
	if err := decodeArgs(args, &a); err != nil {
		return nil, err
	}
	if a.List != model.AppListSensitive && a.List != model.AppListBulk {
		return nil, ipc.Errorf(ipc.CodeBadArgs, "неизвестный список %q", a.List)
	}
	exe, err := normalizeExe(a.Exe)
	if err != nil {
		return nil, err
	}
	next, err := e.updateConfig(func(c *config.Config) error {
		target, other := &c.Apps.Sensitive, &c.Apps.Bulk
		if a.List == model.AppListBulk {
			target, other = other, target
		}
		*target = slices.DeleteFunc(*target, func(s string) bool { return s == exe })
		if add {
			*other = slices.DeleteFunc(*other, func(s string) bool { return s == exe })
			if len(*target) >= maxAppsPerList {
				return ipc.Errorf(ipc.CodeBadArgs, "в списке уже %d программ, больше добавить нельзя", maxAppsPerList)
			}
			*target = append(*target, exe)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	e.class.SetApps(next.Apps)
	signal(e.reconfig)
	return next.Apps, nil
}

// capApps cuts the process lists of a hand-edited or older config to
// maxAppsPerList, the limit apps.add keeps, so the config still loads.
func capApps(c *config.Config, log *slog.Logger) {
	for _, l := range []struct {
		name string
		apps *[]string
	}{{model.AppListSensitive, &c.Apps.Sensitive}, {model.AppListBulk, &c.Apps.Bulk}} {
		if n := len(*l.apps); n > maxAppsPerList {
			log.Warn("process list cut to its limit", "list", l.name, "had", n, "limit", maxAppsPerList)
			*l.apps = (*l.apps)[:maxAppsPerList]
		}
	}
}

// normalizeExe checks an exe file name from the GUI: a plain file name, no
// path, compared case-insensitively.
func normalizeExe(exe string) (string, error) {
	exe = strings.ToLower(strings.TrimSpace(exe))
	switch {
	case exe == "":
		return "", ipc.Errorf(ipc.CodeBadArgs, "пустое имя программы")
	case len(exe) > maxExeLen, !utf8.ValidString(exe), strings.ContainsAny(exe, `/\:*?"<>|`),
		strings.ContainsFunc(exe, unicode.IsControl), exe == ".", exe == "..":
		return "", ipc.Errorf(ipc.CodeBadArgs, "нужно имя файла программы, без пути: %q", exe)
	}
	return exe, nil
}
