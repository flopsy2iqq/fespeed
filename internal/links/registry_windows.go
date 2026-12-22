package links

import (
	"golang.org/x/sys/windows/registry"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

// netClassKey is the device class key of network adapters. Each numbered
// subkey describes one adapter; NetCfgInstanceId is its interface GUID.
const netClassKey = `SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}`

// regAdapter is what the class key tells about one adapter.
type regAdapter struct {
	componentID      string // e.g. `USB\Class_ef&SubClass_04&Prot_01`, "pneteth"
	deviceInstanceID string // e.g. `USB\VID_2A70&PID_9024&MI_00\7&5270e31&3&0000`
}

// readNetClass reads the network class key into a map by interface GUID. It is
// best effort: unreadable subkeys are skipped and a missing key gives nil.
// Reading needs no administrator rights.
func readNetClass() map[model.LinkID]regAdapter {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, netClassKey, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil
	}
	defer k.Close()
	names, _ := k.ReadSubKeyNames(-1) // a partial list is still useful
	out := make(map[model.LinkID]regAdapter, len(names))
	for _, name := range names {
		if !isDigits(name) { // skip "Properties", "Configuration"
			continue
		}
		sk, err := registry.OpenKey(k, name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		guid, _, err := sk.GetStringValue("NetCfgInstanceId")
		if err != nil {
			sk.Close()
			continue
		}
		id := model.NormalizeLinkID(guid)
		if id == "" {
			sk.Close()
			continue
		}
		var a regAdapter
		a.componentID, _, _ = sk.GetStringValue("ComponentId")
		a.deviceInstanceID, _, _ = sk.GetStringValue("DeviceInstanceID")
		sk.Close()
		out[id] = a
	}
	return out
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
