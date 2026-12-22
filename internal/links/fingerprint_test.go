package links

import "testing"

func TestSameDescription(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{"Remote NDIS Compatible Device", "Remote NDIS Compatible Device", true},
		{"Remote NDIS Compatible Device", "remote ndis compatible device #2", true},
		{"Remote NDIS Compatible Device #2", "Remote NDIS Compatible Device #13", true},
		{"Remote NDIS Compatible Device", "Remote NDIS Compatible Device v2", false},
		{"Adapter #", "Adapter", false},
		{"Adapter #2a", "Adapter", false},
		{"Realtek PCIe GbE Family Controller", "Intel(R) Ethernet Connection (7) I219-V", false},
		{"", "", true},
	}
	for _, tt := range tests {
		if got := sameDescription(tt.a, tt.b); got != tt.want {
			t.Errorf("sameDescription(%q, %q) = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}

func TestUSBVidPid(t *testing.T) {
	tests := []struct {
		name                    string
		instanceID, componentID string
		want                    string
	}{
		{"rndis instance id", `USB\VID_2A70&PID_9024&MI_00\7&5270e31&3&0000`, `USB\Class_ef&SubClass_04&Prot_01`, "VID_2A70&PID_9024"},
		{"lower case", `usb\vid_05ac&pid_12a8&mi_02\2`, "", "VID_05AC&PID_12A8"},
		{"no interface suffix", `USB\VID_04E8&PID_6863`, "", "VID_04E8&PID_6863"},
		{"falls back to component id", `ROOT\NET\0000`, `usb\vid_0bda&pid_8179`, "VID_0BDA&PID_8179"},
		{"instance id wins over component id", `USB\VID_1111&PID_2222\5`, `usb\vid_0bda&pid_8179`, "VID_1111&PID_2222"},
		{"pci device", `PCI\VEN_8086&DEV_15BC&SUBSYS_E0001458&REV_10\3&11583659&0&FE`, `PCI\VEN_8086&DEV_15BC`, ""},
		{"too short vid", `USB\VID_12&PID_3456`, "", ""},
		{"non hex pid", `USB\VID_1234&PID_ZZZZ`, "", ""},
		{"pid missing", `USB\VID_1234\5`, "", ""},
		{"empty", "", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := usbVidPid(tt.instanceID, tt.componentID); got != tt.want {
				t.Errorf("usbVidPid(%q, %q) = %q, want %q", tt.instanceID, tt.componentID, got, tt.want)
			}
		})
	}
}
