package links

import (
	"testing"

	"github.com/flopsy2iqq/fespeed/internal/model"
)

func TestKindOf(t *testing.T) {
	tests := []struct {
		name        string
		ifType      uint32
		description string
		componentID string
		want        model.LinkKind
	}{
		{"wifi by iftype", 71, "Intel(R) Wi-Fi 6 AX201 160MHz", `PCI\VEN_8086&DEV_A0F0`, model.KindWiFi},
		{"wifi wins over mobile words", 71, "Remote NDIS wireless", "", model.KindWiFi},
		{"wwanpp iftype 243", 243, "Some modem", "", model.KindMobile},
		{"wwanpp2 iftype 244", 244, "", "", model.KindMobile},
		{"rndis description", 6, "Remote NDIS based Internet Sharing Device", `USB\Class_ef&SubClass_04&Prot_01`, model.KindMobile},
		{"rndis upper case", 6, "REMOTE NDIS COMPATIBLE DEVICE", "", model.KindMobile},
		{"rndis in component id", 6, "Android phone", `usb\ms_comp_rndis`, model.KindMobile},
		{"pdanet description", 6, "PdaNet Broadband Adapter", "pneteth", model.KindMobile},
		{"pnet in component id only", 6, "Broadband Adapter", "pneteth", model.KindMobile},
		{"ncm", 6, "UsbNcm Host Device", `USB\Class_02&SubClass_0d`, model.KindMobile},
		{"mobile broadband", 6, "Generic Mobile Broadband Adapter", "", model.KindMobile},
		{"rndis class id without words", 6, "Some USB network device", `USB\Class_ef&SubClass_04&Prot_01`, model.KindMobile},
		{"rndis wireless class id", 6, "Some USB network device", `USB\Class_e0&SubClass_01&Prot_03`, model.KindMobile},
		{"iphone usb tethering", 6, "Apple Mobile Device Ethernet", `USB\VID_05AC&PID_12A8&MI_02`, model.KindMobile},
		{"ethernet", 6, "Intel(R) Ethernet Connection (7) I219-V", `PCI\VEN_8086&DEV_15BC`, model.KindEthernet},
		{"realtek ethernet", 6, "Realtek PCIe GbE Family Controller", `PCI\VEN_10EC&DEV_8168&REV_15`, model.KindEthernet},
		// Bluetooth PAN reports IfType 6, but it is a phone sharing its
		// mobile connection, not a wired Ethernet link.
		{"bluetooth pan", 6, "Bluetooth Device (Personal Area Network) #2", `BTH\MS_BTHPAN`, model.KindMobile},
		{"bluetooth pan by component id", 6, "Сетевое устройство Bluetooth", `BTH\MS_BTHPAN`, model.KindMobile},
		{"bluetooth pan by description", 6, "Bluetooth Device (Personal Area Network)", "", model.KindMobile},
		{"usb ethernet dongle stays ethernet", 6, "Realtek USB GbE Family Controller", `USB\VID_0BDA&PID_8153&REV_3000`, model.KindEthernet},
		{"prop virtual", 53, "Speedify Tunnel", "Wintun", model.KindOther},
		{"tunnel", 131, "Teredo Tunneling Pseudo-Interface", "", model.KindOther},
		{"loopback", 24, "Software Loopback Interface 1", "", model.KindOther},
		{"ppp", 23, "WAN Miniport (PPPOE)", "ms_pppoeminiport", model.KindOther},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := KindOf(tt.ifType, tt.description, tt.componentID); got != tt.want {
				t.Errorf("KindOf(%d, %q, %q) = %q, want %q", tt.ifType, tt.description, tt.componentID, got, tt.want)
			}
		})
	}
}

func TestIsOverlay(t *testing.T) {
	tests := []struct {
		name                            string
		alias, description, componentID string
		want                            bool
	}{
		{"our adapter", "fespeed", "fespeed", "wintun", true},
		{"our adapter alias case", "FeSpeed", "", "", true},
		{"radmin", "Radmin VPN", "Famatech Radmin VPN Ethernet Adapter", `{B06D84D1-AF78-41EC-A5B9-3CCE676528B2}\RvNetMP60`, true},
		{"radmin component only", "x", "y", `{B06D84D1-AF78-41EC-A5B9-3CCE676528B2}\RvNetMP60`, true},
		{"radmin bare component", "x", "y", "rvnetmp60", true},
		{"zerotier component", "x", "y", "zttap300", true},
		{"tap root component", "x", "y", `root\tap0901`, true},
		{"tap bare component", "x", "y", "tap0901", true},
		{"wintun component case", "x", "y", "Wintun", true},
		{"ovpn dco component", "x", "y", "ovpn-dco", true},
		{"hyper-v component", "x", "y", "VMS_MP", true},
		{"speedify description", "Подключение по локальной сети", "Speedify Virtual Adapter", "tap0901cn", true},
		{"zerotier description", "ZeroTier One [154a350c86c2daed]", "ZeroTier Virtual Port", "", true},
		{"tap description", "x", "TAP-Windows Adapter V9", "", true},
		{"wintun description", "x", "Wintun Userspace Tunnel", "", true},
		{"openvpn description", "x", "OpenVPN Data Channel Offload", "", true},
		{"wireguard description", "x", "WireGuard Tunnel", "", true},
		{"radmin description", "x", "Famatech Radmin VPN Ethernet Adapter", "", true},
		{"hyper-v description", "vEthernet (Default Switch)", "Hyper-V Virtual Ethernet Adapter #2", "", true},
		{"description case", "x", "zerotier virtual port", "", true},
		{"ethernet", "Ethernet 2", "Intel(R) Ethernet Connection (7) I219-V", `PCI\VEN_8086&DEV_15BC`, false},
		{"pdanet", "PdaNet Broadband Connection", "PdaNet Broadband Adapter", "pneteth", false},
		{"rndis phone", "Ethernet 3", "Remote NDIS based Internet Sharing Device", `USB\Class_ef&SubClass_04&Prot_01`, false},
		{"component prefix is not a match", "x", "y", "tap0901cn", false},
		{"component substring is not a match", "x", "y", `root\mywintunclone`, false},
		{"alias containing fespeed is not ours", "fespeed backup", "y", "", false},
		{"empty", "", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsOverlay(tt.alias, tt.description, tt.componentID); got != tt.want {
				t.Errorf("IsOverlay(%q, %q, %q) = %v, want %v", tt.alias, tt.description, tt.componentID, got, tt.want)
			}
		})
	}
}
