// Package sysconf reads and, where the spec allows it, changes the Windows
// network configuration around fespeed: interface flags (forwarding, weak host
// send), the route analysis behind the "other-vpn" pause, Speedify and Wi-Fi
// "minimize connections" warnings, interface metrics ("metrics fix" and
// "metrics restore") and the DNS client cache.
//
// The pure parts (route analysis, the restore file format) build on every OS;
// the Windows API calls live in *_windows.go files.
package sysconf

// IfFlags are the IPv4 interface flags that make interception unsafe
// (spec 7, pause "forwarding").
type IfFlags struct {
	Forwarding   bool
	WeakHostSend bool
}
