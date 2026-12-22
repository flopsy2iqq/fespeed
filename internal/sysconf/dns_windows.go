package sysconf

import (
	"fmt"

	"golang.org/x/sys/windows"
)

var (
	modDNSAPI                 = windows.NewLazySystemDLL("dnsapi.dll")
	procDnsFlushResolverCache = modDNSAPI.NewProc("DnsFlushResolverCache")
)

// FlushDNS empties the Windows DNS client cache (dnsapi!DnsFlushResolverCache,
// the call behind "ipconfig /flushdns"). Interception flushes it when it turns
// on and off (spec 6.9).
func FlushDNS() error {
	if err := procDnsFlushResolverCache.Find(); err != nil {
		return fmt.Errorf("sysconf: flush dns: %w", err)
	}
	r, _, callErr := procDnsFlushResolverCache.Call()
	if r == 0 {
		if callErr == nil || callErr == windows.ERROR_SUCCESS {
			callErr = windows.ERROR_GEN_FAILURE
		}
		return fmt.Errorf("sysconf: flush dns: %w", callErr)
	}
	return nil
}
