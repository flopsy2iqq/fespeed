package sysconf

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	modWcmAPI            = windows.NewLazySystemDLL("wcmapi.dll")
	procWcmQueryProperty = modWcmAPI.NewProc("WcmQueryProperty")
	procWcmFreeMemory    = modWcmAPI.NewProc("WcmFreeMemory")
)

// wcmGlobalPropertyMinimizePolicy is WCM_PROPERTY
// wcm_global_property_minimize_policy (wcmapi.h: domain_policy = 0,
// minimize_policy = 1, roaming_policy = 2, ...).
const wcmGlobalPropertyMinimizePolicy = 1

// wcmPolicyValue is WCM_POLICY_VALUE.
type wcmPolicyValue struct {
	Value         int32 // BOOL fValue
	IsGroupPolicy int32 // BOOL fIsGroupPolicy
}

// MinimizeConnections reports whether the Windows Connection Manager policy
// "minimize the number of simultaneous connections" (fMinimizeConnections) is
// in effect. While it is, Windows drops a Wi-Fi association when Ethernet is
// up, so a Wi-Fi dongle source cannot stay connected (spec 8 warning). The
// policy is only read, never changed.
func MinimizeConnections() (active bool, err error) {
	if err := procWcmQueryProperty.Find(); err != nil {
		return false, fmt.Errorf("sysconf: wcm query: %w", err)
	}
	var (
		size uint32
		data *byte
	)
	r, _, _ := procWcmQueryProperty.Call(
		0, // pInterface: global property
		0, // strProfileName
		wcmGlobalPropertyMinimizePolicy,
		0, // pReserved
		uintptr(unsafe.Pointer(&size)),
		uintptr(unsafe.Pointer(&data)),
	)
	if data != nil {
		defer procWcmFreeMemory.Call(uintptr(unsafe.Pointer(data)))
	}
	if r != 0 {
		return false, fmt.Errorf("sysconf: wcm query: %w", windows.Errno(r))
	}
	if data == nil || uintptr(size) < unsafe.Sizeof(wcmPolicyValue{}) {
		return false, fmt.Errorf("sysconf: wcm query: unexpected reply size %d", size)
	}
	v := (*wcmPolicyValue)(unsafe.Pointer(data))
	return v.Value != 0, nil
}
