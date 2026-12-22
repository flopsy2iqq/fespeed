//go:build !windows

package engine

// defaultSystem on other systems: the engine builds, but every OS call fails
// with errUnsupported, so interception never starts.
func defaultSystem() system { return portableSystem() }
