// Package install installs, updates and removes the fespeed service (spec 10),
// reports its state without administrator rights, unpacks the embedded
// wintun.dll and restarts fespeed.exe elevated through UAC.
package install

// State is the state of the fespeed service as seen by the service control
// manager.
type State int

const (
	NotInstalled State = iota
	Stopped
	StartPending
	StopPending
	Running
	Unknown
)

// String returns a stable lower-case name for logs.
func (s State) String() string {
	switch s {
	case NotInstalled:
		return "not-installed"
	case Stopped:
		return "stopped"
	case StartPending:
		return "start-pending"
	case StopPending:
		return "stop-pending"
	case Running:
		return "running"
	}
	return "unknown"
}

// stateFromSCM maps a SERVICE_STATUS.dwCurrentState value. fespeed never
// pauses, so the pause-related states map to Unknown.
func stateFromSCM(current uint32) State {
	switch current {
	case 1: // SERVICE_STOPPED
		return Stopped
	case 2: // SERVICE_START_PENDING
		return StartPending
	case 3: // SERVICE_STOP_PENDING
		return StopPending
	case 4: // SERVICE_RUNNING
		return Running
	}
	return Unknown
}
