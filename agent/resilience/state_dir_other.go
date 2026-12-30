//go:build !windows

package resilience

import "path/filepath"

// defaultStateDir returns /var/lib/agentide for the Linux daemon. The previous
// value was a hardcoded Windows path, which produced a relative path on Linux
// and let the state file land in the daemon's working directory instead of a
// persistent state directory.
func defaultStateDir() string {
	return filepath.Join(string(filepath.Separator), "var", "lib", "agentide")
}
