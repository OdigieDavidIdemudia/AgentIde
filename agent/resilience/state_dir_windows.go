//go:build windows

package resilience

import (
	"os"
	"path/filepath"
)

// defaultStateDir returns %ProgramData%\AgentIde. The service config and
// reports already live under ProgramData, which is durable across reboots and
// not a directory that temp cleaners or EDRs target.
func defaultStateDir() string {
	base := os.Getenv("ProgramData")
	if base == "" {
		base = `C:\ProgramData`
	}
	return filepath.Join(base, "AgentIde")
}
