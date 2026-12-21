//go:build windows

package config

import (
	"os"
	"path/filepath"
)

func defaultConfigPath() string {
	if base := os.Getenv("ProgramData"); base != "" {
		return filepath.Join(base, "Honeynet", "agent.json")
	}
	return `C:\ProgramData\Honeynet\agent.json`
}

func defaultStateDir() string {
	if base := os.Getenv("ProgramData"); base != "" {
		return filepath.Join(base, "Honeynet", "state")
	}
	return `C:\ProgramData\Honeynet\state`
}

func defaultTemplateRoot() string {
	base := os.Getenv("ProgramFiles")
	if base == "" {
		base = `C:\Program Files`
	}
	return filepath.Join(base, "Honeynet", "templates", "web", "services")
}
