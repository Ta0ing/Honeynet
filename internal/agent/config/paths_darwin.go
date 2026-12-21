//go:build darwin

package config

import "os"

func defaultConfigPath() string {
	const legacy = "/usr/local/etc/honeynet/agent.json"
	if _, err := os.Stat(legacy); err == nil {
		return legacy
	}
	return "/Library/Application Support/Honeynet/agent.json"
}

func defaultStateDir() string {
	return "/Library/Application Support/Honeynet/state"
}

func defaultTemplateRoot() string {
	return "/Library/Honeynet/agent/templates/web/services"
}
