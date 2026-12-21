//go:build !linux && !darwin && !windows

package config

func defaultConfigPath() string {
	return "/etc/honeynet/agent.json"
}

func defaultStateDir() string {
	return "/var/lib/honeynet-agent"
}

func defaultTemplateRoot() string {
	return "/opt/honeynet-agent/templates/web/services"
}
