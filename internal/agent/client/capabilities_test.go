package client

import (
	"runtime"
	"testing"
)

func TestAgentCapabilitiesIncludeImplementedPots(t *testing.T) {
	set := map[string]bool{}
	for _, capability := range agentCapabilities() {
		set[capability] = true
	}
	for _, capability := range []string{
		"pot.bacnet", "pot.coap", "pot.dns", "pot.elasticsearch", "pot.ftp", "pot.http", "pot.https", "pot.imap", "pot.imaps", "pot.kafka",
		"pot.ldap", "pot.ldaps", "pot.memcached", "pot.modbus", "pot.mongodb", "pot.mqtt", "pot.mssql", "pot.mysql",
		"pot.oracle", "pot.pop3", "pot.pop3s", "pot.postgresql", "pot.rdp", "pot.redis", "pot.rtsp-camera", "pot.smb",
		"pot.s7comm", "pot.smtp", "pot.smtps", "pot.snmp", "pot.ssh", "pot.telnet", "pot.tftp", "pot.vnc", "pot.web-template",
		"pot.zookeeper",
		"decoy.file",
		"network.ipv6",
		"web.ai_defense", "web.ai_interaction", "web.ai_chat", "terminal.ai_interaction",
		"control.pot_receipt",
	} {
		if !set[capability] {
			t.Fatalf("agentCapabilities() is missing %s", capability)
		}
	}
	if set["sense.passive"] != (runtime.GOOS == "linux") {
		t.Fatalf("sense.passive availability does not match %s", runtime.GOOS)
	}
	if set["decoy.monitor.inotify"] != (runtime.GOOS == "linux") {
		t.Fatalf("decoy.monitor.inotify availability does not match %s", runtime.GOOS)
	}
	if set["decoy.monitor.kqueue"] != (runtime.GOOS == "darwin") {
		t.Fatalf("decoy.monitor.kqueue availability does not match %s", runtime.GOOS)
	}
	if set["decoy.monitor.win32_fs"] != (runtime.GOOS == "windows") {
		t.Fatalf("decoy.monitor.win32_fs availability does not match %s", runtime.GOOS)
	}
}
