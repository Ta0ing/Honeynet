package webtemplate

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

const validTemplate = `name: fake-oa
listen:
  port: 8080
pages:
  - path: /login
    method: post
    capture:
      fields: [username, password, username]
    response:
      status: 302
      headers:
        location: /index
  - path: /index
    response:
      body: Welcome
`

func TestParseNormalizesTemplate(t *testing.T) {
	document, err := Parse(validTemplate)
	if err != nil {
		t.Fatal(err)
	}
	if document.Pages[0].Method != http.MethodPost || document.Pages[0].Capture.EventType != "web.credential" {
		t.Fatalf("unexpected normalized route: %#v", document.Pages[0])
	}
	if len(document.Pages[0].Capture.Fields) != 2 || document.Pages[0].Response.Headers["Location"] != "/index" {
		t.Fatalf("unexpected fields or headers: %#v", document.Pages[0])
	}
	if document.Pages[1].Method != http.MethodGet || document.Pages[1].Response.Status != http.StatusOK {
		t.Fatalf("defaults not applied: %#v", document.Pages[1])
	}
}

func TestAIDefenseEventReservedForListener(t *testing.T) {
	content := strings.Replace(validTemplate, "fields: [username, password, username]", "fields: [action]\n      event_type: web.ai_defense", 1)
	for _, name := range []string{"web.ai_defense", "web.ai_interaction", "web.ai_chat", "terminal.ai_interaction"} {
		if _, err := Parse(strings.Replace(content, "web.ai_defense", name, 1)); !errors.Is(err, ErrReservedEventType) {
			t.Fatalf("reserved capture event %s error = %v", name, err)
		}
	}
	if _, err := Parse(strings.Replace(content, "web.ai_defense", "web.custom", 1)); err != nil {
		t.Fatalf("ordinary custom event rejected: %v", err)
	}
}

func TestParseRejectsUnsafeTemplates(t *testing.T) {
	tests := map[string]string{
		"unknown field":   strings.Replace(validTemplate, "name: fake-oa", "unknown: true\nname: fake-oa", 1),
		"duplicate route": strings.Replace(validTemplate, "  - path: /index", "  - path: /login\n    method: POST", 1),
		"header newline":  strings.Replace(validTemplate, "location: /index", "location: \"/index\\nInjected: yes\"", 1),
		"hop header":      strings.Replace(validTemplate, "location: /index", "content-length: \"99\"", 1),
		"event namespace": strings.Replace(validTemplate, "fields: [username, password, username]", "fields: [username]\n      event_type: ssh.credential", 1),
	}
	for name, content := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Parse(content); err == nil {
				t.Fatal("Parse accepted an unsafe template")
			}
		})
	}
}
