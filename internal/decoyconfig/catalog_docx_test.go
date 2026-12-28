package decoyconfig

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"io"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func parseINI(t *testing.T, text string) map[string]map[string]string {
	t.Helper()
	sections := map[string]map[string]string{"": {}}
	current := ""
	for lineNo, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			current = strings.TrimSpace(line[1 : len(line)-1])
			if current == "" {
				t.Fatalf("line %d: empty INI section", lineNo+1)
			}
			if _, ok := sections[current]; !ok {
				sections[current] = map[string]string{}
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) == "" {
			t.Fatalf("line %d: invalid INI entry %q", lineNo+1, rawLine)
		}
		sections[current][strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return sections
}

func assertNoGiveawayMarkers(t *testing.T, kind, rendered string) {
	t.Helper()
	for _, forbidden := range []string{"cny_", "canary_token=", "token=sk_live_", "hn-canary-"} {
		if strings.Contains(rendered, forbidden) {
			t.Fatalf("RenderCanary(%s) leaked giveaway marker %q:\n%s", kind, forbidden, rendered)
		}
	}
}

func TestNewCanaryTemplatesSyntaxAndVerbatimValues(t *testing.T) {
	user := "ops_a1b2c3d4"
	secret := "Kp9$mVx2!qLz8_wR4nYt"
	host := "10.42.88.19"
	token := "sk_live_9a8B7c6D5e4F3g2H1j0K"

	t.Run("aws_credentials", func(t *testing.T) {
		spec, err := Parse(KindAWSCredentials, []byte(`{"path":"/home/ops/.aws/credentials","canary_username":"ops_a1b2c3d4","canary_secret":"Kp9$mVx2!qLz8_wR4nYt","canary_host":"10.42.88.19","canary_port":"8443","canary_token":"AKIAIOSFODNN7EXAMPLE"}`))
		if err != nil {
			t.Fatalf("Parse failed: %v", err)
		}
		if spec.Mode != "0600" {
			t.Fatalf("default mode = %q, want 0600", spec.Mode)
		}
		text := string(Render(KindAWSCredentials, "aws12345", "AWS ReadOnly\nInjected", spec))
		assertNoGiveawayMarkers(t, KindAWSCredentials, text)
		ini := parseINI(t, text)
		if ini["default"]["aws_access_key_id"] != "AKIAIOSFODNN7EXAMPLE" ||
			ini["default"]["aws_secret_access_key"] != secret ||
			ini["default"]["region"] != "us-east-1" {
			t.Fatalf("unexpected [default] section: %#v", ini["default"])
		}
		if ini["prod-readonly"]["aws_access_key_id"] != "AKIAIOSFODNN7EXAMPLE" ||
			ini["prod-readonly"]["aws_secret_access_key"] != secret ||
			ini["prod-readonly"]["role_session_name"] != user ||
			ini["prod-readonly"]["endpoint_url"] != "https://10.42.88.19:8443" {
			t.Fatalf("unexpected [prod-readonly] section: %#v", ini["prod-readonly"])
		}
	})

	t.Run("docker_config", func(t *testing.T) {
		spec := Spec{
			Path:           "/home/ops/.docker/config.json",
			CanaryUsername: user,
			CanarySecret:   secret,
			CanaryHost:     host,
			CanaryPort:     "5443",
			CanaryToken:    token,
		}
		raw := RenderCanary(KindDockerConfig, "dkr12345", "Docker Auth", spec)
		assertNoGiveawayMarkers(t, KindDockerConfig, string(raw))
		var doc struct {
			Auths map[string]struct {
				Auth          string `json:"auth"`
				IdentityToken string `json:"identitytoken"`
			} `json:"auths"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("invalid docker config JSON: %v\n%s", err, raw)
		}
		entry, ok := doc.Auths["10.42.88.19:5443"]
		if !ok {
			t.Fatalf("missing registry entry in auths: %#v", doc.Auths)
		}
		decoded, err := base64.StdEncoding.DecodeString(entry.Auth)
		if err != nil {
			t.Fatalf("auth is not valid base64: %v", err)
		}
		if string(decoded) != user+":"+secret {
			t.Fatalf("decoded auth = %q, want %q", string(decoded), user+":"+secret)
		}
		if entry.IdentityToken != token {
			t.Fatalf("identitytoken = %q, want %q", entry.IdentityToken, token)
		}
	})

	t.Run("spring_application_yml", func(t *testing.T) {
		specialSecret := `Kp9#m:Vx2!q'L"z8$@`
		spec := Spec{
			Path:           "/opt/app/application-prod.yml",
			CanaryUsername: user,
			CanarySecret:   specialSecret,
			CanaryHost:     host,
			CanaryPort:     "3307",
			CanaryToken:    token,
		}
		raw := RenderCanary(KindSpringApplicationYML, "spr12345", "Spring Prod\nHeader", spec)
		assertNoGiveawayMarkers(t, KindSpringApplicationYML, string(raw))
		var doc struct {
			Spring struct {
				Datasource struct {
					URL      string `yaml:"url"`
					Username string `yaml:"username"`
					Password string `yaml:"password"`
				} `yaml:"datasource"`
				Data struct {
					Redis struct {
						Host     string `yaml:"host"`
						Port     int    `yaml:"port"`
						Password string `yaml:"password"`
					} `yaml:"redis"`
				} `yaml:"data"`
				Cloud struct {
					Nacos struct {
						Discovery struct {
							ServerAddr string `yaml:"server-addr"`
							Username   string `yaml:"username"`
							Password   string `yaml:"password"`
						} `yaml:"discovery"`
					} `yaml:"nacos"`
				} `yaml:"cloud"`
			} `yaml:"spring"`
			Security struct {
				JWT struct {
					Secret string `yaml:"secret"`
				} `yaml:"jwt"`
			} `yaml:"security"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("invalid spring YAML: %v\n%s", err, raw)
		}
		if !strings.Contains(doc.Spring.Datasource.URL, "10.42.88.19:3307") ||
			doc.Spring.Datasource.Username != user ||
			doc.Spring.Datasource.Password != specialSecret {
			t.Fatalf("unexpected datasource config: %#v", doc.Spring.Datasource)
		}
		if doc.Spring.Data.Redis.Host != host || doc.Spring.Data.Redis.Password != specialSecret || doc.Spring.Data.Redis.Port != 6379 {
			t.Fatalf("unexpected redis config: %#v", doc.Spring.Data.Redis)
		}
		if doc.Spring.Cloud.Nacos.Discovery.ServerAddr != "10.42.88.19:8848" ||
			doc.Spring.Cloud.Nacos.Discovery.Username != user ||
			doc.Spring.Cloud.Nacos.Discovery.Password != specialSecret {
			t.Fatalf("unexpected nacos config: %#v", doc.Spring.Cloud.Nacos.Discovery)
		}
		if doc.Security.JWT.Secret != token {
			t.Fatalf("unexpected jwt secret: %q", doc.Security.JWT.Secret)
		}
	})

	t.Run("shell_history", func(t *testing.T) {
		spec := Spec{
			Path:           "/home/ops/.bash_history",
			CanaryUsername: user,
			CanarySecret:   secret,
			CanaryHost:     host,
			CanaryPort:     "3309",
			CanaryToken:    token,
		}
		text := string(RenderCanary(KindShellHistory, "sh123456", "Ops History", spec))
		assertNoGiveawayMarkers(t, KindShellHistory, text)
		for _, want := range []string{"ssh ", "mysql ", "curl ", "kubectl ", user, secret, host, "3309", token} {
			if !strings.Contains(text, want) {
				t.Errorf("shell_history missing %q:\n%s", want, text)
			}
		}
		for _, offensive := range []string{"| sh", "| bash", "/dev/tcp", "nc -e", "rm -rf", "chmod +s", "base64 -d", "wget "} {
			if strings.Contains(text, offensive) {
				t.Fatalf("shell_history contained unexpected payload fragment %q:\n%s", offensive, text)
			}
		}
	})

	t.Run("npmrc", func(t *testing.T) {
		spec := Spec{
			Path:           "/home/ops/.npmrc",
			CanaryUsername: user,
			CanarySecret:   secret,
			CanaryHost:     host,
			CanaryPort:     "4873",
			CanaryToken:    token,
		}
		text := string(RenderCanary(KindNPMRC, "npm12345", "Private npm", spec))
		assertNoGiveawayMarkers(t, KindNPMRC, text)
		ini := parseINI(t, text)
		root := ini[""]
		if root["@corp:registry"] != "https://10.42.88.19:4873/repository/npm-private/" ||
			root["//10.42.88.19:4873/repository/npm-private/:_authToken"] != token ||
			root["//10.42.88.19:4873/repository/npm-private/:username"] != user ||
			root["//10.42.88.19:4873/repository/npm-private/:always-auth"] != "true" {
			t.Fatalf("unexpected npmrc entries: %#v", root)
		}
	})

	t.Run("terraform_tfstate", func(t *testing.T) {
		spec := Spec{
			Path:           "/opt/infra/terraform.tfstate",
			CanaryUsername: user,
			CanarySecret:   secret,
			CanaryHost:     host,
			CanaryPort:     "5433",
			CanaryToken:    token,
		}
		raw1 := RenderCanary(KindTerraformTFState, "tf123456", "Terraform Prod", spec)
		raw2 := RenderCanary(KindTerraformTFState, "tf123456", "Terraform Prod", spec)
		if !bytes.Equal(raw1, raw2) {
			t.Fatal("terraform_tfstate rendering must be deterministic")
		}
		assertNoGiveawayMarkers(t, KindTerraformTFState, string(raw1))
		var state struct {
			Version          int    `json:"version"`
			TerraformVersion string `json:"terraform_version"`
			Serial           int    `json:"serial"`
			Lineage          string `json:"lineage"`
			Outputs          map[string]struct {
				Value     string `json:"value"`
				Type      string `json:"type"`
				Sensitive bool   `json:"sensitive"`
			} `json:"outputs"`
			Resources []struct {
				Mode      string `json:"mode"`
				Type      string `json:"type"`
				Name      string `json:"name"`
				Instances []struct {
					Attributes map[string]any `json:"attributes"`
				} `json:"instances"`
			} `json:"resources"`
		}
		if err := json.Unmarshal(raw1, &state); err != nil {
			t.Fatalf("invalid terraform_tfstate JSON: %v\n%s", err, raw1)
		}
		uuidRE := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
		if state.Version != 4 || state.TerraformVersion == "" || state.Serial <= 0 || !uuidRE.MatchString(state.Lineage) {
			t.Fatalf("unexpected terraform state header: %#v", state)
		}
		if state.Outputs["api_token"].Value != token || !state.Outputs["api_token"].Sensitive ||
			state.Outputs["db_password"].Value != secret || !state.Outputs["db_password"].Sensitive ||
			state.Outputs["api_endpoint"].Value != "https://10.42.88.19:5433" {
			t.Fatalf("unexpected terraform outputs: %#v", state.Outputs)
		}
		if len(state.Resources) != 1 || len(state.Resources[0].Instances) != 1 {
			t.Fatalf("unexpected terraform resources: %#v", state.Resources)
		}
		attrs := state.Resources[0].Instances[0].Attributes
		if attrs["address"] != host || attrs["port"] != float64(5433) || attrs["username"] != user || attrs["password"] != secret || attrs["endpoint"] != "10.42.88.19:5433" {
			t.Fatalf("unexpected resource attributes: %#v", attrs)
		}
	})
}

func TestDecoyTemplateCatalogCoversAll12TemplatesAndReturnsCopy(t *testing.T) {
	catalog := DecoyTemplateCatalog()
	if len(catalog) != 12 {
		t.Fatalf("len(DecoyTemplateCatalog()) = %d, want 12", len(catalog))
	}
	wantCategories := map[string]int{
		"endpoint_token": 0,
		"cloud_cred":     0,
		"devops_config":  0,
		"breadcrumb":     0,
	}
	validTokenKinds := map[string]bool{
		"password": true, "api_token": true, "ssh_key": true,
		"kube_token": true, "db_password": true, "git_pat": true,
	}
	seenKinds := map[string]bool{}
	hasDOCXTrue, hasDOCXFalse := false, false
	for _, meta := range catalog {
		if seenKinds[meta.Kind] {
			t.Fatalf("duplicate catalog kind %q", meta.Kind)
		}
		seenKinds[meta.Kind] = true
		if !IsCanaryTemplateKind(meta.Kind) || !ValidKind(meta.Kind) {
			t.Fatalf("catalog kind %q not recognized by IsCanaryTemplateKind/ValidKind", meta.Kind)
		}
		if _, ok := wantCategories[meta.Category]; !ok {
			t.Fatalf("unexpected category %q for kind %q", meta.Category, meta.Kind)
		}
		wantCategories[meta.Category]++
		if !validTokenKinds[meta.TokenKind] {
			t.Fatalf("unexpected token kind %q for kind %q", meta.TokenKind, meta.Kind)
		}
		if meta.Label == "" || meta.DefaultFilename == "" || meta.Description == "" {
			t.Fatalf("incomplete catalog metadata: %#v", meta)
		}
		if meta.SupportsDOCX {
			hasDOCXTrue = true
		} else {
			hasDOCXFalse = true
		}
	}
	for cat, count := range wantCategories {
		if count == 0 {
			t.Fatalf("category %q has zero catalog entries", cat)
		}
	}
	if !hasDOCXTrue || !hasDOCXFalse {
		t.Fatalf("expected both SupportsDOCX true and false across catalog (true=%v false=%v)", hasDOCXTrue, hasDOCXFalse)
	}

	// Verify callers mutating the returned slice cannot affect global state.
	originalKind := catalog[0].Kind
	catalog[0].Kind = "mutated"
	if got := DecoyTemplateCatalog()[0].Kind; got != originalKind {
		t.Fatalf("catalog mutation leaked: got %q, want %q", got, originalKind)
	}
}

func TestRenderCanaryDOCXValidOOXMLEscapesAndRejectsUnsafeURLs(t *testing.T) {
	title := `Q4 <Prod> & "Core" Ops 'Guide'`
	refURL := `https://10.42.88.19:8443/cb?id=1&tag=<x>"y"'z'`
	hint := `Contact <sec-ops> & check "runbook" 'v2'.`

	data1, err := RenderCanaryDOCX(title, refURL, hint)
	if err != nil {
		t.Fatalf("RenderCanaryDOCX failed: %v", err)
	}
	data2, err := RenderCanaryDOCX(title, refURL, hint)
	if err != nil {
		t.Fatalf("RenderCanaryDOCX second call failed: %v", err)
	}
	if !bytes.Equal(data1, data2) {
		t.Fatal("RenderCanaryDOCX output must be deterministic")
	}

	zr, err := zip.NewReader(bytes.NewReader(data1), int64(len(data1)))
	if err != nil {
		t.Fatalf("output is not a valid zip: %v", err)
	}
	files := map[string][]byte{}
	for _, f := range zr.File {
		lower := strings.ToLower(f.Name)
		for _, banned := range []string{"vbaproject", "macro", ".bin", ".exe", ".ps1", ".sh"} {
			if strings.Contains(lower, banned) {
				t.Fatalf("docx contains banned entry %q", f.Name)
			}
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open %s: %v", f.Name, err)
		}
		raw, err := io.ReadAll(rc)
		_ = rc.Close()
		if err != nil {
			t.Fatalf("read %s: %v", f.Name, err)
		}
		// Strictly validate XML well-formedness for every OOXML part.
		dec := xml.NewDecoder(bytes.NewReader(raw))
		for {
			if _, err := dec.Token(); err != nil {
				if err == io.EOF {
					break
				}
				t.Fatalf("%s is not valid XML: %v\n%s", f.Name, err, raw)
			}
		}
		files[f.Name] = raw
	}

	for _, required := range []string{"[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/_rels/document.xml.rels"} {
		if _, ok := files[required]; !ok {
			t.Fatalf("docx missing required part %q", required)
		}
	}

	// Raw XML must never contain unescaped injection tags or banned macro references.
	docRaw := string(files["word/document.xml"])
	relsRaw := string(files["word/_rels/document.xml.rels"])
	for _, unescaped := range []string{"<Prod>", "<sec-ops>", "<x>", "vbaProject", "attachedTemplate", "oleObject"} {
		if strings.Contains(docRaw, unescaped) || strings.Contains(relsRaw, unescaped) {
			t.Fatalf("unescaped or banned token %q found in OOXML", unescaped)
		}
	}
	for _, escaped := range []string{"&lt;Prod&gt;", "&amp;", "&#34;", "&#39;"} {
		if !strings.Contains(docRaw, escaped) {
			t.Fatalf("expected escaped sequence %q in word/document.xml:\n%s", escaped, docRaw)
		}
	}

	// Verify parsed relationship carries TargetMode="External" and exact unescaped URL.
	var rels docxRelationships
	if err := xml.Unmarshal(files["word/_rels/document.xml.rels"], &rels); err != nil {
		t.Fatalf("unmarshal document.xml.rels: %v", err)
	}
	if len(rels.Relationships) != 1 || rels.Relationships[0].ID != "rId1" || rels.Relationships[0].TargetMode != "External" || rels.Relationships[0].Target != refURL {
		t.Fatalf("unexpected document relationships: %#v", rels.Relationships)
	}

	// Verify parsed document.xml uses standard ECMA-376 namespaces and round-trips
	// title, hint, and hyperlink URL verbatim.
	var doc struct {
		XMLName xml.Name `xml:"http://schemas.openxmlformats.org/wordprocessingml/2006/main document"`
		Body    struct {
			Paragraphs []struct {
				Runs []struct {
					Text string `xml:"http://schemas.openxmlformats.org/wordprocessingml/2006/main t"`
				} `xml:"http://schemas.openxmlformats.org/wordprocessingml/2006/main r"`
				Hyperlink *struct {
					RelID string `xml:"http://schemas.openxmlformats.org/officeDocument/2006/relationships id,attr"`
					Run   struct {
						Text string `xml:"http://schemas.openxmlformats.org/wordprocessingml/2006/main t"`
					} `xml:"http://schemas.openxmlformats.org/wordprocessingml/2006/main r"`
				} `xml:"http://schemas.openxmlformats.org/wordprocessingml/2006/main hyperlink"`
			} `xml:"http://schemas.openxmlformats.org/wordprocessingml/2006/main p"`
		} `xml:"http://schemas.openxmlformats.org/wordprocessingml/2006/main body"`
	}
	if err := xml.Unmarshal(files["word/document.xml"], &doc); err != nil {
		t.Fatalf("unmarshal document.xml: %v", err)
	}
	var allText strings.Builder
	foundLink := false
	for _, p := range doc.Body.Paragraphs {
		for _, r := range p.Runs {
			allText.WriteString(r.Text)
			allText.WriteByte('\n')
		}
		if p.Hyperlink != nil && p.Hyperlink.RelID == "rId1" && p.Hyperlink.Run.Text == refURL {
			foundLink = true
		}
	}
	if !foundLink {
		t.Fatalf("document.xml missing rId1 hyperlink matching %q", refURL)
	}
	if !strings.Contains(allText.String(), title) || !strings.Contains(allText.String(), hint) {
		t.Fatalf("document.xml did not round-trip title/hint verbatim:\n%s", allText.String())
	}

	// Reject dangerous schemes, malformed hosts, and control/whitespace characters.
	badURLs := []string{
		"",
		"javascript:alert(1)",
		"JAVASCRIPT:alert(1)",
		"file:///etc/passwd",
		"data:text/html,<script>alert(1)</script>",
		"ftp://10.0.0.1/file",
		"smb://10.0.0.1/share",
		"//10.0.0.1/cb",
		"/relative/path",
		"https://",
		"https:///no-host",
		"https://10.0.0.1/cb\r\nX-Test: 1",
		"https://10.0.0.1/cb\n",
		"https://10.0.0.1/cb\x00",
		"https://10.0.0.1/cb with space",
		"https://10.0.0.1/" + strings.Repeat("a", maxDOCXURLLen),
	}
	for _, bad := range badURLs {
		if _, err := RenderCanaryDOCX("Ops Doc", bad, "hint"); err == nil {
			t.Errorf("RenderCanaryDOCX accepted unsafe URL %q", bad)
		}
	}
	if _, err := RenderCanaryDOCX("Bad\x00Title", "https://10.0.0.1/cb", "ok"); err == nil {
		t.Error("RenderCanaryDOCX accepted control char in title")
	}
	if _, err := RenderCanaryDOCX("Ok Title", "https://10.0.0.1/cb", "bad\x0bHint"); err == nil {
		t.Error("RenderCanaryDOCX accepted illegal XML control char in hint")
	}
}
