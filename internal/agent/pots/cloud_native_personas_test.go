package pots

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/honeynet/honeynet/internal/agent/potcert"
	"github.com/honeynet/honeynet/internal/agent/protocol"
)

func assertNoDecoyGiveaways(t *testing.T, resp *http.Response, body string) {
	t.Helper()
	if srv := resp.Header.Get("Server"); strings.Contains(strings.ToLower(srv), "nginx") {
		t.Fatalf("unexpected nginx Server header giveaway: %q", srv)
	}
	if xpb := resp.Header.Get("X-Powered-By"); xpb != "" {
		t.Fatalf("unexpected X-Powered-By giveaway: %q", xpb)
	}
	if nosniff := resp.Header.Get("X-Content-Type-Options"); nosniff == "nosniff" {
		t.Fatalf("unexpected Go stdlib X-Content-Type-Options: nosniff giveaway")
	}
	if body == "404 page not found\n" {
		t.Fatalf("leaked Go stdlib 404 body")
	}
}

func TestCloudNativePersonasAuthenticResponsesAndCredentials(t *testing.T) {
	certs, err := potcert.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	client := webTemplateHTTPClient()

	startPersona := func(t *testing.T, code, scheme string) (string, chan protocol.Event) {
		t.Helper()
		svc, err := New(code, certs)
		if err != nil {
			t.Fatalf("New(%q): %v", code, err)
		}
		port := freePort(t)
		events := make(chan protocol.Event, 32)
		tgt := protocol.PotTarget{
			ID:      "pot-" + code,
			Service: code,
			Port:    port,
			Config:  map[string]any{"bind": "127.0.0.1"},
		}
		if err := svc.Start(context.Background(), tgt, func(ev protocol.Event) { events <- ev }); err != nil {
			t.Fatalf("Start(%q): %v", code, err)
		}
		t.Cleanup(func() { _ = svc.Stop() })
		return scheme + "://127.0.0.1:" + strconv.Itoa(port), events
	}

	t.Run(ServiceK8sAPIServer, func(t *testing.T) {
		base, events := startPersona(t, ServiceK8sAPIServer, "https")
		for _, tc := range []struct {
			path       string
			wantStatus int
			wantSubstr string
		}{
			{"/healthz", 200, "ok"},
			{"/version", 200, `"gitVersion":"v1.29.4"`},
			{"/api/v1", 200, `"APIResourceList"`},
			{"/apis", 200, `"APIGroupList"`},
			{"/api/v1/secrets", 401, `"kind":"Status"`},
		} {
			resp, err := client.Get(base + tc.path)
			if err != nil {
				t.Fatal(err)
			}
			bodyBytes, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			body := string(bodyBytes)
			assertNoDecoyGiveaways(t, resp, body)
			if resp.StatusCode != tc.wantStatus || resp.Header.Get("Audit-Id") == "" || !strings.Contains(body, tc.wantSubstr) {
				t.Fatalf("GET %s = %d Audit-Id=%q body=%s", tc.path, resp.StatusCode, resp.Header.Get("Audit-Id"), body)
			}
		}

		// Bearer token capture -> web.credential
		req, _ := http.NewRequest(http.MethodGet, base+"/api/v1/pods", nil)
		req.Header.Set("Authorization", "Bearer eyJhbGciOiJSUzI1NiIsImtpZCI6ImthcGktdG9rIn0.fake.sig")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assertNoDecoyGiveaways(t, resp, string(bodyBytes))
		if resp.StatusCode != http.StatusUnauthorized || resp.Header.Get("Audit-Id") == "" {
			t.Fatalf("GET /api/v1/pods auth = %d", resp.StatusCode)
		}
		credEv := waitType(t, events, "web.credential")
		auth, ok := protocol.ReadAuthAttempt(credEv.Payload)
		if !ok || auth.Token != "eyJhbGciOiJSUzI1NiIsImtpZCI6ImthcGktdG9rIn0.fake.sig" {
			t.Fatalf("missing bearer token on k8s-apiserver credential event: %+v", credEv.Payload)
		}
	})

	t.Run(ServiceDockerRegistry, func(t *testing.T) {
		base, events := startPersona(t, ServiceDockerRegistry, "http")
		resp, err := client.Get(base + "/v2/")
		if err != nil {
			t.Fatal(err)
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		body := string(bodyBytes)
		assertNoDecoyGiveaways(t, resp, body)
		if resp.StatusCode != http.StatusUnauthorized ||
			resp.Header.Get("Docker-Distribution-Api-Version") != "registry/2.0" ||
			!strings.HasPrefix(resp.Header.Get("Www-Authenticate"), "Bearer ") ||
			!strings.Contains(body, `"UNAUTHORIZED"`) {
			t.Fatalf("GET /v2/ = %d headers=%v body=%s", resp.StatusCode, resp.Header, body)
		}

		tokenReq, _ := http.NewRequest(http.MethodGet, base+"/v2/token?service=registry.docker.io", nil)
		tokenReq.SetBasicAuth("ci-pusher", "RegSecret!42")
		tResp, err := client.Do(tokenReq)
		if err != nil {
			t.Fatal(err)
		}
		tBody, _ := io.ReadAll(tResp.Body)
		_ = tResp.Body.Close()
		assertNoDecoyGiveaways(t, tResp, string(tBody))
		credEv := waitType(t, events, "web.credential")
		if credEv.Payload["username"] != "ci-pusher" || credEv.Payload["password"] != "RegSecret!42" {
			t.Fatalf("docker-registry Basic auth mismatch: %#v", credEv.Payload)
		}

		notFoundResp, err := client.Get(base + "/nonexistent")
		if err != nil {
			t.Fatal(err)
		}
		nfBody, _ := io.ReadAll(notFoundResp.Body)
		_ = notFoundResp.Body.Close()
		assertNoDecoyGiveaways(t, notFoundResp, string(nfBody))
		if notFoundResp.StatusCode != http.StatusNotFound || !strings.Contains(string(nfBody), `"UNSUPPORTED"`) {
			t.Fatalf("unexpected docker-registry 404: %d %s", notFoundResp.StatusCode, string(nfBody))
		}
	})

	t.Run(ServiceSpringActuator, func(t *testing.T) {
		base, _ := startPersona(t, ServiceSpringActuator, "http")
		for _, tc := range []struct {
			path       string
			wantSubstr string
		}{
			{"/actuator", `"_links"`},
			{"/actuator/health", `"status":"UP"`},
			{"/actuator/info", `"erp-gateway-service"`},
			{"/actuator/env", `"spring.datasource.password":{"value":"******"}`},
			{"/actuator/mappings", `"dispatcherServlet"`},
		} {
			resp, err := client.Get(base + tc.path)
			if err != nil {
				t.Fatal(err)
			}
			bodyBytes, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			assertNoDecoyGiveaways(t, resp, string(bodyBytes))
			if resp.StatusCode != http.StatusOK || !strings.Contains(string(bodyBytes), tc.wantSubstr) {
				t.Fatalf("GET %s = %d body=%s", tc.path, resp.StatusCode, string(bodyBytes))
			}
		}

		nfResp, err := client.Get(base + "/unknown-probe")
		if err != nil {
			t.Fatal(err)
		}
		nfBody, _ := io.ReadAll(nfResp.Body)
		_ = nfResp.Body.Close()
		assertNoDecoyGiveaways(t, nfResp, string(nfBody))
		if nfResp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET /unknown-probe = %d", nfResp.StatusCode)
		}
	})

	t.Run(ServiceNacos, func(t *testing.T) {
		base, events := startPersona(t, ServiceNacos, "http")
		rootResp, err := client.Get(base + "/")
		if err != nil {
			t.Fatal(err)
		}
		_ = rootResp.Body.Close()
		if rootResp.StatusCode != http.StatusFound || rootResp.Header.Get("Location") != "/nacos/" {
			t.Fatalf("GET / = %d Location=%q", rootResp.StatusCode, rootResp.Header.Get("Location"))
		}

		uiResp, err := client.Get(base + "/nacos/")
		if err != nil {
			t.Fatal(err)
		}
		uiBody, _ := io.ReadAll(uiResp.Body)
		_ = uiResp.Body.Close()
		assertNoDecoyGiveaways(t, uiResp, string(uiBody))
		if uiResp.StatusCode != http.StatusOK || !strings.Contains(string(uiBody), "<title>Nacos</title>") {
			t.Fatalf("GET /nacos/ = %d", uiResp.StatusCode)
		}

		loginResp, err := client.PostForm(base+"/nacos/v1/auth/users/login", url.Values{"username": {"nacos"}, "password": {"Nacos#2026"}})
		if err != nil {
			t.Fatal(err)
		}
		loginBody, _ := io.ReadAll(loginResp.Body)
		_ = loginResp.Body.Close()
		assertNoDecoyGiveaways(t, loginResp, string(loginBody))
		if loginResp.StatusCode != http.StatusForbidden || !strings.Contains(string(loginBody), `"unknown user!"`) {
			t.Fatalf("POST /nacos/v1/auth/users/login = %d body=%s", loginResp.StatusCode, string(loginBody))
		}
		credEv := waitType(t, events, "web.credential")
		if credEv.Payload["username"] != "nacos" || credEv.Payload["password"] != "Nacos#2026" {
			t.Fatalf("nacos credential mismatch: %#v", credEv.Payload)
		}

		cfgResp, err := client.Get(base + "/nacos/v1/cs/configs?dataId=app.yaml&group=DEFAULT_GROUP")
		if err != nil {
			t.Fatal(err)
		}
		cfgBody, _ := io.ReadAll(cfgResp.Body)
		_ = cfgResp.Body.Close()
		assertNoDecoyGiveaways(t, cfgResp, string(cfgBody))
		if cfgResp.StatusCode != http.StatusForbidden {
			t.Fatalf("GET /nacos/v1/cs/configs = %d", cfgResp.StatusCode)
		}
	})

	t.Run(ServiceXXLJob, func(t *testing.T) {
		base, events := startPersona(t, ServiceXXLJob, "http")
		toLoginResp, err := client.Get(base + "/xxl-job-admin/toLogin")
		if err != nil {
			t.Fatal(err)
		}
		toLoginBody, _ := io.ReadAll(toLoginResp.Body)
		_ = toLoginResp.Body.Close()
		assertNoDecoyGiveaways(t, toLoginResp, string(toLoginBody))
		if toLoginResp.StatusCode != http.StatusOK || !strings.Contains(string(toLoginBody), "XXL-JOB") {
			t.Fatalf("GET /xxl-job-admin/toLogin = %d", toLoginResp.StatusCode)
		}

		loginResp, err := client.PostForm(base+"/xxl-job-admin/login", url.Values{"userName": {"admin"}, "password": {"123456"}})
		if err != nil {
			t.Fatal(err)
		}
		loginBody, _ := io.ReadAll(loginResp.Body)
		_ = loginResp.Body.Close()
		assertNoDecoyGiveaways(t, loginResp, string(loginBody))
		var ret map[string]any
		if json.Unmarshal(loginBody, &ret) != nil || ret["code"] != float64(500) {
			t.Fatalf("xxl-job login JSON = %s", string(loginBody))
		}
		credEv := waitType(t, events, "web.credential")
		if credEv.Payload["username"] != "admin" || credEv.Payload["password"] != "123456" {
			t.Fatalf("xxl-job credential mismatch: %#v", credEv.Payload)
		}

		apiReq, _ := http.NewRequest(http.MethodPost, base+"/xxl-job-admin/api/beat", strings.NewReader("{}"))
		apiReq.Header.Set("XXL-JOB-ACCESS-TOKEN", "xxl_exec_secret_99")
		apiResp, err := client.Do(apiReq)
		if err != nil {
			t.Fatal(err)
		}
		apiBody, _ := io.ReadAll(apiResp.Body)
		_ = apiResp.Body.Close()
		assertNoDecoyGiveaways(t, apiResp, string(apiBody))
		tokEv := waitType(t, events, "web.credential")
		if auth, ok := protocol.ReadAuthAttempt(tokEv.Payload); !ok || auth.Token != "xxl_exec_secret_99" {
			t.Fatalf("xxl-job token not captured: %#v", tokEv.Payload)
		}
	})

	t.Run(ServiceMinIOConsole, func(t *testing.T) {
		base, events := startPersona(t, ServiceMinIOConsole, "http")
		rootResp, err := client.Get(base + "/")
		if err != nil {
			t.Fatal(err)
		}
		rootBody, _ := io.ReadAll(rootResp.Body)
		_ = rootResp.Body.Close()
		assertNoDecoyGiveaways(t, rootResp, string(rootBody))
		if rootResp.StatusCode != http.StatusOK || !strings.Contains(string(rootBody), "MinIO Console") {
			t.Fatalf("GET / = %d", rootResp.StatusCode)
		}

		healthResp, err := client.Get(base + "/minio/health/live")
		if err != nil {
			t.Fatal(err)
		}
		healthBody, _ := io.ReadAll(healthResp.Body)
		_ = healthResp.Body.Close()
		assertNoDecoyGiveaways(t, healthResp, string(healthBody))
		if healthResp.StatusCode != http.StatusOK || !strings.Contains(string(healthBody), `"ok"`) {
			t.Fatalf("GET /minio/health/live = %d %s", healthResp.StatusCode, string(healthBody))
		}

		loginReq, _ := http.NewRequest(http.MethodPost, base+"/api/v1/login", strings.NewReader(`{"accessKey":"minioadmin","secretKey":"Minio#2026"}`))
		loginReq.Header.Set("Content-Type", "application/json")
		loginResp, err := client.Do(loginReq)
		if err != nil {
			t.Fatal(err)
		}
		loginBody, _ := io.ReadAll(loginResp.Body)
		_ = loginResp.Body.Close()
		assertNoDecoyGiveaways(t, loginResp, string(loginBody))
		if loginResp.StatusCode != http.StatusUnauthorized || !strings.Contains(string(loginBody), `"invalid login"`) {
			t.Fatalf("POST /api/v1/login = %d %s", loginResp.StatusCode, string(loginBody))
		}
		credEv := waitType(t, events, "web.credential")
		if credEv.Payload["username"] != "minioadmin" || credEv.Payload["password"] != "Minio#2026" {
			t.Fatalf("minio credential mismatch: %#v", credEv.Payload)
		}
	})
}
