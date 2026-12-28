package pots

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// webErrorResponse defines a single HTTP error response shape without any
// cross-persona giveaway headers (such as Go's X-Content-Type-Options: nosniff).
type webErrorResponse struct {
	Status      int
	ContentType string
	Headers     map[string]string
	Body        string
}

// webErrorProfile defines authentic authentication-failure and non-auth probe
// (404/405) responses for a specific Web template product.
type webErrorProfile struct {
	AuthFail       webErrorResponse
	SOAPAuthFail   *webErrorResponse
	ProbeNotFound  webErrorResponse
	GETNotFound    *webErrorResponse
}

var webAuthPathIndicators = []string{
	"login", "logon", "logout", "signin", "sign_in", "sign-in",
	"auth", "session", "verify", "captcha", "check", "oauth",
	"token", "sso", "saml", "cas", "ldap", "rpc", "j_security_check",
	"wp-login", "xmlrpc", "entry.cgi", "luci", "owa", "autodiscover",
	"dologin", "usercheck", "authenticate", "validate", "sdk", "wsman",
}

// isWebAuthMutation reports whether an unmatched HTTP mutation targets an
// authentication/session endpoint or carries extracted credentials/tokens.
func isWebAuthMutation(r *http.Request, hasExtractedAuth bool) bool {
	if hasExtractedAuth {
		return true
	}
	if r == nil || r.URL == nil {
		return false
	}
	target := strings.ToLower(r.URL.Path)
	if r.URL.RawQuery != "" {
		target += "?" + strings.ToLower(r.URL.RawQuery)
	}
	for _, kw := range webAuthPathIndicators {
		if strings.Contains(target, kw) {
			return true
		}
	}
	return false
}

func isSOAPOrXMLRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	if r.Header.Get("SOAPAction") != "" {
		return true
	}
	ct := strings.ToLower(r.Header.Get("Content-Type"))
	accept := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(ct, "xml") || (!strings.Contains(accept, "text/html") && strings.Contains(accept, "xml"))
}

func isStructuredMutationRequest(r *http.Request) bool {
	return isXHRJSONRequest(r) || isSOAPOrXMLRequest(r)
}

func renderWebErrorBody(tmpl string, r *http.Request) string {
	if !strings.Contains(tmpl, "{{path}}") {
		return tmpl
	}
	reqPath := "/"
	if r != nil && r.URL != nil && r.URL.Path != "" {
		reqPath = r.URL.Path
	}
	// JSON vs HTML safe escaping depending on template prefix.
	trimmed := strings.TrimSpace(tmpl)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		safeJSONPath := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\r", "", "\n", "").Replace(reqPath)
		return strings.ReplaceAll(tmpl, "{{path}}", safeJSONPath)
	}
	return strings.ReplaceAll(tmpl, "{{path}}", html.EscapeString(reqPath))
}

func writeWebErrorResponse(w http.ResponseWriter, r *http.Request, resp webErrorResponse) {
	for k, v := range resp.Headers {
		if v == "" || w.Header().Get(k) != "" {
			continue
		}
		if strings.EqualFold(k, "WWW-Authenticate") {
			if strings.Contains(v, "{{digest}}") {
				var nonceBytes [8]byte
				_, _ = rand.Read(nonceBytes[:])
				hostSeed := ""
				if r != nil {
					hostSeed = r.Host
				}
				realmGUID := strings.ToUpper(personaSeedHex(hostSeed, "digest-realm", 16))
				v = fmt.Sprintf(`Digest realm="Digest:%s", nonce="%s", qop="auth"`, realmGUID, hex.EncodeToString(nonceBytes[:]))
			}
			w.Header()["WWW-Authenticate"] = []string{v}
			continue
		}
		w.Header().Set(k, v)
	}
	ct := resp.ContentType
	if ct == "" {
		ct = "text/html; charset=utf-8"
	}
	body := renderWebErrorBody(resp.Body, r)
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	status := resp.Status
	if status < 200 || status > 599 {
		status = http.StatusNotFound
	}
	w.WriteHeader(status)
	if r == nil || r.Method != http.MethodHead {
		_, _ = io.WriteString(w, body)
	}
}

func writeWebTemplateAuthFailure(w http.ResponseWriter, r *http.Request, code string) {
	prof := lookupWebErrorProfile(code)
	if prof.SOAPAuthFail != nil && isSOAPOrXMLRequest(r) {
		writeWebErrorResponse(w, r, *prof.SOAPAuthFail)
		return
	}
	writeWebErrorResponse(w, r, prof.AuthFail)
}

func writeWebTemplateProbeError(w http.ResponseWriter, r *http.Request, code string) {
	prof := lookupWebErrorProfile(code)
	if r != nil && (r.Method == http.MethodGet || r.Method == http.MethodHead) && prof.GETNotFound != nil {
		writeWebErrorResponse(w, r, *prof.GETNotFound)
		return
	}
	writeWebErrorResponse(w, r, prof.ProbeNotFound)
}

func nginxNotFoundHTML(version string) string {
	return fmt.Sprintf("<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>%s</center>\r\n</body>\r\n</html>\r\n", version)
}

func tomcatStatusHTML(status int, reason, version string) string {
	return fmt.Sprintf("<!doctype html><html lang=\"en\"><head><title>HTTP Status %d – %s</title></head><body><h1>HTTP Status %d – %s</h1><hr class=\"line\" /><p><b>Type</b> Status Report</p><p><b>Message</b> {{path}}</p><hr class=\"line\" /><h3>%s</h3></body></html>", status, reason, status, reason, version)
}

func iisNotFoundHTML() string {
	return "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\r\n<html xmlns=\"http://www.w3.org/1999/xhtml\"><head><title>404 - File or directory not found.</title></head><body><div id=\"header\"><h1>Server Error</h1></div><div id=\"content\"><h2>404 - File or directory not found.</h2><h3>The resource you are looking for might have been removed, had its name changed, or is temporarily unavailable.</h3></div></body></html>\r\n"
}

func lookupWebErrorProfile(code string) webErrorProfile {
	if prof, ok := webErrorProfiles[code]; ok {
		return prof
	}
	return webErrorProfile{
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"error":"unauthorized"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=utf-8",
			Body:        nginxNotFoundHTML("nginx"),
		},
	}
}

// webErrorProfiles maps every single code in webStaticTemplateList (all 68 static
// templates) to its authentic product/framework error schemas.
var webErrorProfiles = map[string]webErrorProfile{
	// --- Spring Boot / Java Enterprise Apps ---
	"ruoyi": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"msg":"用户名或密码错误","code":500}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"status":404,"error":"Not Found","message":"No message available","path":"{{path}}"}`,
		},
		GETNotFound: &webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html;charset=UTF-8",
			Body:        `<html><body><h1>Whitelabel Error Page</h1><p>This application has no explicit mapping for /error, so you are seeing this as a fallback.</p><div>There was an unexpected error (type=Not Found, status=404).</div></body></html>`,
		},
	},
	"canal": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"code":50000,"message":"用户名或密码错误","data":null}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"status":404,"error":"Not Found","path":"{{path}}"}`,
		},
	},
	"tomcat": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "text/html;charset=utf-8",
			Body:        tomcatStatusHTML(401, "Unauthorized", "Apache Tomcat/8.5.15"),
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html;charset=utf-8",
			Body:        tomcatStatusHTML(404, "Not Found", "Apache Tomcat/8.5.15"),
		},
	},
	"jspspy": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "text/html;charset=utf-8",
			Body:        `<html><head><title>JspSpy</title></head><body><span style="color:red">Password Invalid!</span></body></html>`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html;charset=utf-8",
			Body:        tomcatStatusHTML(404, "Not Found", "Apache Tomcat/8.5.32"),
		},
	},
	"weblogic": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json; charset=UTF-8",
			Body:        `{"detail":"Authentication denied: Boot identity not valid","status":401}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=UTF-8",
			Body:        `<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.0 Draft//EN"><HTML><HEAD><TITLE>Error 404--Not Found</TITLE></HEAD><BODY bgcolor="white"><FONT FACE=Helvetica><BR CLEAR=all><H2>Error 404--Not Found</H2><H3>From RFC 2068 <i>Hypertext Transfer Protocol -- HTTP/1.1</i>:</H3><H4>10.4.5 404 Not Found</H4></FONT></BODY></HTML>`,
		},
	},
	"websphere": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json; charset=UTF-8",
			Body:        `{"errorCode":"CWWKS1100A","errorMessage":"CWWKS1100A: Authentication did not succeed for user ID."}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=UTF-8",
			Body:        `SRVE0255E: A WebGroup/Virtual Host to handle {{path}} has not been defined.`,
		},
	},
	"jenkins": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json;charset=utf-8",
			Body:        `{"status":"error","message":"Invalid password/token for user"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html;charset=utf-8",
			Body:        `<html><head><meta http-equiv="Content-Type" content="text/html;charset=utf-8"/><title>Error 404 Not Found</title></head><body><h2>HTTP ERROR 404 Not Found</h2><table><tr><th>URI:</th><td>{{path}}</td></tr><tr><th>STATUS:</th><td>404</td></tr></table></body></html>`,
		},
	},
	"jira": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json;charset=UTF-8",
			Headers:     map[string]string{"X-Seraph-LoginReason": "AUTHENTICATED_FAILED"},
			Body:        `{"errorMessages":["Login failed"],"errors":{}}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json;charset=UTF-8",
			Body:        `{"status-code":404,"message":"null for uri: {{path}}"}`,
		},
	},
	"confluence": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json;charset=UTF-8",
			Headers:     map[string]string{"X-Seraph-LoginReason": "AUTHENTICATED_FAILED"},
			Body:        `{"statusCode":401,"data":{"authorized":false,"valid":true,"errors":[]},"message":"Authentication failed"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json;charset=UTF-8",
			Body:        `{"statusCode":404,"message":"No resource found at {{path}}"}`,
		},
	},

	// --- VMware / Microsoft / Virtualization & Mail ---
	"esxi": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"error":"InvalidLogin","message":"Cannot complete login due to an incorrect user name or password."}`,
		},
		SOAPAuthFail: &webErrorResponse{
			Status:      http.StatusInternalServerError,
			ContentType: "text/xml; charset=utf-8",
			Body:        `<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:vim25="urn:vim25"><soapenv:Body><soapenv:Fault><faultcode>ServerFaultCode</faultcode><faultstring>Cannot complete login due to an incorrect user name or password.</faultstring><detail><InvalidLoginFault xmlns="urn:vim25"/></detail></soapenv:Fault></soapenv:Body></soapenv:Envelope>`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/plain; charset=utf-8",
			Body:        "404 Not Found\n",
		},
	},
	"exchange": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json; charset=utf-8",
			Headers:     map[string]string{"X-OWA-Error": "Microsoft.Exchange.Clients.Owa2.Server.Core.OwaADUserNotFoundException"},
			Body:        `{"ErrorCode":1,"ErrorMessage":"The user name or password you entered isn't correct. Try entering it again."}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=utf-8",
			Body:        iisNotFoundHTML(),
		},
	},
	"iis": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"Message":"Authorization has been denied for this request."}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusMethodNotAllowed,
			ContentType: "text/html; charset=utf-8",
			Body:        "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" \"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\r\n<html><head><title>405 - HTTP verb used to access this page is not allowed.</title></head><body><h1>Server Error</h1><h2>405 - HTTP verb used to access this page is not allowed.</h2></body></html>\r\n",
		},
		GETNotFound: &webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=utf-8",
			Body:        iisNotFoundHTML(),
		},
	},
	"coremail": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=UTF-8",
			Body:        `{"code":"FA_INVALID_ACCOUNT","message":"账号或密码错误"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=UTF-8",
			Body:        `<html><head><title>Coremail - 404</title></head><body><h1>HTTP Status 404</h1></body></html>`,
		},
	},
	"zimbra": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"Body":{"Fault":{"Code":{"Value":"soap:Sender"},"Reason":{"Text":"authentication failed"},"Detail":{"Error":{"Code":"account.AUTH_FAILED"}}}}}`,
		},
		SOAPAuthFail: &webErrorResponse{
			Status:      http.StatusInternalServerError,
			ContentType: "application/soap+xml; charset=utf-8",
			Body:        `<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"><soap:Body><soap:Fault><soap:Code><soap:Value>soap:Sender</soap:Value></soap:Code><soap:Reason><soap:Text>authentication failed</soap:Text></soap:Reason><soap:Detail><Error xmlns="urn:zimbra"><Code>account.AUTH_FAILED</Code></Error></soap:Detail></soap:Fault></soap:Body></soap:Envelope>`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html;charset=utf-8",
			Body:        `<html><head><title>Error 404</title></head><body><h2>HTTP ERROR 404</h2><p>Problem accessing {{path}}. Reason: Not Found</p></body></html>`,
		},
	},
	"mailu": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json",
			Body:        `{"code":401,"message":"Wrong e-mail or password"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json",
			Body:        `{"code":404,"message":"The requested URL was not found on the server."}`,
		},
	},
	"poste": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"status":"error","message":"Invalid email or password"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"status":"error","message":"Route {{path}} not found"}`,
		},
	},

	// --- DevOps / Go / Node / Python Platforms ---
	"gitlab": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"error":"invalid_grant","error_description":"Invalid login or password."}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"error":"404 Not Found"}`,
		},
	},
	"kibana": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json; charset=utf-8",
			Headers:     map[string]string{"kbn-name": "kibana"},
			Body:        `{"statusCode":401,"error":"Unauthorized","message":"[security_exception] unable to authenticate user for REST request"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Headers:     map[string]string{"kbn-name": "kibana"},
			Body:        `{"statusCode":404,"error":"Not Found","message":"Not Found"}`,
		},
	},
	"portainer": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnprocessableEntity,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"message":"Invalid credentials","details":"Unauthorized"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"message":"Endpoint not found","details":"Resource not found"}`,
		},
	},
	"filebrowser": {
		AuthFail: webErrorResponse{
			Status:      http.StatusForbidden,
			ContentType: "text/plain; charset=utf-8",
			Body:        "403 Forbidden\n",
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/plain; charset=utf-8",
			Body:        "404 Not Found\n",
		},
	},
	"gophish": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"message":"Invalid username or password","success":false,"data":null}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"message":"Resource not found","success":false,"data":null}`,
		},
	},
	"cloudreve": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"code":40001,"msg":"密码错误或账号不存在"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"code":404,"msg":"Route not found"}`,
		},
	},
	"jumpserver": {
		AuthFail: webErrorResponse{
			Status:      http.StatusBadRequest,
			ContentType: "application/json",
			Body:        `{"error":"invalid_credentials","msg":"用户名或密码错误，请重新输入"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json",
			Body:        `{"detail":"Not found."}`,
		},
	},
	"baota": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"status":false,"msg":"账号或密码错误，请重新输入!","code":0}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=utf-8",
			Body:        `<!doctype html><html lang="en"><title>404 Not Found</title><h1>Not Found</h1><p>The requested URL was not found on the server.</p></html>`,
		},
	},
	"nginx": {
		AuthFail: webErrorResponse{
			Status:      http.StatusMethodNotAllowed,
			ContentType: "text/html",
			Body:        "<html>\r\n<head><title>405 Not Allowed</title></head>\r\n<body>\r\n<center><h1>405 Not Allowed</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n",
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusMethodNotAllowed,
			ContentType: "text/html",
			Body:        "<html>\r\n<head><title>405 Not Allowed</title></head>\r\n<body>\r\n<center><h1>405 Not Allowed</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>\r\n",
		},
		GETNotFound: &webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html",
			Body:        nginxNotFoundHTML("nginx"),
		},
	},

	// --- VPN / Firewall / Security Appliances ---
	"cisco-vpn": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "text/xml; charset=utf-8",
			Body:        `<?xml version="1.0" encoding="UTF-8"?><config-auth client="vpn" type="auth-reply"><error id="15">Login failed.</error></config-auth>`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=utf-8",
			Body:        `<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>`,
		},
	},
	"sangfor-vpn": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"errno":1005,"msg":"用户名或密码错误","success":false}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=utf-8",
			Body:        `<html><head><title>404 Not Found</title></head><body>404 Not Found</body></html>`,
		},
	},
	"sangfor-fcg": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"success":false,"errcode":1001,"msg":"用户名或密码错误"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"success":false,"errcode":404,"msg":"unsupported action"}`,
		},
	},
	"ac-sangfor": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"opr":"login","success":false,"msg":"用户名或密码不正确"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"success":false,"msg":"invalid request"}`,
		},
	},
	"edr-sangfor": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"code":10101,"msg":"账号或密码错误","data":null}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"code":404,"msg":"API not found"}`,
		},
	},
	"fw-360": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"errno":1002,"errmsg":"用户名或密码错误"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"errno":404,"errmsg":"Not Found"}`,
		},
	},
	"fw-haofeng": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"result":"error","error_msg":"账号或密码错误"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=utf-8",
			Body:        `<html><head><title>404</title></head><body><h1>404 Not Found</h1></body></html>`,
		},
	},
	"fw-nsfocus": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Headers:     map[string]string{"Server": "NSFOCUS"},
			Body:        `{"ret":1,"msg":"用户名或密码错误，认证失败"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=utf-8",
			Headers:     map[string]string{"Server": "NSFOCUS"},
			Body:        nginxNotFoundHTML("NSFOCUS"),
		},
	},
	"fw-topsec": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"status":0,"errinfo":"用户名或密码错误"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=gb18030",
			Body:        `<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>`,
		},
	},
	"fw-zkww": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"state":"fail","reason":"Invalid username or password"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"state":"fail","reason":"Not Found"}`,
		},
	},
	"huorong-zd": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"errcode":2001,"errmsg":"账号或密码错误"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"errcode":404,"errmsg":"not found"}`,
		},
	},
	"kelai-qll": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"error_code":40101,"error_msg":"用户名或密码错误"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"error_code":40400,"error_msg":"未知接口"}`,
		},
	},
	"qzsec": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"retCode":"1001","retMsg":"用户认证失败"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"retCode":"404","retMsg":"接口不存在"}`,
		},
	},
	"tdp": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"code":10003,"message":"用户名或密码不正确"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"code":404,"message":"接口未定义"}`,
		},
	},
	"uniaccess-lr": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"result":false,"errorCode":"AUTH_ERR","errorMsg":"操作员账号或口令错误"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=utf-8",
			Body:        `<html><body><h1>HTTP Status 404</h1></body></html>`,
		},
	},
	"zhongke-kongzhi": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"ack":false,"error":"用户名或密码无效"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"ack":false,"error":"404 Not Found"}`,
		},
	},

	// --- OA / Industry Portals ---
	"electric": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Headers:     map[string]string{"Server": "nginx/1.18.0"},
			Body:        `{"respCode":"9999","respMsg":"用户口令校验失败"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=utf-8",
			Headers:     map[string]string{"Server": "nginx/1.18.0"},
			Body:        nginxNotFoundHTML("nginx/1.18.0"),
		},
	},
	"isport": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Headers:     map[string]string{"Server": "TencentWAF"},
			Body:        `{"retcode":401,"retmsg":"账号或密码错误"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Headers:     map[string]string{"Server": "TencentWAF"},
			Body:        `{"retcode":404,"retmsg":"service not found"}`,
		},
	},
	"oa": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"flag":0,"msg":"登录失败：用户名或密码错误"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=utf-8",
			Body:        `<html><head><title>404</title></head><body>请求的页面不存在</body></html>`,
		},
	},
	"oa-gov": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"state":0,"info":"账号或密码错误，请联系系统管理员"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"state":404,"info":"未找到请求资源"}`,
		},
	},
	"oa-tongda": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"status":0,"msg":"用户名或密码错误，注意区分大小写"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=utf-8",
			Body:        `<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>`,
		},
	},
	"oa-yy": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"errCode":"-1","errMsg":"用户代码或密码不正确"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=utf-8",
			Body:        `<html><body><h1>HTTP Status 404 - {{path}}</h1></body></html>`,
		},
	},

	// --- PHP / CMS / Hosting / Monitoring ---
	"wordpress": {
		AuthFail: webErrorResponse{
			Status:      http.StatusForbidden,
			ContentType: "application/json; charset=UTF-8",
			Body:        `{"code":"incorrect_password","message":"Error: The password you entered for the username is incorrect.","data":{"status":403}}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=UTF-8",
			Body:        `{"code":"rest_no_route","message":"No route was found matching the URL and request method.","data":{"status":404}}`,
		},
	},
	"joomla": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"errors":[{"title":"Username and password do not match or you do not have an account yet.","code":401}]}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"errors":[{"title":"Resource not found","code":404}]}`,
		},
	},
	"phpadmin": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"success":false,"error":"#1045 Cannot log in to the MySQL server"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=utf-8",
			Body:        nginxNotFoundHTML("nginx"),
		},
	},
	"thinkphp": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"code":0,"msg":"账号或密码错误","data":"","url":"","wait":3}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=utf-8",
			Body:        `<!DOCTYPE html><html><head><meta charset="UTF-8"><title>系统发生错误</title></head><body><div class="echo"></div><div class="exception"><h1>页面错误！请稍后再试～</h1></div></body></html>`,
		},
	},
	"zabbix": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json",
			Body:        `{"jsonrpc":"2.0","error":{"code":-32602,"message":"Invalid params.","data":"Incorrect user name or password or account is temporarily blocked."},"id":1}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=iso-8859-1",
			Body:        `<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN"><html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested URL {{path}} was not found on this server.</p></body></html>`,
		},
	},
	"nagios": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json",
			Body:        `{"error":"Invalid username or password."}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=iso-8859-1",
			Body:        `<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN"><html><head><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested URL {{path}} was not found on this server.</p></body></html>`,
		},
	},
	"cpanel": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"status":0,"message":"The login is invalid."}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"status":0,"message":"Invalid request URI."}`,
		},
	},
	"webmin": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "text/html; charset=UTF-8",
			Body:        `<h1>Error - Access denied</h1><p>Invalid username or password</p>`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=UTF-8",
			Body:        `<h1>Error - File not found</h1>`,
		},
	},

	// --- NAS / IoT / Hardware / Routers ---
	"synology-nas": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: `application/json; charset="UTF-8"`,
			Body:        `{"error":{"code":400},"success":false}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: `application/json; charset="UTF-8"`,
			Body:        `{"error":{"code":102},"success":false}`,
		},
	},
	"nas-qnap": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/xml; charset=UTF-8",
			Body:        `<?xml version="1.0" encoding="UTF-8" ?><QDocRoot version="1.0"><authPassed><![CDATA[0]]></authPassed><errorValue><![CDATA[-1]]></errorValue></QDocRoot>`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=UTF-8",
			Body:        `<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>`,
		},
	},
	"iot-hikcam": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: `application/xml; charset="UTF-8"`,
			Body:        `<?xml version="1.0" encoding="UTF-8"?><userCheck><statusValue>401</statusValue><statusString>Unauthorized</statusString><isActivated>true</isActivated></userCheck>`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: `application/xml; charset="UTF-8"`,
			Body:        `<?xml version="1.0" encoding="UTF-8"?><ResponseStatus version="1.0"><statusCode>4</statusCode><statusString>Invalid Operation</statusString></ResponseStatus>`,
		},
	},
	"intel-am": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "text/html",
			Headers:     map[string]string{"WWW-Authenticate": `{{digest}}`},
			Body:        `<html><head><title>401 Unauthorized</title></head><body><h1>401 Unauthorized</h1></body></html>`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html",
			Body:        `<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>`,
		},
	},
	"printer-dell": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "text/html; charset=UTF-8",
			Body:        `<html><head><title>401 Unauthorized</title></head><body><h2>Authentication Failed</h2></body></html>`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=UTF-8",
			Body:        `<html><head><title>404 Not Found</title></head><body><h2>404 Object Not Found</h2></body></html>`,
		},
	},
	"router-aruba": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json",
			Body:        `{"_global_result":{"status":"1","status_str":"Authentication failed"}}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html",
			Body:        `<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>`,
		},
	},
	"router-cmcc": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json",
			Body:        `{"login_err":1,"msg":"密码错误"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html",
			Body:        `<html><head><title>404 Not Found</title></head><body>404 Not Found</body></html>`,
		},
	},
	"router-h3c": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"errCode":-1,"errMsg":"用户名或密码错误"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html",
			Body:        `<html><head><title>Document Error: Not Found</title></head><body><h2>Access Error: 404 -- Not Found</h2></body></html>`,
		},
	},
	"router-ikuai": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"Result":10001,"ErrMsg":"用户名或密码错误"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"Result":404,"ErrMsg":"Action not found"}`,
		},
	},
	"router-openwrt": {
		AuthFail: webErrorResponse{
			Status:      http.StatusForbidden,
			ContentType: "application/json",
			Body:        `{"id":1,"result":null,"error":{"code":-32000,"message":"Access denied"}}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/plain",
			Body:        "Not Found\n",
		},
	},
	"router-ruijie": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"code":-1,"msg":"密码错误，请重新输入","data":null}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html; charset=utf-8",
			Body:        `<html><head><title>404 Not Found</title></head><body>404 Not Found</body></html>`,
		},
	},
	"router-tplink": {
		AuthFail: webErrorResponse{
			Status:      http.StatusOK,
			ContentType: "application/json; charset=utf-8",
			Body:        `{"error_code":-40401,"data":{"code":-40401}}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html",
			Body:        `<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>`,
		},
	},
	"routos": {
		AuthFail: webErrorResponse{
			Status:      http.StatusUnauthorized,
			ContentType: "application/json",
			Body:        `{"error":401,"message":"Unauthorized","detail":"Invalid user name or password (6)"}`,
		},
		ProbeNotFound: webErrorResponse{
			Status:      http.StatusNotFound,
			ContentType: "text/html",
			Body:        `<!DOCTYPE html><html><head><title>Error 404: Not Found</title></head><body><h1>Error 404: Not Found</h1></body></html>`,
		},
	},
}
