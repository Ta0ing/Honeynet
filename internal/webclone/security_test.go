package webclone

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestSSRFBlocksCloudIMDSAndMappedIPv6EvenWhenAllowed(t *testing.T) {
	cfg := SSRFConfig{
		AllowedCIDRs: []netip.Prefix{
			netip.MustParsePrefix("100.64.0.0/10"),
			netip.MustParsePrefix("192.0.0.0/24"),
			netip.MustParsePrefix("fd00:ec2::/64"),
		},
	}

	imdsTargets := []string{
		"100.100.100.200",
		"::ffff:100.100.100.200",
		"192.0.0.192",
		"::ffff:192.0.0.192",
		"fd00:ec2::254",
		"fd00:ec2::254%eth0",
		"169.254.169.254",
		"::ffff:169.254.169.254",
		"fe80::1%eth0",
	}
	for _, raw := range imdsTargets {
		addr := netip.MustParseAddr(raw)
		if err := ValidateTargetIP(addr, cfg); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("expected SSRF block for %s even with matching AllowedCIDRs, got %v", raw, err)
		}
		allowSpecific := addr
		if err := ValidateTargetIP(addr, SSRFConfig{AllowSpecificIP: &allowSpecific}); !errors.Is(err, ErrSSRFBlocked) {
			t.Fatalf("expected SSRF block for %s even when passed as AllowSpecificIP, got %v", raw, err)
		}
	}

	// Non-IMDS neighbor inside AllowedCIDRs remains allowed.
	if err := ValidateTargetIP(netip.MustParseAddr("100.100.100.201"), cfg); err != nil {
		t.Fatalf("expected non-IMDS allowed IP to pass, got %v", err)
	}
}

func TestSanitizeHTMLStripsDangerousURIs(t *testing.T) {
	base, _ := url.Parse("https://portal.example.test/login")
	rawHTML := `<!doctype html>
<html>
<head>
  <meta http-equiv="refresh" content="0;url=javascript:alert(1)">
  <link rel="icon" href="data:image/svg+xml,<svg onload=alert(1)>">
  <style>body { background: url("data:image/svg+xml,<svg/>"); color: #111; } .ok { background: url("data:image/png;base64,iVBORw0KGgo="); }</style>
</head>
<body>
  <a id="a1" href="javascript:alert(1)">js</a>
  <a id="a2" href="java&#x09;script:alert(2)">js-tab</a>
  <a id="a3" href="vbscript:msgbox(3)">vbs</a>
  <a id="a4" href="data:text/html,<script>alert(4)</script>">data-html</a>
  <a id="a5" href="#section">anchor</a>
  <a id="a6" href="/help">help</a>
  <a id="a7" href="mailto:soc@example.test">mail</a>
  <map name="m"><area href="javascript:alert(5)" alt="x"><area href="data:text/html,boom" alt="y"></map>
  <form id="f1" action="javascript:alert(6)"><button formaction="vbscript:boom">go</button></form>
  <form id="f2" action="data:text/html,<script>alert(7)</script>"></form>
  <img id="bad-svg" src="data:image/svg+xml,<svg onload=alert(8)>">
  <img id="good-png" src="data:image/png;base64,iVBORw0KGgo=">
  <img id="bad-srcset" srcset="ok.png 1x, javascript:alert(9) 2x">
  <iframe src="data:text/html,<script>alert(10)</script>"></iframe>
  <object data="javascript:alert(11)"></object>
  <embed src="data:text/html,boom">
</body>
</html>`

	out, _ := SanitizeHTML([]byte(rawHTML), base, false, "", nil)
	s := string(out)
	lower := strings.ToLower(s)
	for _, forbidden := range []string{
		"javascript:",
		"vbscript:",
		"data:text/html",
		"data:image/svg+xml",
		"<iframe",
		"<object",
		"<embed",
		"formaction=",
		"http-equiv=\"refresh\"",
	} {
		if strings.Contains(lower, forbidden) {
			t.Fatalf("sanitized HTML still contains %q:\n%s", forbidden, s)
		}
	}
	for _, mustKeep := range []string{
		`href="#section"`,
		`href="/help"`,
		`href="mailto:soc@example.test"`,
		`src="data:image/png;base64,iVBORw0KGgo="`,
		`action="/login"`,
	} {
		if !strings.Contains(s, mustKeep) {
			t.Fatalf("sanitized HTML unexpectedly removed safe attribute %q:\n%s", mustKeep, s)
		}
	}
}

func TestArchiveEntryCountBombRejected(t *testing.T) {
	// 1. Tar bomb with > MaxArchiveEntries 0-byte / directory entries.
	entries := make([]tarEntry, 0, MaxArchiveEntries+3)
	entries = append(entries,
		tarEntry{name: "config.json", body: []byte(`{"demo":{"root":"root","index":"index.html","https":true}}`)},
		tarEntry{name: "demo/root/index.html", body: []byte(`<!doctype html><html><body>ok</body></html>`)},
	)
	for i := 0; i < MaxArchiveEntries+1; i++ {
		entries = append(entries, tarEntry{
			name:     fmt.Sprintf("demo/root/dir-%d/", i),
			typeflag: tar.TypeDir,
		})
	}
	rawTarZst := packRawTarZst(t, entries)
	if err := ValidateBundle(rawTarZst); err == nil || !strings.Contains(err.Error(), "max entry count") {
		t.Fatalf("expected tar entry-count bomb rejection, got %v", err)
	}

	// 2. ZIP bomb with > MaxArchiveEntries 0-byte / directory entries.
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	idx, _ := zw.Create("index.html")
	_, _ = idx.Write([]byte(`<html><body>ok</body></html>`))
	for i := 0; i < MaxArchiveEntries; i++ {
		if _, err := zw.Create(fmt.Sprintf("empty-%d/", i)); err != nil {
			t.Fatal(err)
		}
	}
	_ = zw.Close()
	if _, err := ImportArchive(context.Background(), "zip-bomb", bytes.NewReader(zipBuf.Bytes())); err == nil || !strings.Contains(err.Error(), "max entry count") {
		t.Fatalf("expected zip entry-count bomb rejection, got %v", err)
	}

	// 3. ValidateBundle rejects a zstd frame whose Window_Descriptor (32 MiB) exceeds MaxBundleDecoderMemoryBytes (16 MiB).
	// RFC 8878 frame: magic(28 b5 2f fd) + FHD(00: non-single-segment) + WD(78: 1<<(10+15)=32 MiB) + empty last raw block(01 00 00).
	oversizedWindowFrame := []byte{0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x78, 0x01, 0x00, 0x00}
	if err := ValidateBundle(oversizedWindowFrame); !errors.Is(err, zstd.ErrWindowSizeExceeded) {
		t.Fatalf("expected ErrWindowSizeExceeded for 32 MiB zstd window, got %v", err)
	}
}
