package webclone

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/honeynet/honeynet/internal/store"
	"golang.org/x/net/html"
	"gorm.io/datatypes"
)

const (
	// DefaultMaxTotalBytes caps total downloaded/imported bytes per clone job (25 MiB).
	DefaultMaxTotalBytes = 25 * 1024 * 1024
	// DefaultMaxAssetBytes caps a single asset size (5 MiB).
	DefaultMaxAssetBytes = 5 * 1024 * 1024
	// DefaultMaxAssets caps total assets collected per clone job.
	DefaultMaxAssets = 128
	// DefaultTimeout bounds end-to-end online clone duration.
	DefaultTimeout = 15 * time.Second
)

var reNonSlug = regexp.MustCompile(`[^a-z0-9-]+`)

// CloneOptions configures an authorized online portal snapshot.
type CloneOptions struct {
	Name                   string
	TargetURL              string
	AllowedCIDRs           []netip.Prefix
	AllowSpecificIP        *netip.Addr
	BlockedCIDRs           []netip.Prefix
	AllowSameOriginScripts bool
	MaxTotalBytes          int64
	MaxAssetBytes          int64
	MaxAssets              int
	Timeout                time.Duration
	UserAgent              string
	// Transport optionally overrides the HTTP RoundTripper (intended for unit tests).
	// When nil, NewHardenedHTTPClient is always used with strict post-DNS SSRF blocking.
	Transport http.RoundTripper
}

// CloneResult holds the validated deterministic CAS WebBundle and extracted metadata.
type CloneResult struct {
	BundleBytes    []byte
	SHA256         string
	Name           string
	SourceURL      string
	FaviconMMH3    int32
	CaptureProfile FormCaptureProfile
	ErrorProfile   ErrorProfile
	FileCount      int
	TotalBytes     int64
	StrippedRefs   []string
}

// ToStoreModel maps CloneResult onto store.WebBundle.
func (r *CloneResult) ToStoreModel(id string) store.WebBundle {
	captureJSON, _ := json.Marshal(r.CaptureProfile)
	errorJSON, _ := json.Marshal(r.ErrorProfile)
	return store.WebBundle{
		Base:          store.Base{ID: id},
		SHA256:        r.SHA256,
		Name:          r.Name,
		SourceURL:     r.SourceURL,
		FaviconMMH3:   r.FaviconMMH3,
		CaptureFields: datatypes.JSON(captureJSON),
		ErrorProfile:  datatypes.JSON(errorJSON),
		FileCount:     r.FileCount,
		TotalBytes:    r.TotalBytes,
		Revision:      1,
	}
}

func (o CloneOptions) withDefaults() CloneOptions {
	if o.MaxTotalBytes <= 0 {
		o.MaxTotalBytes = DefaultMaxTotalBytes
	}
	if o.MaxAssetBytes <= 0 {
		o.MaxAssetBytes = DefaultMaxAssetBytes
	}
	if o.MaxAssets <= 0 {
		o.MaxAssets = DefaultMaxAssets
	}
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	if o.UserAgent == "" {
		o.UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	}
	return o
}

// NormalizeServiceName converts an arbitrary label into a safe [a-z0-9-]+ bundle slug.
func NormalizeServiceName(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "_", "-")
	s = reNonSlug.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if s == "" {
		return "", errors.New("webclone: invalid empty service name")
	}
	return s, nil
}

type fetchedAsset struct {
	absURL   string
	relPath  string
	body     []byte
	headers  http.Header
	status   int
	mimeType string
	isIcon   bool
	isCSS    bool
}

// CloneURL captures an authorized portal URL into a validated deterministic CAS .tar.zst WebBundle.
func CloneURL(ctx context.Context, opts CloneOptions) (*CloneResult, error) {
	opts = opts.withDefaults()
	svcName, err := NormalizeServiceName(opts.Name)
	if err != nil {
		return nil, err
	}
	targetURL, err := ValidateTargetURL(opts.TargetURL)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	var client *http.Client
	if opts.Transport != nil {
		client = &http.Client{
			Timeout:   opts.Timeout,
			Transport: opts.Transport,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) > DefaultMaxRedirects {
					return fmt.Errorf("%w: exceeded max %d redirects", ErrSSRFBlocked, DefaultMaxRedirects)
				}
				if _, err := ValidateTargetURL(req.URL.String()); err != nil {
					return err
				}
				if !SameOrigin(via[0].URL, req.URL) {
					return fmt.Errorf("%w: cross-origin redirect from %s to %s denied", ErrSSRFBlocked, via[0].URL.Host, req.URL.Host)
				}
				return nil
			},
		}
	} else {
		client = NewHardenedHTTPClient(SSRFConfig{
			AllowedCIDRs:    opts.AllowedCIDRs,
			AllowSpecificIP: opts.AllowSpecificIP,
			BlockedCIDRs:    opts.BlockedCIDRs,
			Timeout:         opts.Timeout,
			MaxRedirects:    DefaultMaxRedirects,
		})
	}

	var totalBytes int64
	rootBody, rootHdr, rootStatus, finalURL, err := fetchBounded(ctx, client, targetURL.String(), opts.UserAgent, opts.MaxAssetBytes)
	if err != nil {
		return nil, fmt.Errorf("webclone: fetch root %q: %w", targetURL.String(), err)
	}
	totalBytes += int64(len(rootBody))
	if totalBytes > opts.MaxTotalBytes {
		return nil, fmt.Errorf("webclone: root document exceeds total limit of %d bytes", opts.MaxTotalBytes)
	}

	// Detect login form and JSON API hints BEFORE stripping scripts.
	captureProfile, errProfile := DetectLoginForm(rootBody)

	// Extract same-origin HTML asset candidates.
	type queuedRef struct {
		rawURL string
		absURL string
		isIcon bool
		isCSS  bool
	}
	var (
		queue    []queuedRef
		seenURLs = map[string]struct{}{finalURL.String(): {}}
		stripped []string
		assetMap = make(map[string]string)
		assets   = make([]fetchedAsset, 0, 16)
	)
	enqueue := func(raw string, isIcon, isCSS bool) {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(raw, "#") || strings.HasPrefix(strings.ToLower(raw), "data:") {
			return
		}
		if isBeaconURL(raw) {
			stripped = append(stripped, "beacon_ref:"+raw)
			return
		}
		ref, err := url.Parse(raw)
		if err != nil {
			return
		}
		abs := finalURL.ResolveReference(ref)
		if !SameOrigin(finalURL, abs) {
			stripped = append(stripped, "external_ref:"+abs.String())
			return
		}
		if reMapRefSuffix.MatchString(abs.Path) {
			stripped = append(stripped, "sourcemap_ref:"+abs.String())
			return
		}
		absStr := abs.String()
		if _, ok := seenURLs[absStr]; ok {
			return
		}
		seenURLs[absStr] = struct{}{}
		queue = append(queue, queuedRef{rawURL: raw, absURL: absStr, isIcon: isIcon, isCSS: isCSS})
	}

	for _, r := range extractHTMLAssetRefs(rootBody, opts.AllowSameOriginScripts) {
		enqueue(r.rawURL, r.isIcon, r.isCSS)
	}
	// Always probe /favicon.ico for Shodan/FOFA mmh3 calculation.
	enqueue("/favicon.ico", true, false)

	usedPaths := map[string]struct{}{
		"index.html":     {},
		"index.html.res": {},
	}
	var faviconBytes []byte

	// BFS fetch loop with recursive CSS url(...) / @import extraction.
	for i := 0; i < len(queue) && len(assets) < opts.MaxAssets; i++ {
		item := queue[i]
		if totalBytes >= opts.MaxTotalBytes {
			break
		}
		body, hdr, status, respURL, err := fetchBounded(ctx, client, item.absURL, opts.UserAgent, opts.MaxAssetBytes)
		if err != nil || status < 200 || status >= 300 || len(body) == 0 {
			continue
		}
		if totalBytes+int64(len(body)) > opts.MaxTotalBytes {
			continue
		}
		totalBytes += int64(len(body))

		ct := hdr.Get("Content-Type")
		mediaType, _, _ := mime.ParseMediaType(ct)
		mediaType = strings.ToLower(mediaType)
		isCSS := item.isCSS || mediaType == "text/css" || strings.HasSuffix(strings.ToLower(respURL.Path), ".css")
		isIcon := item.isIcon || strings.Contains(mediaType, "icon") || strings.EqualFold(path.Base(respURL.Path), "favicon.ico")

		rel := safeAssetRelPath(respURL.Path, mediaType, usedPaths)
		if rel == "" {
			continue
		}
		usedPaths[rel] = struct{}{}
		usedPaths[rel+".res"] = struct{}{}

		assetMap[item.rawURL] = "/" + rel
		assetMap[item.absURL] = "/" + rel
		if respURL.Path != "" {
			assetMap[respURL.Path] = "/" + rel
		}

		if isIcon && len(faviconBytes) == 0 {
			faviconBytes = body
		}
		if isCSS {
			for _, cssRef := range extractCSSRefs(body) {
				if isBeaconURL(cssRef) {
					stripped = append(stripped, "css_beacon:"+cssRef)
					continue
				}
				ref, err := url.Parse(cssRef)
				if err != nil {
					continue
				}
				abs := respURL.ResolveReference(ref)
				if !SameOrigin(finalURL, abs) {
					stripped = append(stripped, "css_external:"+abs.String())
					continue
				}
				absStr := abs.String()
				if _, ok := seenURLs[absStr]; ok {
					continue
				}
				seenURLs[absStr] = struct{}{}
				queue = append(queue, queuedRef{rawURL: cssRef, absURL: absStr, isCSS: strings.HasSuffix(strings.ToLower(abs.Path), ".css")})
			}
		}

		assets = append(assets, fetchedAsset{
			absURL:   item.absURL,
			relPath:  rel,
			body:     body,
			headers:  hdr,
			status:   status,
			mimeType: mediaType,
			isIcon:   isIcon,
			isCSS:    isCSS,
		})
	}

	// Sanitize CSS assets first so rewritten references are final.
	files := make(map[string][]byte, len(assets)*2+2)
	for _, a := range assets {
		content := a.body
		if a.isCSS {
			baseU, _ := url.Parse(a.absURL)
			content = SanitizeCSS(content, baseU, assetMap, &stripped)
		} else if opts.AllowSameOriginScripts && (strings.Contains(a.mimeType, "javascript") || strings.HasSuffix(strings.ToLower(a.relPath), ".js")) {
			content = StripSourceMaps(content)
		}
		files[a.relPath] = content
		resBytes, _ := json.MarshalIndent(SanitizeResponseHeaders(a.headers, a.status), "", "  ")
		files[a.relPath+".res"] = resBytes
	}

	// Sanitize root HTML and produce root .res metadata.
	sanitizedHTML, htmlStripped := SanitizeHTML(rootBody, finalURL, opts.AllowSameOriginScripts, captureProfile.ActionPath, assetMap)
	stripped = append(stripped, htmlStripped...)
	files["index.html"] = sanitizedHTML
	rootResBytes, _ := json.MarshalIndent(SanitizeResponseHeaders(rootHdr, rootStatus), "", "  ")
	files["index.html.res"] = rootResBytes

	bundleBytes, digest, err := PackBundle(svcName, "index.html", files)
	if err != nil {
		return nil, err
	}
	if err := ValidateBundle(bundleBytes); err != nil {
		return nil, fmt.Errorf("webclone: generated bundle failed validation: %w", err)
	}

	var storedBytes int64
	for _, b := range files {
		storedBytes += int64(len(b))
	}

	return &CloneResult{
		BundleBytes:    bundleBytes,
		SHA256:         digest,
		Name:           svcName,
		SourceURL:      targetURL.String(),
		FaviconMMH3:    FaviconMMH3(faviconBytes),
		CaptureProfile: captureProfile,
		ErrorProfile:   errProfile,
		FileCount:      len(files) + 1, // include config.json
		TotalBytes:     storedBytes,
		StrippedRefs:   uniqueSorted(stripped),
	}, nil
}

// ImportArchive imports an offline static .zip archive or browser-exported .har
// JSON file into a sanitized, validated CAS .tar.zst WebBundle.
func ImportArchive(ctx context.Context, name string, reader io.Reader) (*CloneResult, error) {
	return ImportArchiveWithOptions(ctx, name, reader, CloneOptions{})
}

// ImportArchiveWithOptions imports an offline .zip or .har with configurable limits.
func ImportArchiveWithOptions(ctx context.Context, name string, reader io.Reader, opts CloneOptions) (*CloneResult, error) {
	opts = opts.withDefaults()
	svcName, err := NormalizeServiceName(name)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	raw, err := io.ReadAll(io.LimitReader(reader, opts.MaxTotalBytes+1))
	if err != nil {
		return nil, fmt.Errorf("webclone: read archive: %w", err)
	}
	if int64(len(raw)) > opts.MaxTotalBytes {
		return nil, fmt.Errorf("webclone: archive exceeds max size of %d bytes", opts.MaxTotalBytes)
	}
	if len(raw) == 0 {
		return nil, errors.New("webclone: empty archive")
	}

	if len(raw) >= 4 && raw[0] == 'P' && raw[1] == 'K' && (raw[2] == 3 || raw[2] == 5 || raw[2] == 7) {
		return importZIPArchive(svcName, raw, opts)
	}
	return importHARArchive(svcName, raw, opts)
}

func importZIPArchive(svcName string, raw []byte, opts CloneOptions) (*CloneResult, error) {
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		return nil, fmt.Errorf("webclone: open zip: %w", err)
	}
	if len(zr.File) > MaxArchiveEntries {
		return nil, fmt.Errorf("webclone: zip exceeds max entry count %d", MaxArchiveEntries)
	}

	var (
		totalBytes   int64
		count        int
		entryCount   int
		stripped     []string
		rawFiles     = make(map[string][]byte)
		indexRel     = ""
		faviconBytes []byte
	)

	for _, f := range zr.File {
		entryCount++
		if entryCount > MaxArchiveEntries {
			return nil, fmt.Errorf("webclone: zip exceeds max entry count %d", MaxArchiveEntries)
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if f.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("webclone: zip symlink rejected: %q", f.Name)
		}
		if count >= opts.MaxAssets {
			return nil, fmt.Errorf("webclone: zip exceeds max asset count %d", opts.MaxAssets)
		}
		clean := strings.TrimPrefix(strings.ReplaceAll(f.Name, "\\", "/"), "./")
		if err := validateEntryPath("svc/root/" + clean); err != nil {
			return nil, fmt.Errorf("webclone: zip unsafe entry %q: %w", f.Name, err)
		}
		if f.UncompressedSize64 > uint64(opts.MaxAssetBytes) {
			return nil, fmt.Errorf("webclone: zip entry %q exceeds max asset size", f.Name)
		}

		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("webclone: open zip entry %q: %w", f.Name, err)
		}
		data, err := io.ReadAll(io.LimitReader(rc, opts.MaxAssetBytes+1))
		_ = rc.Close()
		if err != nil {
			return nil, fmt.Errorf("webclone: read zip entry %q: %w", f.Name, err)
		}
		if int64(len(data)) > opts.MaxAssetBytes {
			return nil, fmt.Errorf("webclone: zip entry %q exceeds max asset size", f.Name)
		}
		totalBytes += int64(len(data))
		if totalBytes > opts.MaxTotalBytes {
			return nil, fmt.Errorf("webclone: zip uncompressed payload exceeds %d bytes", opts.MaxTotalBytes)
		}
		if err := rejectExecutableMagic(clean, data); err != nil {
			return nil, err
		}

		rawFiles[clean] = data
		count++
		lower := strings.ToLower(clean)
		if indexRel == "" && (lower == "index.html" || lower == "index.htm") {
			indexRel = clean
		}
		if strings.EqualFold(path.Base(clean), "favicon.ico") && len(faviconBytes) == 0 {
			faviconBytes = data
		}
	}

	if indexRel == "" {
		// Fall back to first .html file.
		for rel := range rawFiles {
			if strings.HasSuffix(strings.ToLower(rel), ".html") || strings.HasSuffix(strings.ToLower(rel), ".htm") {
				indexRel = rel
				break
			}
		}
	}
	if indexRel == "" {
		return nil, errors.New("webclone: zip archive contains no HTML entrypoint")
	}

	captureProfile, errProfile := DetectLoginForm(rawFiles[indexRel])
	files := make(map[string][]byte, len(rawFiles)*2)
	for rel, data := range rawFiles {
		lower := strings.ToLower(rel)
		switch {
		case strings.HasSuffix(lower, ".html") || strings.HasSuffix(lower, ".htm"):
			san, st := SanitizeHTML(data, nil, opts.AllowSameOriginScripts, captureProfile.ActionPath, nil)
			stripped = append(stripped, st...)
			files[rel] = san
		case strings.HasSuffix(lower, ".css"):
			files[rel] = SanitizeCSS(data, nil, nil, &stripped)
		case strings.HasSuffix(lower, ".res"):
			var meta map[string]any
			if err := json.Unmarshal(data, &meta); err != nil {
				return nil, fmt.Errorf("webclone: invalid .res JSON in zip %q: %w", rel, err)
			}
			hdr := make(http.Header)
			status := 200
			for k, v := range meta {
				if strings.EqualFold(k, "status-code") {
					if code, ok := parseStatusCode(v); ok {
						status = code
					}
					continue
				}
				if s, ok := v.(string); ok {
					hdr.Set(k, s)
				}
			}
			resBytes, _ := json.MarshalIndent(SanitizeResponseHeaders(hdr, status), "", "  ")
			files[rel] = resBytes
		default:
			files[rel] = data
		}
	}

	bundleBytes, digest, err := PackBundle(svcName, indexRel, files)
	if err != nil {
		return nil, err
	}
	if err := ValidateBundle(bundleBytes); err != nil {
		return nil, fmt.Errorf("webclone: imported zip bundle failed validation: %w", err)
	}

	var storedBytes int64
	for _, b := range files {
		storedBytes += int64(len(b))
	}
	return &CloneResult{
		BundleBytes:    bundleBytes,
		SHA256:         digest,
		Name:           svcName,
		SourceURL:      "archive:zip",
		FaviconMMH3:    FaviconMMH3(faviconBytes),
		CaptureProfile: captureProfile,
		ErrorProfile:   errProfile,
		FileCount:      len(files) + 1,
		TotalBytes:     storedBytes,
		StrippedRefs:   uniqueSorted(stripped),
	}, nil
}

type harDocument struct {
	Log struct {
		Entries []harEntry `json:"entries"`
	} `json:"log"`
}

type harEntry struct {
	Request struct {
		URL string `json:"url"`
	} `json:"request"`
	Response struct {
		Status  int `json:"status"`
		Headers []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"headers"`
		Content struct {
			MimeType string `json:"mimeType"`
			Text     string `json:"text"`
			Encoding string `json:"encoding"`
		} `json:"content"`
	} `json:"response"`
}

func importHARArchive(svcName string, raw []byte, opts CloneOptions) (*CloneResult, error) {
	var doc harDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("webclone: invalid HAR JSON: %w", err)
	}
	if len(doc.Log.Entries) == 0 {
		return nil, errors.New("webclone: HAR archive contains no entries")
	}
	if len(doc.Log.Entries) > MaxArchiveEntries {
		return nil, fmt.Errorf("webclone: HAR archive exceeds max entry count %d", MaxArchiveEntries)
	}

	// Select primary HTML entry to establish origin.
	primaryIdx := -1
	for i, e := range doc.Log.Entries {
		ct := strings.ToLower(e.Response.Content.MimeType)
		if e.Response.Status >= 200 && e.Response.Status < 300 && strings.Contains(ct, "text/html") && e.Response.Content.Text != "" {
			primaryIdx = i
			break
		}
	}
	if primaryIdx < 0 {
		return nil, errors.New("webclone: HAR archive contains no HTML response entry")
	}

	primaryEntry := doc.Log.Entries[primaryIdx]
	originURL, err := url.Parse(primaryEntry.Request.URL)
	if err != nil {
		return nil, fmt.Errorf("webclone: invalid primary HAR request URL: %w", err)
	}
	rootBody, err := decodeHARBody(primaryEntry)
	if err != nil {
		return nil, err
	}
	captureProfile, errProfile := DetectLoginForm(rootBody)

	var (
		totalBytes   int64 = int64(len(rootBody))
		assetCount   int
		stripped     []string
		assetMap     = make(map[string]string)
		usedPaths    = map[string]struct{}{"index.html": {}, "index.html.res": {}}
		files        = make(map[string][]byte)
		faviconBytes []byte
		pendingCSS   = make(map[string][]byte)
	)
	if totalBytes > opts.MaxTotalBytes {
		return nil, fmt.Errorf("webclone: HAR root exceeds max total bytes %d", opts.MaxTotalBytes)
	}

	for i, entry := range doc.Log.Entries {
		if i == primaryIdx {
			continue
		}
		if assetCount >= opts.MaxAssets || totalBytes >= opts.MaxTotalBytes {
			break
		}
		u, err := url.Parse(entry.Request.URL)
		if err != nil {
			continue
		}
		if isBeaconURL(entry.Request.URL) || !SameOrigin(originURL, u) {
			stripped = append(stripped, "har_external_or_beacon:"+entry.Request.URL)
			continue
		}
		if entry.Response.Status < 200 || entry.Response.Status >= 300 || entry.Response.Content.Text == "" {
			continue
		}
		body, err := decodeHARBody(entry)
		if err != nil || len(body) == 0 {
			continue
		}
		if int64(len(body)) > opts.MaxAssetBytes || totalBytes+int64(len(body)) > opts.MaxTotalBytes {
			continue
		}

		ct := strings.ToLower(entry.Response.Content.MimeType)
		mediaType, _, _ := mime.ParseMediaType(ct)
		if !opts.AllowSameOriginScripts && (strings.Contains(mediaType, "javascript") || strings.HasSuffix(strings.ToLower(u.Path), ".js")) {
			stripped = append(stripped, "har_script_stripped:"+entry.Request.URL)
			continue
		}
		if reMapRefSuffix.MatchString(u.Path) {
			stripped = append(stripped, "har_sourcemap:"+entry.Request.URL)
			continue
		}
		if err := rejectExecutableMagic(u.Path, body); err != nil {
			stripped = append(stripped, "har_executable_dropped:"+entry.Request.URL)
			continue
		}

		rel := safeAssetRelPath(u.Path, mediaType, usedPaths)
		if rel == "" {
			continue
		}
		usedPaths[rel] = struct{}{}
		usedPaths[rel+".res"] = struct{}{}
		assetMap[entry.Request.URL] = "/" + rel
		assetMap[u.Path] = "/" + rel

		if strings.EqualFold(path.Base(u.Path), "favicon.ico") && len(faviconBytes) == 0 {
			faviconBytes = body
		}

		hdr := harHeadersToHTTP(entry.Response.Headers)
		resBytes, _ := json.MarshalIndent(SanitizeResponseHeaders(hdr, entry.Response.Status), "", "  ")
		files[rel+".res"] = resBytes

		if mediaType == "text/css" || strings.HasSuffix(strings.ToLower(rel), ".css") {
			pendingCSS[rel] = body
		} else {
			files[rel] = body
		}
		totalBytes += int64(len(body))
		assetCount++
	}

	for rel, cssBody := range pendingCSS {
		files[rel] = SanitizeCSS(cssBody, originURL, assetMap, &stripped)
	}

	sanHTML, htmlStripped := SanitizeHTML(rootBody, originURL, opts.AllowSameOriginScripts, captureProfile.ActionPath, assetMap)
	stripped = append(stripped, htmlStripped...)
	files["index.html"] = sanHTML
	rootRes, _ := json.MarshalIndent(SanitizeResponseHeaders(harHeadersToHTTP(primaryEntry.Response.Headers), primaryEntry.Response.Status), "", "  ")
	files["index.html.res"] = rootRes

	bundleBytes, digest, err := PackBundle(svcName, "index.html", files)
	if err != nil {
		return nil, err
	}
	if err := ValidateBundle(bundleBytes); err != nil {
		return nil, fmt.Errorf("webclone: imported HAR bundle failed validation: %w", err)
	}

	var storedBytes int64
	for _, b := range files {
		storedBytes += int64(len(b))
	}
	return &CloneResult{
		BundleBytes:    bundleBytes,
		SHA256:         digest,
		Name:           svcName,
		SourceURL:      originURL.String(),
		FaviconMMH3:    FaviconMMH3(faviconBytes),
		CaptureProfile: captureProfile,
		ErrorProfile:   errProfile,
		FileCount:      len(files) + 1,
		TotalBytes:     storedBytes,
		StrippedRefs:   uniqueSorted(stripped),
	}, nil
}

func decodeHARBody(e harEntry) ([]byte, error) {
	if strings.EqualFold(e.Response.Content.Encoding, "base64") {
		return base64.StdEncoding.DecodeString(e.Response.Content.Text)
	}
	return []byte(e.Response.Content.Text), nil
}

func harHeadersToHTTP(list []struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}) http.Header {
	h := make(http.Header, len(list))
	for _, kv := range list {
		if kv.Name == "" || strings.HasPrefix(kv.Name, ":") {
			continue
		}
		h.Add(kv.Name, kv.Value)
	}
	return h
}

func fetchBounded(ctx context.Context, client *http.Client, targetURL, userAgent string, maxBytes int64) ([]byte, http.Header, int, *url.URL, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, nil, 0, nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, 0, nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, nil, 0, nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, nil, 0, nil, fmt.Errorf("webclone: asset %q exceeds per-asset limit of %d bytes", targetURL, maxBytes)
	}
	return body, resp.Header, resp.StatusCode, resp.Request.URL, nil
}

type htmlAssetRef struct {
	rawURL string
	isIcon bool
	isCSS  bool
}

func extractHTMLAssetRefs(raw []byte, includeScripts bool) []htmlAssetRef {
	doc, err := html.Parse(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	var refs []htmlAssetRef
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch strings.ToLower(n.Data) {
			case "link":
				rel := strings.ToLower(getAttr(n, "rel"))
				href := getAttr(n, "href")
				if strings.Contains(rel, "stylesheet") && href != "" {
					refs = append(refs, htmlAssetRef{rawURL: href, isCSS: true})
				} else if (strings.Contains(rel, "icon")) && href != "" {
					refs = append(refs, htmlAssetRef{rawURL: href, isIcon: true})
				}
			case "img":
				if src := getAttr(n, "src"); src != "" {
					refs = append(refs, htmlAssetRef{rawURL: src})
				}
			case "script":
				if includeScripts {
					if src := getAttr(n, "src"); src != "" {
						refs = append(refs, htmlAssetRef{rawURL: src})
					}
				}
			case "style":
				for _, r := range extractCSSRefs([]byte(collectText(n))) {
					refs = append(refs, htmlAssetRef{rawURL: r})
				}
			}
			if st := getAttr(n, "style"); st != "" {
				for _, r := range extractCSSRefs([]byte(st)) {
					refs = append(refs, htmlAssetRef{rawURL: r})
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return refs
}

func extractCSSRefs(css []byte) []string {
	var refs []string
	for _, m := range reCSSImport.FindAllSubmatch(css, -1) {
		if u := firstSubmatch(m[1:]); u != "" {
			refs = append(refs, u)
		}
	}
	for _, m := range reCSSURL.FindAllSubmatch(css, -1) {
		if u := firstSubmatch(m[1:]); u != "" {
			refs = append(refs, u)
		}
	}
	return refs
}

func safeAssetRelPath(urlPath, mediaType string, used map[string]struct{}) string {
	clean := path.Clean("/" + strings.ReplaceAll(urlPath, "\\", "/"))
	clean = strings.TrimPrefix(clean, "/")
	if clean == "" || clean == "." {
		clean = "asset"
	}
	// Reject forbidden container/secret paths outright instead of relocating them.
	if err := validateEntryPath("svc/root/" + clean); err != nil {
		return ""
	}
	if path.Ext(clean) == "" && mediaType != "" {
		if exts, _ := mime.ExtensionsByType(mediaType); len(exts) > 0 {
			clean += exts[0]
		}
	}
	candidate := clean
	for n := 1; ; n++ {
		if _, exists := used[candidate]; !exists {
			if _, resExists := used[candidate+".res"]; !resExists {
				return candidate
			}
		}
		ext := path.Ext(clean)
		stem := strings.TrimSuffix(clean, ext)
		candidate = fmt.Sprintf("%s-%d%s", stem, n, ext)
	}
}
