package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/honeynet/honeynet/internal/webclone"
)

type stringListFlag []string

func (f *stringListFlag) String() string { return strings.Join(*f, ",") }
func (f *stringListFlag) Set(value string) error {
	for _, part := range strings.Split(value, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			*f = append(*f, trimmed)
		}
	}
	return nil
}

type webcloneCLIOptions struct {
	URL                    string
	Archive                string
	Name                   string
	AllowedCIDRs           []string
	Out                    string
	AllowSameOriginScripts bool
}

type webcloneCLIResult struct {
	Name        string `json:"name"`
	SHA256      string `json:"sha256"`
	SourceURL   string `json:"source_url,omitempty"`
	FileCount   int    `json:"file_count"`
	TotalBytes  int64  `json:"total_bytes"`
	FaviconMMH3 int32  `json:"favicon_mmh3"`
	Out         string `json:"out"`
}

func runWebCloneCLI(args []string) error {
	fs := flag.NewFlagSet("webclone", flag.ContinueOnError)
	var opts webcloneCLIOptions
	var allowed stringListFlag
	fs.StringVar(&opts.URL, "url", "", "authorized target portal URL to clone")
	fs.StringVar(&opts.Archive, "archive", "", "path to offline .zip or .har archive to import")
	fs.StringVar(&opts.Name, "name", "", "bundle service name (lowercase letters, digits, hyphens)")
	fs.Var(&allowed, "allowed-cidr", "allowed target CIDR (repeatable or comma-separated)")
	fs.StringVar(&opts.Out, "out", "", "output .tar.zst path")
	fs.BoolVar(&opts.AllowSameOriginScripts, "allow-same-origin-scripts", false, "keep same-origin scripts after stripping beacons")
	if err := fs.Parse(args); err != nil {
		return err
	}
	opts.AllowedCIDRs = allowed
	res, err := executeWebCloneCLI(context.Background(), opts)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

func executeWebCloneCLI(ctx context.Context, opts webcloneCLIOptions) (webcloneCLIResult, error) {
	targetURL := strings.TrimSpace(opts.URL)
	archivePath := strings.TrimSpace(opts.Archive)
	if (targetURL == "") == (archivePath == "") {
		return webcloneCLIResult{}, errors.New("specify exactly one of --url or --archive")
	}

	name := strings.TrimSpace(opts.Name)
	var (
		res *webclone.CloneResult
		err error
	)
	if targetURL != "" {
		if name == "" {
			if parsed, pErr := url.Parse(targetURL); pErr == nil && parsed.Hostname() != "" {
				name = strings.ReplaceAll(strings.ToLower(parsed.Hostname()), ".", "-")
			} else {
				name = "cloned-portal"
			}
		}
		allowed := make([]netip.Prefix, 0, len(opts.AllowedCIDRs))
		for _, raw := range opts.AllowedCIDRs {
			pfx, pErr := netip.ParsePrefix(strings.TrimSpace(raw))
			if pErr != nil {
				return webcloneCLIResult{}, fmt.Errorf("invalid --allowed-cidr %q: %w", raw, pErr)
			}
			allowed = append(allowed, pfx)
		}
		res, err = webclone.CloneURL(ctx, webclone.CloneOptions{
			Name:                   name,
			TargetURL:              targetURL,
			AllowedCIDRs:           allowed,
			AllowSameOriginScripts: opts.AllowSameOriginScripts,
		})
	} else {
		if name == "" {
			base := filepath.Base(archivePath)
			name = strings.TrimSuffix(base, filepath.Ext(base))
			if name == "" {
				name = "imported-portal"
			}
		}
		f, openErr := os.Open(archivePath)
		if openErr != nil {
			return webcloneCLIResult{}, fmt.Errorf("open --archive %q: %w", archivePath, openErr)
		}
		defer f.Close()
		res, err = webclone.ImportArchiveWithOptions(ctx, name, f, webclone.CloneOptions{
			Name:                   name,
			AllowSameOriginScripts: opts.AllowSameOriginScripts,
		})
	}
	if err != nil {
		return webcloneCLIResult{}, err
	}
	if err := webclone.ValidateBundle(res.BundleBytes); err != nil {
		return webcloneCLIResult{}, fmt.Errorf("bundle validation failed: %w", err)
	}
	outPath := strings.TrimSpace(opts.Out)
	if outPath == "" {
		shortSHA := res.SHA256
		if len(shortSHA) > 12 {
			shortSHA = shortSHA[:12]
		}
		outPath = fmt.Sprintf("%s-%s.tar.zst", res.Name, shortSHA)
	}
	absOut, err := filepath.Abs(outPath)
	if err != nil {
		return webcloneCLIResult{}, fmt.Errorf("resolve --out: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(absOut), 0o700); err != nil {
		return webcloneCLIResult{}, fmt.Errorf("create output directory: %w", err)
	}
	if err := atomicWriteFile(absOut, res.BundleBytes, 0o600); err != nil {
		return webcloneCLIResult{}, fmt.Errorf("write bundle %q: %w", absOut, err)
	}
	return webcloneCLIResult{
		Name:        res.Name,
		SHA256:      res.SHA256,
		SourceURL:   res.SourceURL,
		FileCount:   res.FileCount,
		TotalBytes:  res.TotalBytes,
		FaviconMMH3: res.FaviconMMH3,
		Out:         absOut,
	}, nil
}
