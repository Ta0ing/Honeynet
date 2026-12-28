package vault

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// BlobInfo describes a stored ciphertext object in a BlobBackend.
type BlobInfo struct {
	Key  string
	Size int64
}

// BlobBackend abstracts inert object storage (default LocalFSBackend or
// optional zero-SDK S3HTTPBackend).
type BlobBackend interface {
	Exists(ctx context.Context, key string) (bool, error)
	Put(ctx context.Context, key string, r io.Reader, size int64) (written int64, created bool, err error)
	Open(ctx context.Context, key string) (io.ReadCloser, error)
	List(ctx context.Context) ([]BlobInfo, error)
	Delete(ctx context.Context, key string) error
	FreeSpaceRatio(ctx context.Context) (float64, error)
}

func validateBlobKey(key string) (string, error) {
	cleaned := path.Clean(strings.TrimPrefix(strings.ReplaceAll(key, `\`, "/"), "/"))
	if cleaned == "." || cleaned == "" || strings.HasPrefix(cleaned, "..") || strings.Contains(cleaned, "/..") {
		return "", fmt.Errorf("%w: invalid blob key %q", ErrInvalidSHA256, key)
	}
	parts := strings.Split(cleaned, "/")
	if len(parts) != 3 || !strings.HasSuffix(parts[2], ".hnv") {
		return "", fmt.Errorf("%w: invalid blob key layout %q", ErrInvalidSHA256, key)
	}
	sha := strings.TrimSuffix(parts[2], ".hnv")
	canonical, err := ObjectKey(sha)
	if err != nil || canonical != cleaned {
		return "", fmt.Errorf("%w: non-canonical blob key %q", ErrInvalidSHA256, key)
	}
	return canonical, nil
}

// LocalFSBackend stores HNVAULT1 objects at <root>/<sha[0:2]>/<sha[2:4]>/<sha>.hnv
// with strict 0700 directories, 0600 files, atomic temp+fsync+rename, and zero
// symlink traversal.
type LocalFSBackend struct {
	root   string
	tmpDir string
}

// NewLocalFSBackend prepares a restricted local filesystem vault root.
func NewLocalFSBackend(root string) (*LocalFSBackend, error) {
	if strings.TrimSpace(root) == "" {
		return nil, errors.New("vault root directory is required")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	tmpDir := filepath.Join(abs, ".tmp")
	if err := os.MkdirAll(abs, 0700); err != nil {
		return nil, err
	}
	if err := os.Chmod(abs, 0700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(tmpDir, 0700); err != nil {
		return nil, err
	}
	if err := os.Chmod(tmpDir, 0700); err != nil {
		return nil, err
	}
	return &LocalFSBackend{root: abs, tmpDir: tmpDir}, nil
}

func (b *LocalFSBackend) fullPath(key string) (string, error) {
	canonical, err := validateBlobKey(key)
	if err != nil {
		return "", err
	}
	return filepath.Join(b.root, filepath.FromSlash(canonical)), nil
}

func (b *LocalFSBackend) Exists(_ context.Context, key string) (bool, error) {
	fp, err := b.fullPath(key)
	if err != nil {
		return false, err
	}
	info, err := os.Lstat(fp)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("%w: non-regular vault entry", ErrCorruptObject)
	}
	return true, nil
}

func (b *LocalFSBackend) Put(_ context.Context, key string, r io.Reader, _ int64) (int64, bool, error) {
	fp, err := b.fullPath(key)
	if err != nil {
		return 0, false, err
	}
	if info, err := os.Lstat(fp); err == nil {
		if !info.Mode().IsRegular() {
			return 0, false, fmt.Errorf("%w: non-regular vault entry", ErrCorruptObject)
		}
		return info.Size(), false, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return 0, false, err
	}

	var randSuffix [8]byte
	if _, err := rand.Read(randSuffix[:]); err != nil {
		return 0, false, err
	}
	tmpPath := filepath.Join(b.tmpDir, hex.EncodeToString(randSuffix[:])+".hnv.tmp")
	file, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return 0, false, err
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := file.Chmod(0600); err != nil {
		_ = file.Close()
		return 0, false, err
	}
	written, err := io.Copy(file, r)
	if err != nil {
		_ = file.Close()
		return 0, false, err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return 0, false, err
	}
	if err := file.Close(); err != nil {
		return 0, false, err
	}

	shardDir := filepath.Dir(fp)
	parentDir := filepath.Dir(shardDir)
	if err := os.MkdirAll(shardDir, 0700); err != nil {
		return 0, false, err
	}
	_ = os.Chmod(parentDir, 0700)
	_ = os.Chmod(shardDir, 0700)

	// Recheck to avoid overwriting an existing immutable CAS object.
	if info, err := os.Lstat(fp); err == nil {
		if !info.Mode().IsRegular() {
			return 0, false, fmt.Errorf("%w: non-regular vault entry", ErrCorruptObject)
		}
		return info.Size(), false, nil
	}
	if err := os.Rename(tmpPath, fp); err != nil {
		return 0, false, err
	}
	cleanupTmp = false
	if err := os.Chmod(fp, 0600); err != nil {
		return written, true, err
	}
	return written, true, nil
}

func (b *LocalFSBackend) Open(_ context.Context, key string) (io.ReadCloser, error) {
	fp, err := b.fullPath(key)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(fp)
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrObjectNotFound
	}
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: non-regular vault entry", ErrCorruptObject)
	}
	return os.Open(fp)
}

func (b *LocalFSBackend) List(_ context.Context) ([]BlobInfo, error) {
	var out []BlobInfo
	err := filepath.WalkDir(b.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == b.tmpDir {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".hnv") {
			return nil
		}
		rel, err := filepath.Rel(b.root, p)
		if err != nil {
			return err
		}
		key, err := validateBlobKey(filepath.ToSlash(rel))
		if err != nil {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		out = append(out, BlobInfo{Key: key, Size: info.Size()})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (b *LocalFSBackend) Delete(_ context.Context, key string) error {
	fp, err := b.fullPath(key)
	if err != nil {
		return err
	}
	err = os.Remove(fp)
	if errors.Is(err, os.ErrNotExist) {
		return ErrObjectNotFound
	}
	return err
}

func (b *LocalFSBackend) FreeSpaceRatio(_ context.Context) (float64, error) {
	_, _, ratio, err := diskFreeRatio(b.root)
	return ratio, err
}

// S3HTTPConfig configures the zero-SDK standard HTTP object backend.
type S3HTTPConfig struct {
	Endpoint    string // e.g. https://objects.internal:9000
	Bucket      string
	Prefix      string
	BearerToken string
	Client      *http.Client
	SignRequest func(*http.Request) error // Optional external signer (e.g. SigV4 wrapper)
}

// S3HTTPBackend implements BlobBackend using standard HTTP PUT/GET/HEAD/DELETE
// and S3 ListObjectsV2 XML endpoints with zero AWS SDK dependencies.
type S3HTTPBackend struct {
	baseURL     *url.URL
	prefix      string
	bearerToken string
	client      *http.Client
	signRequest func(*http.Request) error
}

// NewS3HTTPBackend constructs a validated S3HTTPBackend.
func NewS3HTTPBackend(cfg S3HTTPConfig) (*S3HTTPBackend, error) {
	rawBase := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	if rawBase == "" || strings.TrimSpace(cfg.Bucket) == "" {
		return nil, errors.New("S3 HTTP endpoint and bucket are required")
	}
	parsed, err := url.Parse(rawBase + "/" + strings.Trim(cfg.Bucket, "/"))
	if err != nil {
		return nil, err
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("unsupported S3 HTTP scheme %q", parsed.Scheme)
	}
	client := cfg.Client
	if client == nil {
		client = http.DefaultClient
	}
	return &S3HTTPBackend{
		baseURL:     parsed,
		prefix:      strings.Trim(cfg.Prefix, "/"),
		bearerToken: strings.TrimSpace(cfg.BearerToken),
		client:      client,
		signRequest: cfg.SignRequest,
	}, nil
}

func (b *S3HTTPBackend) objectURL(key string) (string, error) {
	canonical, err := validateBlobKey(key)
	if err != nil {
		return "", err
	}
	rel := canonical
	if b.prefix != "" {
		rel = b.prefix + "/" + canonical
	}
	u := *b.baseURL
	u.Path = path.Join(b.baseURL.Path, rel)
	return u.String(), nil
}

func (b *S3HTTPBackend) authorize(req *http.Request) error {
	if b.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+b.bearerToken)
	}
	if b.signRequest != nil {
		return b.signRequest(req)
	}
	return nil
}

func (b *S3HTTPBackend) Exists(ctx context.Context, key string) (bool, error) {
	target, err := b.objectURL(key)
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, target, nil)
	if err != nil {
		return false, err
	}
	if err := b.authorize(req); err != nil {
		return false, err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return false, err
	}
	_ = resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
		return true, nil
	case http.StatusNotFound:
		return false, nil
	default:
		return false, fmt.Errorf("S3 HEAD %s returned HTTP %d", key, resp.StatusCode)
	}
}

func (b *S3HTTPBackend) Put(ctx context.Context, key string, r io.Reader, size int64) (int64, bool, error) {
	exists, err := b.Exists(ctx, key)
	if err != nil {
		return 0, false, err
	}
	if exists {
		return 0, false, nil
	}
	target, err := b.objectURL(key)
	if err != nil {
		return 0, false, err
	}
	var counting countingReader
	counting.r = r
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, target, &counting)
	if err != nil {
		return 0, false, err
	}
	if size >= 0 {
		req.ContentLength = size
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if err := b.authorize(req); err != nil {
		return 0, false, err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return 0, false, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, false, fmt.Errorf("S3 PUT %s returned HTTP %d", key, resp.StatusCode)
	}
	return counting.n, true, nil
}

func (b *S3HTTPBackend) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	target, err := b.objectURL(key)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	if err := b.authorize(req); err != nil {
		return nil, err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		_ = resp.Body.Close()
		return nil, ErrObjectNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("S3 GET %s returned HTTP %d", key, resp.StatusCode)
	}
	return resp.Body, nil
}

func (b *S3HTTPBackend) Delete(ctx context.Context, key string) error {
	target, err := b.objectURL(key)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, target, nil)
	if err != nil {
		return err
	}
	if err := b.authorize(req); err != nil {
		return err
	}
	resp, err := b.client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return ErrObjectNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("S3 DELETE %s returned HTTP %d", key, resp.StatusCode)
	}
	return nil
}

func (b *S3HTTPBackend) List(ctx context.Context) ([]BlobInfo, error) {
	var out []BlobInfo
	token := ""
	for range 100 {
		u := *b.baseURL
		q := u.Query()
		q.Set("list-type", "2")
		if b.prefix != "" {
			q.Set("prefix", b.prefix+"/")
		}
		if token != "" {
			q.Set("continuation-token", token)
		}
		u.RawQuery = q.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, err
		}
		if err := b.authorize(req); err != nil {
			return nil, err
		}
		resp, err := b.client.Do(req)
		if err != nil {
			return nil, err
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, readErr
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("S3 LIST returned HTTP %d", resp.StatusCode)
		}
		var parsed struct {
			Contents []struct {
				Key  string `xml:"Key"`
				Size int64  `xml:"Size"`
			} `xml:"Contents"`
			IsTruncated           bool   `xml:"IsTruncated"`
			NextContinuationToken string `xml:"NextContinuationToken"`
		}
		if err := xml.NewDecoder(bytes.NewReader(body)).Decode(&parsed); err != nil {
			return nil, err
		}
		for _, item := range parsed.Contents {
			k := item.Key
			if b.prefix != "" {
				k = strings.TrimPrefix(k, b.prefix+"/")
			}
			canonical, err := validateBlobKey(k)
			if err != nil {
				continue
			}
			out = append(out, BlobInfo{Key: canonical, Size: item.Size})
		}
		if !parsed.IsTruncated || parsed.NextContinuationToken == "" {
			break
		}
		token = parsed.NextContinuationToken
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

func (b *S3HTTPBackend) FreeSpaceRatio(_ context.Context) (float64, error) {
	return 1.0, nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}
