package updater

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var errSHA256Mismatch = errors.New("sha256 mismatch")

type httpStatusError struct {
	statusCode int
	snippet    string
}

func (e *httpStatusError) Error() string {
	if e.snippet == "" {
		return fmt.Sprintf("updater: download returned HTTP %d", e.statusCode)
	}
	return fmt.Sprintf("updater: download returned HTTP %d: %s", e.statusCode, e.snippet)
}

func (e *httpStatusError) isTransient() bool {
	return e.statusCode == http.StatusTooManyRequests || e.statusCode >= 500
}

type downloadResult struct {
	artifactPath       string
	size               int64
	reqURL             *url.URL
	finalURL           *url.URL
	contentDisposition string
	contentType        string
}

func isGitHubDownloadHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "github.com",
		"objects.githubusercontent.com",
		"release-assets.githubusercontent.com",
		"raw.githubusercontent.com",
		"codeload.github.com":
		return true
	default:
		return false
	}
}

// BuildDownloadCandidates returns ordered candidate URLs to download reqURL, placing
// a valid GitHub mirror prefix before direct reqURL when reqURL points to a GitHub host.
func BuildDownloadCandidates(reqURL *url.URL, proxyPrefix string) []*url.URL {
	if reqURL == nil {
		return nil
	}
	prefix := strings.TrimSpace(proxyPrefix)
	if prefix == "" || !isGitHubDownloadHost(reqURL.Hostname()) || strings.ContainsAny(prefix, " \t\r\n") {
		return []*url.URL{reqURL}
	}
	parsedProxy, err := url.Parse(prefix)
	if err != nil {
		return []*url.URL{reqURL}
	}
	scheme := strings.ToLower(parsedProxy.Scheme)
	if (scheme != "http" && scheme != "https") || parsedProxy.Host == "" || parsedProxy.User != nil {
		return []*url.URL{reqURL}
	}
	mirroredRaw := strings.TrimRight(prefix, "/") + "/" + reqURL.String()
	mirroredURL, err := url.Parse(mirroredRaw)
	if err != nil || mirroredURL.Host == "" {
		return []*url.URL{reqURL}
	}
	return []*url.URL{mirroredURL, reqURL}
}

func isTransientDownloadErr(ctx context.Context, err error) bool {
	if err == nil || (ctx != nil && ctx.Err() != nil) {
		return false
	}
	if errors.Is(err, errSHA256Mismatch) {
		return false
	}
	var statusErr *httpStatusError
	if errors.As(err, &statusErr) {
		return statusErr.isTransient()
	}
	return true
}

func (u *Updater) downloadArtifact(
	ctx context.Context,
	workDir string,
	kernel string,
	version string,
	reqURL *url.URL,
	proxyPrefix string,
	expectedSHA256 []byte,
	hasExpectedSHA256 bool,
) (downloadResult, error) {
	candidates := BuildDownloadCandidates(reqURL, proxyPrefix)
	var lastErr error

	for idx, cand := range candidates {
		isDirectFallback := idx == len(candidates)-1
		maxAttempts := 1
		if isDirectFallback {
			maxAttempts = 2
		}

		for attempt := 0; attempt < maxAttempts; attempt++ {
			if attempt > 0 {
				delay := u.opts.DownloadRetryDelay
				if delay > 0 {
					timer := time.NewTimer(delay)
					select {
					case <-ctx.Done():
						timer.Stop()
						return downloadResult{}, ctx.Err()
					case <-timer.C:
					}
				}
			}

			res, err := u.downloadSingleAttempt(ctx, workDir, kernel, version, cand, expectedSHA256, hasExpectedSHA256)
			if err == nil {
				return res, nil
			}
			lastErr = err

			if ctx.Err() != nil {
				return downloadResult{}, lastErr
			}
			// Mirror candidate failure (network/HTTP/SHA256 mismatch) immediately falls back to direct URL.
			if !isDirectFallback {
				break
			}
			if attempt+1 < maxAttempts && isTransientDownloadErr(ctx, err) {
				continue
			}
			return downloadResult{}, lastErr
		}
	}

	if lastErr == nil {
		lastErr = errors.New("updater: no download candidates available")
	}
	return downloadResult{}, lastErr
}

func (u *Updater) downloadSingleAttempt(
	ctx context.Context,
	workDir string,
	kernel string,
	version string,
	reqURL *url.URL,
	expectedSHA256 []byte,
	hasExpectedSHA256 bool,
) (downloadResult, error) {
	dlCtx, cancel := context.WithTimeout(ctx, u.opts.DownloadTimeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(dlCtx, http.MethodGet, reqURL.String(), nil)
	if err != nil {
		return downloadResult{}, fmt.Errorf("updater: build download request: %w", err)
	}
	httpReq.Header.Set("User-Agent", "node-agent/1.0")

	resp, err := u.opts.HTTPClient.Do(httpReq)
	if err != nil {
		return downloadResult{}, fmt.Errorf("updater: download request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippetBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return downloadResult{}, &httpStatusError{
			statusCode: resp.StatusCode,
			snippet:    strings.TrimSpace(string(snippetBytes)),
		}
	}

	if resp.ContentLength > u.opts.MaxDownloadBytes {
		return downloadResult{}, fmt.Errorf("updater: download content-length %d exceeds max limit %d", resp.ContentLength, u.opts.MaxDownloadBytes)
	}

	artifactPath := filepath.Join(workDir, "artifact.dl")
	outFile, err := os.OpenFile(artifactPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return downloadResult{}, fmt.Errorf("updater: create download file: %w", err)
	}

	hasher := sha256.New()
	limitedBody := io.LimitReader(resp.Body, u.opts.MaxDownloadBytes+1)
	written, copyErr := io.Copy(io.MultiWriter(outFile, hasher), limitedBody)
	closeErr := outFile.Close()
	if copyErr != nil {
		return downloadResult{}, fmt.Errorf("updater: stream download failed: %w", copyErr)
	}
	if closeErr != nil {
		return downloadResult{}, fmt.Errorf("updater: close download file: %w", closeErr)
	}

	if written == 0 {
		return downloadResult{}, fmt.Errorf("updater: downloaded artifact is empty (0 bytes)")
	}
	if written > u.opts.MaxDownloadBytes {
		return downloadResult{}, fmt.Errorf("updater: downloaded artifact exceeds max size limit (%d bytes)", u.opts.MaxDownloadBytes)
	}

	if hasExpectedSHA256 {
		u.emitProgress(kernel, version, "verifying", "")
		if err := verifySHA256(hasher.Sum(nil), expectedSHA256); err != nil {
			return downloadResult{}, err
		}
	}

	var finalURL *url.URL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL
	}

	return downloadResult{
		artifactPath:       artifactPath,
		size:               written,
		reqURL:             reqURL,
		finalURL:           finalURL,
		contentDisposition: resp.Header.Get("Content-Disposition"),
		contentType:        resp.Header.Get("Content-Type"),
	}, nil
}

func verifySHA256(actual []byte, expected []byte) error {
	if subtle.ConstantTimeCompare(actual, expected) != 1 {
		return fmt.Errorf(
			"updater: %w: expected %s, got %s",
			errSHA256Mismatch,
			hex.EncodeToString(expected),
			hex.EncodeToString(actual),
		)
	}
	return nil
}
