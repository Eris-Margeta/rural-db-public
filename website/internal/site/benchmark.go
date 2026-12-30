package site

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
)

// Only the dated, synthetic benchmark report and its raw observations are public.
func (s *server) benchmark(w http.ResponseWriter, r *http.Request) {
	file, contentType := "benchmarks/results/2026-09-23/report.html", "text/html; charset=utf-8"
	if r.URL.Path == "/research/performance/results.json" {
		file, contentType = "benchmarks/results/2026-09-23/results.json", "application/json; charset=utf-8"
	}
	body, err := s.repository.readFile(file, 2<<20)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	if contentType == "text/html; charset=utf-8" {
		policy, err := reportPolicy(body)
		if err != nil {
			s.failure(w, r, err)
			return
		}
		w.Header().Set("Content-Security-Policy", policy)
	}
	s.write(w, r, http.StatusOK, contentType, body)
}

// The self-contained report uses one known inline style and script. Bind the
// exception to their exact bytes instead of allowing arbitrary inline code.
func reportPolicy(body []byte) (string, error) {
	hash := func(open, close string) (string, error) {
		before, after, ok := bytes.Cut(body, []byte(open))
		if !ok || bytes.Contains(before, []byte(close)) {
			return "", fmt.Errorf("benchmark report missing %s", open)
		}
		content, rest, ok := bytes.Cut(after, []byte(close))
		if !ok || len(content) == 0 || bytes.Contains(rest, []byte(open)) {
			return "", fmt.Errorf("benchmark report has an invalid %s block", open)
		}
		digest := sha256.Sum256(content)
		return "'sha256-" + base64.StdEncoding.EncodeToString(digest[:]) + "'", nil
	}
	style, err := hash("<style>", "</style>")
	if err != nil {
		return "", err
	}
	script, err := hash("<script>", "</script>")
	if err != nil {
		return "", err
	}
	return "default-src 'none'; style-src " + style + "; script-src " + script + "; base-uri 'none'; object-src 'none'; frame-ancestors 'none'", nil
}
