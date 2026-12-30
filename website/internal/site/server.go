package site

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

type server struct{ repository *repository }

// New serves the prebuilt static site in website/site, the BEMBE
// game client, the dated benchmark report and /healthz. Files are read again
// for every request; nothing outside the explicit public roots is reachable.
func New(repoRoot string) (http.Handler, error) {
	repo, err := newRepository(repoRoot)
	if err != nil {
		return nil, err
	}
	if _, err := repo.readFile(siteRoot+"index.html", siteMaxBytes); err != nil {
		return nil, fmt.Errorf("static site is unavailable: %w", err)
	}
	s := &server{repository: repo}
	return securityHeaders(http.TimeoutHandler(s, 10*time.Second, "The request timed out. Please try again.\n")), nil
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
		next.ServeHTTP(w, r)
	})
}

// Pages of the previous server that moved. Everything else it served is gone.
var legacyRedirects = map[string]string{
	"/technology":            "/architecture/",
	"/changelog":             "/evidence/#changelog",
	"/roadmap":               "/docs/roadmap/",
	"/security":              "/docs/security/",
	"/docs/intro":            "/docs/introduction/",
	"/docs/whitepaper-world": "/docs/whitepaper/",
}

// Keep the retired game namespace closed even if stale static files remain.
const retiredGamePath = "/" + "mur" + "mur"

func (s *server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == retiredGamePath || strings.HasPrefix(r.URL.Path, retiredGamePath+"/") {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !safeURLPath(r.URL.Path) {
		http.NotFound(w, r)
		return
	}
	switch p := r.URL.Path; {
	case p == "/healthz":
		s.write(w, r, http.StatusOK, "text/plain; charset=utf-8", []byte("ok\n"))
		return
	case p == "/bembe":
		redirectToDirectory(w, r)
		return
	case p == "/bembe/wiki" || strings.HasPrefix(p, "/bembe/wiki/"):
		s.bembeWiki(w, r)
		return
	case strings.HasPrefix(p, "/bembe/"):
		s.bembe(w, r)
		return
	case p == "/research/performance":
		redirectToDirectoryStatus(w, r, http.StatusMovedPermanently)
		return
	case p == "/research/performance/" || p == "/research/performance/results.json":
		s.benchmark(w, r)
		return
	case p == "/search":
		target := "/docs/"
		if q := r.URL.Query().Get("q"); q != "" && len(q) <= 256 {
			target += "?q=" + url.QueryEscape(q)
		}
		http.Redirect(w, r, target, http.StatusMovedPermanently)
		return
	}
	if target, ok := legacyRedirects[r.URL.Path]; ok {
		http.Redirect(w, r, target, http.StatusMovedPermanently)
		return
	}
	s.staticSite(w, r)
}

// redirectToDirectory sends /name to /name/ (query preserved) so relative
// module, worker and asset URLs resolve inside the directory.
func redirectToDirectory(w http.ResponseWriter, r *http.Request) {
	redirectToDirectoryStatus(w, r, http.StatusPermanentRedirect)
}

func redirectToDirectoryStatus(w http.ResponseWriter, r *http.Request, status int) {
	target := r.URL.Path + "/"
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		target += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, target, status)
}

func safeURLPath(value string) bool {
	if !strings.HasPrefix(value, "/") || strings.ContainsAny(value, "\\\x00") {
		return false
	}
	for _, component := range strings.Split(value, "/") {
		if component == "." || component == ".." {
			return false
		}
	}
	return !strings.Contains(value, "//")
}

func (s *server) write(w http.ResponseWriter, r *http.Request, status int, contentType string, body []byte) {
	// Independent clients share generated social metadata without changing their
	// source trees or adding inline scripts/styles to their CSPs.
	if strings.HasPrefix(contentType, "text/html") {
		key := map[string]string{
			"/bembe/": "bembe", "/bembe/index.html": "bembe",
			"/bembe/wiki/": "bembe-wiki", "/bembe/wiki/bembe/": "bembe-wiki-bembe",
			"/research/performance/": "research-performance",
		}[r.URL.Path]
		if key != "" {
			if head, err := s.repository.readFile(siteRoot+"assets/img/social-"+key+".head", 16<<10); err == nil {
				body = bytes.Replace(body, []byte("</head>"), append(head, []byte("</head>")...), 1)
			}
		}
	}
	digest := sha256.Sum256(body)
	etag := `"` + hex.EncodeToString(digest[:]) + `"`
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-cache")
	if r.URL.Path == "/build.json" {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.Header().Set("ETag", etag)
	if status == http.StatusOK {
		for _, candidate := range strings.Split(r.Header.Get("If-None-Match"), ",") {
			candidate = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(candidate), "W/"))
			if candidate == etag || candidate == "*" {
				w.WriteHeader(http.StatusNotModified)
				return
			}
		}
	}
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	w.WriteHeader(status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(body)
	}
}

func (s *server) failure(w http.ResponseWriter, r *http.Request, err error) {
	log.Printf("website request %q: %v", r.URL.Path, err)
	s.write(w, r, http.StatusInternalServerError, "text/plain; charset=utf-8", []byte("This page is temporarily unavailable. Please try again.\n"))
}
