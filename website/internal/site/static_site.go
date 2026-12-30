package site

import (
	"net/http"
	"path"
	"strings"
)

// siteRoot is the committed output of website/site-src/build.py.
const (
	siteRoot     = "website/site/"
	siteMaxBytes = 8 << 20
)

// Content types are explicit: the scratch runtime image has no system MIME table.
var publicTypes = map[string]string{
	".html":        "text/html; charset=utf-8",
	".css":         "text/css; charset=utf-8",
	".js":          "text/javascript; charset=utf-8",
	".mjs":         "text/javascript; charset=utf-8",
	".json":        "application/json; charset=utf-8",
	".xml":         "application/xml; charset=utf-8",
	".txt":         "text/plain; charset=utf-8",
	".webmanifest": "application/manifest+json",
	".wasm":        "application/wasm",
	".svg":         "image/svg+xml",
	".png":         "image/png",
	".jpg":         "image/jpeg",
	".jpeg":        "image/jpeg",
	".gif":         "image/gif",
	".webp":        "image/webp",
	".avif":        "image/avif",
	".ico":         "image/x-icon",
	".woff":        "font/woff",
	".woff2":       "font/woff2",
	".ttf":         "font/ttf",
	".mp3":         "audio/mpeg",
	".ogg":         "audio/ogg",
	".wav":         "audio/wav",
}

// Extensions the static site may serve as plain files. Pages (.html) are only
// reachable through their directory route, never as /x/index.html.
var siteFileExtensions = map[string]bool{
	".css": true, ".js": true, ".mjs": true, ".json": true, ".xml": true, ".txt": true,
	".webmanifest": true, ".wasm": true, ".svg": true, ".png": true, ".jpg": true,
	".jpeg": true, ".gif": true, ".webp": true, ".avif": true, ".ico": true,
	".woff": true, ".woff2": true, ".ttf": true,
}

// The generated pages carry exactly one inline script, the progressive-
// enhancement flag below (JSON-LD blocks are data and never execute). Its hash
// is pinned here and checked against every shipped page by the tests. Inline
// style attributes are allowed because the pages use them for spacing and
// illustrations; style attributes cannot run script.
const (
	siteInlineScriptHash = "'sha256-" + "Du+OJKJSbdUgz5nrHeWWINvez6XKDDU/tyj/5c2uvwo=" + "'"
	sitePagePolicy       = "default-src 'self'; script-src 'self' " + siteInlineScriptHash + "; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
)

// staticSite serves website/site/**: /x/ maps to x/index.html, /x redirects to
// /x/ when that page exists, and anything else is a plain allowlisted file.
func (s *server) staticSite(w http.ResponseWriter, r *http.Request) {
	urlPath := r.URL.Path
	var name string
	page := false
	switch {
	case urlPath == "/":
		name, page = "index.html", true
	case strings.HasSuffix(urlPath, "/"):
		name, page = strings.TrimSuffix(strings.TrimPrefix(urlPath, "/"), "/")+"/index.html", true
	default:
		name = strings.TrimPrefix(urlPath, "/")
		extension := strings.ToLower(path.Ext(name))
		if extension == "" {
			if s.exists(siteRoot + name + "/index.html") {
				redirectToDirectory(w, r)
				return
			}
			http.NotFound(w, r)
			return
		}
		if !siteFileExtensions[extension] {
			http.NotFound(w, r)
			return
		}
	}
	if !safeRelative(siteRoot + name) {
		http.NotFound(w, r)
		return
	}
	body, err := s.repository.readFile(siteRoot+name, siteMaxBytes)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	contentType := publicTypes[strings.ToLower(path.Ext(name))]
	if page {
		w.Header().Set("Content-Security-Policy", sitePagePolicy)
	}
	s.write(w, r, http.StatusOK, contentType, body)
}

func (s *server) exists(name string) bool {
	if !safeRelative(name) {
		return false
	}
	_, err := s.repository.readFile(name, siteMaxBytes)
	return err == nil
}
