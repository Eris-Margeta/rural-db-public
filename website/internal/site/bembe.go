package site

import (
	"net/http"
	"path"
	"strings"
)

const (
	bembeRoot     = "demos/bembe/web/"
	bembeMaxBytes = 16 << 20
)

// BEMBE is a directory of static client files plus its WebAssembly engine.
// Only these extensions are served; runtime/ (tests, audit tools) lives outside
// the web directory and is never mapped, and developer-only files (lab pages,
// underscore-prefixed stubs, *.test.mjs) are refused even inside it.
var bembeExtensions = map[string]bool{
	".html": true, ".css": true, ".mjs": true, ".js": true, ".json": true, ".wasm": true,
	".svg": true, ".png": true, ".webp": true, ".mp3": true, ".ogg": true, ".wav": true,
}

// The page needs WebAssembly in a module worker. Its code sets two layout
// variables through style attributes, so style attributes are permitted here;
// scripts remain limited to same-origin files.
const bembePolicy = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

func (s *server) bembe(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimPrefix(r.URL.Path, "/bembe/")
	if name == "" {
		name = "index.html"
	}
	base := path.Base(name)
	extension := strings.ToLower(path.Ext(name))
	if strings.HasSuffix(name, "/") || !safeRelative(name) || !bembeExtensions[extension] ||
		strings.HasPrefix(base, "_") || strings.HasSuffix(base, "-lab.html") || strings.HasSuffix(base, ".test.mjs") ||
		strings.HasPrefix(name, "runtime/") {
		http.NotFound(w, r)
		return
	}
	body, err := s.repository.readFile(bembeRoot+name, bembeMaxBytes)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Security-Policy", bembePolicy)
	s.write(w, r, http.StatusOK, publicTypes[extension], body)
}
