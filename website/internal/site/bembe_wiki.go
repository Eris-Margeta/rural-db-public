package site

import (
	"net/http"
	"path"
	"strings"
)

const bembeWikiRoot = "website/static/bembe/wiki/"

// The wiki is independent of the game's file namespace. Only directory pages,
// the generated search index and visual assets are public.
func (s *server) bembeWiki(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/bembe/wiki" {
		redirectToDirectory(w, r)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/bembe/wiki/")
	if name == "" {
		name = "index.html"
	} else if strings.HasSuffix(name, "/") {
		name += "index.html"
	} else if path.Ext(name) == "" {
		if s.exists(bembeWikiRoot + name + "/index.html") {
			redirectToDirectory(w, r)
			return
		}
		http.NotFound(w, r)
		return
	} else if name != "search.json" && !(strings.HasPrefix(name, "assets/") && siteFileExtensions[strings.ToLower(path.Ext(name))]) {
		http.NotFound(w, r)
		return
	}
	if !safeRelative(name) {
		http.NotFound(w, r)
		return
	}
	body, err := s.repository.readFile(bembeWikiRoot+name, siteMaxBytes)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	s.write(w, r, http.StatusOK, publicTypes[strings.ToLower(path.Ext(name))], body)
}
