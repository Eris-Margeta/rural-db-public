package site

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"slices"
	"strings"
)

// Verify checks the deployed files and the canonical independent responses
// against the manifest shipped with the website.
func Verify(repoRoot string) error {
	repo, err := newRepository(repoRoot)
	if err != nil {
		return err
	}
	raw, err := repo.readFile(siteRoot+"build.json", siteMaxBytes)
	if err != nil {
		return fmt.Errorf("read build.json: %w", err)
	}
	manifest, err := readBuildManifest(raw)
	if err != nil {
		return err
	}
	files, err := revisionFiles(repo)
	if err != nil {
		return err
	}
	for _, name := range []string{
		"index.html", "architecture/index.html", "docs/index.html", "evidence/index.html",
		"ledger/index.html", "network/index.html", "platform/index.html", "playground/index.html",
		"robots.txt", "sitemap.xml", "humans.txt", ".well-known/security.txt",
		"llms.txt", "llms-small.txt", "llms-full.txt",
		"assets/rural.css", "assets/site.js", "assets/fonts/manrope.ttf", "assets/img/favicon.svg",
		"assets/img/social-bembe.head", "assets/img/social-bembe-wiki.head",
		"assets/img/social-bembe-wiki-bembe.head", "assets/img/social-research-performance.head",
		"bembe/", "bembe/index.html", "bembe/wiki/", "bembe/wiki/bembe/",
		"bembe/wiki/search.json", "research/performance/", "research/performance/results.json",
	} {
		if _, ok := files[name]; !ok {
			return fmt.Errorf("missing packaged entry %q", name)
		}
	}
	for _, name := range slices.Sorted(maps.Keys(manifest.hashes)) {
		if _, ok := files[name]; !ok {
			return fmt.Errorf("build.json lists missing or unserved entry %q", name)
		}
	}
	srv := &server{repository: repo}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		expected, ok := manifest.hashes[name]
		if !ok {
			return fmt.Errorf("build.json omits %q", name)
		}
		var body []byte
		if files[name] {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.URL.Path = "/" + name
			response := httptest.NewRecorder()
			srv.ServeHTTP(response, request)
			if response.Code != http.StatusOK {
				return fmt.Errorf("independent route %q returned HTTP %d", name, response.Code)
			}
			body = response.Body.Bytes()
		} else {
			body, err = repo.readFile(siteRoot+name, siteMaxBytes)
			if err != nil {
				return fmt.Errorf("read %q: %w", name, err)
			}
		}
		digest := sha256.Sum256(body)
		if hex.EncodeToString(digest[:]) != expected {
			return fmt.Errorf("SHA-256 mismatch for %q", name)
		}
		if err := manifest.verifyStamp(name, body, files); err != nil {
			return err
		}
	}
	return nil
}

type buildManifest struct {
	id, revision string
	hashes       map[string]string
}

func readBuildManifest(raw []byte) (buildManifest, error) {
	var m buildManifest
	fields, err := uniqueObject[json.RawMessage](raw)
	if err != nil {
		return m, fmt.Errorf("invalid build.json: %w", err)
	}
	var version string
	if len(fields) != 4 ||
		json.Unmarshal(fields["version"], &version) != nil || strings.TrimSpace(version) == "" ||
		json.Unmarshal(fields["build_id"], &m.id) != nil || !isSHA256(m.id) ||
		json.Unmarshal(fields["revision"], &m.revision) != nil || m.revision != m.id[:12] {
		return m, fmt.Errorf("invalid build.json version or revision")
	}
	m.hashes, err = uniqueObject[string](fields["sha256"])
	if err != nil {
		return m, fmt.Errorf("invalid build.json sha256 object: %w", err)
	}
	for name, digest := range m.hashes {
		if !isSHA256(digest) {
			return m, fmt.Errorf("invalid SHA-256 for %q", name)
		}
	}
	return m, nil
}

func uniqueObject[V any](raw []byte) (map[string]V, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return nil, fmt.Errorf("expected a JSON object")
	}
	values := map[string]V{}
	for d.More() {
		token, err := d.Token()
		if err != nil {
			return nil, err
		}
		key, ok := token.(string)
		if !ok {
			return nil, fmt.Errorf("expected an object key")
		}
		if _, exists := values[key]; exists {
			return nil, fmt.Errorf("duplicate object key %q", key)
		}
		var value V
		if err := d.Decode(&value); err != nil {
			return nil, err
		}
		values[key] = value
	}
	if token, err := d.Token(); err != nil || token != json.Delim('}') {
		return nil, fmt.Errorf("expected end of JSON object")
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("unexpected trailing data")
	}
	return values, nil
}

func isSHA256(s string) bool {
	return len(s) == 64 && strings.Trim(s, "0123456789abcdef") == ""
}

// revisionFiles maps manifest keys to whether their bytes come from a routed
// response or a file under siteRoot. The independent handler applies the
// same response transformations here as it does for a production request.
func revisionFiles(repo *repository) (map[string]bool, error) {
	root, err := os.OpenRoot(repo.root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	files := map[string]bool{
		"bembe/": true, "bembe/wiki/": true,
		"research/performance/": true, "research/performance/results.json": true,
	}
	for _, prefix := range []string{siteRoot, bembeRoot, bembeWikiRoot} {
		if err := fs.WalkDir(root.FS(), strings.TrimSuffix(prefix, "/"), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			name := strings.TrimPrefix(p, prefix)
			base, extension := path.Base(name), strings.ToLower(path.Ext(name))
			switch prefix {
			case siteRoot:
				if name != "build.json" && safeRelative(p) &&
					(base == "index.html" || siteFileExtensions[extension] ||
						extension == ".head" && strings.HasPrefix(name, "assets/img/social-")) {
					files[name] = false
				}
			case bembeRoot:
				if safeRelative(name) && bembeExtensions[extension] && !strings.HasPrefix(base, "_") &&
					!strings.HasSuffix(base, "-lab.html") && !strings.HasSuffix(base, ".test.mjs") &&
					!strings.HasPrefix(name, "runtime/") && !strings.HasPrefix(name, "wiki/") {
					files["bembe/"+name] = true
				}
			case bembeWikiRoot:
				if safeRelative(name) {
					if base == "index.html" {
						files["bembe/wiki/"+strings.TrimSuffix(name, "index.html")] = true
					} else if name == "search.json" || strings.HasPrefix(name, "assets/") && siteFileExtensions[extension] {
						files["bembe/wiki/"+name] = true
					}
				}
			}
			return nil
		}); err != nil {
			return nil, fmt.Errorf("inventory %s: %w", prefix, err)
		}
	}
	return files, nil
}

func (m buildManifest) verifyStamp(name string, body []byte, files map[string]bool) error {
	mismatch := func() error { return fmt.Errorf("revision stamp mismatch for %q", name) }
	switch name {
	case "llms.txt", "llms-small.txt", "llms-full.txt":
		if !allLinesPresent(body, "Build ID: "+m.id, "Revision: "+m.revision) {
			return mismatch()
		}
	case "sitemap.xml":
		if !allLinesPresent(body, "<!-- RURAL build: "+m.id+" revision: "+m.revision+" -->") {
			return mismatch()
		}
		return verifySitemap(body, files)
	default:
		if name == "bembe/" || name == "bembe/index.html" || name == "bembe/wiki/" ||
			name == "bembe/wiki/bembe/" || name == "research/performance/" ||
			!files[name] && (path.Base(name) == "index.html" || strings.HasSuffix(name, ".head")) {
			head, _, _ := bytes.Cut(body, []byte("</head>"))
			if !allLinesPresent(head, `<meta name="rural-build" content="`+m.id+`">`,
				`<meta name="rural-revision" content="`+m.revision+`">`) {
				return mismatch()
			}
		}
	}
	return nil
}

func allLinesPresent(body []byte, lines ...string) bool {
	text := "\n" + string(body) + "\n"
	for _, line := range lines {
		if strings.Count(text, "\n"+line+"\n") != 1 {
			return false
		}
	}
	return true
}

func verifySitemap(body []byte, files map[string]bool) error {
	var sitemap struct {
		XMLName xml.Name `xml:"http://www.sitemaps.org/schemas/sitemap/0.9 urlset"`
		URLs    []string `xml:"url>loc"`
	}
	if err := xml.Unmarshal(body, &sitemap); err != nil || len(sitemap.URLs) == 0 {
		return fmt.Errorf("invalid sitemap.xml")
	}
	const origin = "https://www.rural.internet.technology/"
	seen := map[string]bool{}
	for _, loc := range sitemap.URLs {
		name, ok := strings.CutPrefix(loc, origin)
		if !ok || !strings.HasSuffix(loc, "/") || seen[loc] {
			return fmt.Errorf("invalid or duplicate sitemap URL %q", loc)
		}
		seen[loc] = true
		if !files[name] {
			if independent, present := files[name+"index.html"]; !present || independent {
				return fmt.Errorf("sitemap lists missing page %q", loc)
			}
		}
	}
	return nil
}
