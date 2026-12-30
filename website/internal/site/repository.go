package site

import (
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
)

type repository struct{ root string }

func newRepository(root string) (*repository, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	abs, err = filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(abs)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("repository directory is unavailable")
	}
	return &repository{root: abs}, nil
}

// readFile refuses symlink components and bounds both the initial file size and
// reads from a growing file. OpenRoot also confines resolution to the repository.
func (r *repository) readFile(name string, maximum int64) ([]byte, error) {
	if !safeRelative(name) {
		return nil, fmt.Errorf("invalid public file path")
	}
	current := r.root
	for _, component := range strings.Split(name, "/") {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if err != nil {
			return nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("symlink sources are not allowed")
		}
	}
	root, err := os.OpenRoot(r.root)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	file, err := root.Open(filepath.FromSlash(name))
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > maximum {
		return nil, fmt.Errorf("public file is not a bounded regular file")
	}
	data, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maximum {
		return nil, fmt.Errorf("public file exceeds its size limit")
	}
	return data, nil
}

func safeRelative(name string) bool {
	if name == "" || strings.ContainsAny(name, "\\\x00") || path.IsAbs(name) || path.Clean(name) != name {
		return false
	}
	// The one public well-known file; other hidden paths stay private.
	if name == siteRoot+".well-known/security.txt" {
		return true
	}
	for _, part := range strings.Split(name, "/") {
		if part == "" || strings.HasPrefix(part, ".") || strings.EqualFold(part, "PROJECT-INTERNAL") {
			return false
		}
	}
	return true
}
