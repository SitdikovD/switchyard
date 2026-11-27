// Package ui holds the interface files built into the program.
package ui

import (
	"embed"
	"io/fs"
)

//go:embed assets
var files embed.FS

// FS returns the interface files (index.html at the root).
func FS() fs.FS {
	sub, err := fs.Sub(files, "assets")
	if err != nil {
		panic(err)
	}
	return sub
}
