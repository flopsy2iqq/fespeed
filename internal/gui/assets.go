package gui

import (
	"embed"
	"io/fs"
)

// frontendFiles holds the window: plain HTML, CSS and JavaScript without a
// build step (spec 5.3).
//
//go:embed frontend
var frontendFiles embed.FS

// frontendFS returns the frontend directory as the asset root.
func frontendFS() fs.FS {
	sub, err := fs.Sub(frontendFiles, "frontend")
	if err != nil {
		panic("gui: embedded frontend: " + err.Error()) // cannot happen: the directory is embedded
	}
	return sub
}
