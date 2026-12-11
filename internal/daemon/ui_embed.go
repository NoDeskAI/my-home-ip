package daemon

import (
	"embed"
	"io/fs"
)

//go:embed all:ui_dist
var embeddedUIDist embed.FS

func uiDistFS() fs.FS {
	sub, err := fs.Sub(embeddedUIDist, "ui_dist")
	if err != nil {
		return embeddedUIDist
	}
	return sub
}

