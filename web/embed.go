package web

import _ "embed"

// IndexHTML contains the zero-build single-file Cyberpunk monitoring panel.
//
//go:embed index.html
var IndexHTML []byte
