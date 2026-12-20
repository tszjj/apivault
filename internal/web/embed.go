// Package web 通过 go:embed 内嵌前端构建产物。
package web

import "embed"

// Dist 包含前端构建产物；根目录为 index.html。
//
//go:embed all:dist
var Dist embed.FS
