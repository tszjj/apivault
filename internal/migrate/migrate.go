// Package migrate 内嵌按版本顺序编号的 SQL 迁移脚本。
package migrate

import (
	"embed"
	"fmt"
	"io/fs"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

//go:embed *.sql
var files embed.FS

// Migration 表示单个迁移脚本。
type Migration struct {
	Version int
	Name    string
	SQL     string
}

var migrationNameRe = regexp.MustCompile(`^(\d{4})_[a-z0-9_]+\.sql$`)

// All 按版本升序返回全部内嵌迁移。
func All() ([]Migration, error) {
	entries, err := fs.ReadDir(files, ".")
	if err != nil {
		return nil, fmt.Errorf("读取迁移目录失败: %w", err)
	}
	out := make([]Migration, 0, len(entries))
	seen := make(map[int]string, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		name := e.Name()
		m := migrationNameRe.FindStringSubmatch(name)
		if m == nil {
			return nil, fmt.Errorf("迁移文件名不合规: %s", name)
		}
		ver, err := strconv.Atoi(m[1])
		if err != nil || ver <= 0 {
			return nil, fmt.Errorf("迁移文件版本号无效: %s", name)
		}
		if prev, dup := seen[ver]; dup {
			return nil, fmt.Errorf("迁移版本 %d 重复: %s 与 %s", ver, prev, name)
		}
		seen[ver] = name
		content, err := files.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("读取迁移文件 %s 失败: %w", name, err)
		}
		if strings.TrimSpace(string(content)) == "" {
			return nil, fmt.Errorf("迁移文件 %s 内容为空", name)
		}
		out = append(out, Migration{Version: ver, Name: name, SQL: string(content)})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("未找到任何迁移脚本")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	// 版本号必须从 1 开始连续递增，避免遗漏脚本
	for i, mig := range out {
		if mig.Version != i+1 {
			return nil, fmt.Errorf("迁移版本号不连续: 期望 %d，实际 %d（%s）", i+1, mig.Version, mig.Name)
		}
	}
	return out, nil
}

// Latest 返回最新迁移版本号。
func Latest() (int, error) {
	all, err := All()
	if err != nil {
		return 0, err
	}
	return all[len(all)-1].Version, nil
}
