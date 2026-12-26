//go:build linux

package detector

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func listProcesses() []ProcInfo {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []ProcInfo
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 {
			continue
		}
		pdir := filepath.Join("/proc", entry.Name())
		commBytes, err := os.ReadFile(filepath.Join(pdir, "comm"))
		if err != nil {
			continue
		}
		name := strings.TrimSpace(string(commBytes))
		if name == "" {
			continue
		}
		exePath, _ := os.Readlink(filepath.Join(pdir, "exe"))
		cmdline := readBoundedCmdline(filepath.Join(pdir, "cmdline"), 1024)
		out = append(out, ProcInfo{
			PID:     pid,
			Name:    name,
			ExePath: exePath,
			Cmdline: cmdline,
		})
	}
	return out
}

func readBoundedCmdline(path string, maxBytes int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil || len(b) == 0 {
		return ""
	}
	b = bytes.ReplaceAll(b, []byte{0}, []byte{' '})
	return strings.TrimSpace(string(b))
}
