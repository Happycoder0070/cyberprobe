//go:build linux

package collector

import (
	"context"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"
)

type linuxCollector struct {
	diskPath string

	mu       sync.Mutex
	hasPrev  bool
	prevCPU  cpuTimes
	prevRx   uint64
	prevTx   uint64
	prevTime time.Time
}

// New creates a pure-Go Linux collector reading /proc/* and syscall.Statfs.
func New(diskPath string) Collector {
	if diskPath == "" {
		diskPath = "/"
	}
	c := &linuxCollector{diskPath: diskPath}
	c.seedBaseline()
	return c
}

func (c *linuxCollector) seedBaseline() {
	statBytes, err1 := os.ReadFile("/proc/stat")
	netBytes, err2 := os.ReadFile("/proc/net/dev")
	if err1 != nil || err2 != nil {
		return
	}
	cpu, err1 := parseProcStat(statBytes)
	rx, tx, err2 := parseProcNetDev(netBytes)
	if err1 != nil || err2 != nil {
		return
	}
	c.mu.Lock()
	c.prevCPU = cpu
	c.prevRx = rx
	c.prevTx = tx
	c.prevTime = time.Now()
	c.hasPrev = true
	c.mu.Unlock()
}

func (c *linuxCollector) Collect(ctx context.Context) (Sample, error) {
	if err := ctx.Err(); err != nil {
		return Sample{}, err
	}

	now := time.Now()
	sample := Sample{TS: now.UTC().Unix()}

	statBytes, err := os.ReadFile("/proc/stat")
	if err != nil {
		return Sample{}, fmt.Errorf("read /proc/stat: %w", err)
	}
	currCPU, err := parseProcStat(statBytes)
	if err != nil {
		return Sample{}, err
	}

	memBytes, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return Sample{}, fmt.Errorf("read /proc/meminfo: %w", err)
	}
	usedMB, totalMB, err := parseProcMemInfo(memBytes)
	if err != nil {
		return Sample{}, err
	}
	sample.MemUsedMB = usedMB
	sample.MemTotalMB = totalMB

	loadBytes, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return Sample{}, fmt.Errorf("read /proc/loadavg: %w", err)
	}
	load1, err := parseProcLoadAvg(loadBytes)
	if err != nil {
		return Sample{}, err
	}
	sample.Load1 = load1

	diskPct, err := readDiskUsagePct(c.diskPath)
	if err != nil {
		return Sample{}, err
	}
	sample.DiskPct = diskPct

	netBytes, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return Sample{}, fmt.Errorf("read /proc/net/dev: %w", err)
	}
	currRx, currTx, err := parseProcNetDev(netBytes)
	if err != nil {
		return Sample{}, err
	}
	sample.NetRxTotalBytes = currRx
	sample.NetTxTotalBytes = currTx

	c.mu.Lock()
	if c.hasPrev {
		sample.CPUPct = computeCPUPct(c.prevCPU, currCPU)
		elapsed := now.Sub(c.prevTime).Seconds()
		if elapsed > 0 {
			if currRx >= c.prevRx {
				sample.NetRxBps = int64(float64(currRx-c.prevRx) / elapsed)
			}
			if currTx >= c.prevTx {
				sample.NetTxBps = int64(float64(currTx-c.prevTx) / elapsed)
			}
		}
	}
	c.prevCPU = currCPU
	c.prevRx = currRx
	c.prevTx = currTx
	c.prevTime = now
	c.hasPrev = true
	c.mu.Unlock()

	return sample, nil
}

func (c *linuxCollector) UptimeSec() uint64 {
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	sec, err := parseProcUptime(b)
	if err != nil {
		return 0
	}
	return sec
}

func readDiskUsagePct(path string) (float64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, fmt.Errorf("statfs %q: %w", path, err)
	}
	if st.Blocks == 0 {
		return 0, nil
	}
	used := st.Blocks - st.Bfree
	return clampPct((float64(used) / float64(st.Blocks)) * 100.0), nil
}
