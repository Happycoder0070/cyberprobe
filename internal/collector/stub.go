//go:build !linux

package collector

import (
	"context"
	"runtime"
	"time"
)

type stubCollector struct {
	startedAt time.Time
}

// New creates a lightweight non-Linux collector for local development and smoke tests.
func New(_ string) Collector {
	return &stubCollector{startedAt: time.Now()}
}

func (c *stubCollector) Collect(ctx context.Context) (Sample, error) {
	if err := ctx.Err(); err != nil {
		return Sample{}, err
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	usedMB := round2(float64(ms.Alloc) / (1024 * 1024))
	totalMB := round2(float64(ms.Sys) / (1024 * 1024))
	if totalMB < usedMB {
		totalMB = usedMB
	}
	return Sample{
		TS:         time.Now().UTC().Unix(),
		CPUPct:     0,
		MemUsedMB:  usedMB,
		MemTotalMB: totalMB,
		DiskPct:    0,
		Load1:      0,
		NetRxBps:   0,
		NetTxBps:   0,
	}, nil
}

func (c *stubCollector) UptimeSec() uint64 {
	return uint64(time.Since(c.startedAt).Seconds())
}
