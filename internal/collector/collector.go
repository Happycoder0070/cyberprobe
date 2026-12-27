package collector

import (
	"context"
	"math"
)

// Sample holds a point-in-time host resource snapshot matching protocol.MetricsPayload.
type Sample struct {
	TS              int64
	CPUPct          float64
	MemUsedMB       float64
	MemTotalMB      float64
	DiskPct         float64
	Load1           float64
	NetRxBps        int64
	NetTxBps        int64
	NetRxTotalBytes uint64
	NetTxTotalBytes uint64
}

// Collector gathers lightweight host telemetry.
type Collector interface {
	Collect(ctx context.Context) (Sample, error)
	UptimeSec() uint64
}

func round2(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	return math.Round(v*100) / 100
}

func clampPct(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return round2(v)
}
