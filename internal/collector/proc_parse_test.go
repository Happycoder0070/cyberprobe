package collector

import (
	"context"
	"testing"
)

func TestParseProcStatAndComputeCPU(t *testing.T) {
	sample1 := []byte("cpu  100 0 50 850 0 0 0 0 0 0\ncpu0 100 0 50 850 0 0 0 0 0 0\n")
	sample2 := []byte("cpu  140 0 60 900 0 0 0 0 0 0\ncpu0 140 0 60 900 0 0 0 0 0 0\n")

	t1, err := parseProcStat(sample1)
	if err != nil {
		t.Fatalf("parseProcStat(1): %v", err)
	}
	t2, err := parseProcStat(sample2)
	if err != nil {
		t.Fatalf("parseProcStat(2): %v", err)
	}
	// total delta = 100, idle delta = 50 -> 50% busy
	pct := computeCPUPct(t1, t2)
	if pct != 50 {
		t.Fatalf("expected 50%% cpu, got %.2f%%", pct)
	}
}

func TestParseProcMemInfo(t *testing.T) {
	data := []byte(
		"MemTotal:        1048576 kB\n" +
			"MemFree:          262144 kB\n" +
			"MemAvailable:     524288 kB\n",
	)
	usedMB, totalMB, err := parseProcMemInfo(data)
	if err != nil {
		t.Fatalf("parseProcMemInfo: %v", err)
	}
	if totalMB != 1024 || usedMB != 512 {
		t.Fatalf("expected used=512 total=1024, got used=%.2f total=%.2f", usedMB, totalMB)
	}
}

func TestParseProcLoadAvg(t *testing.T) {
	load1, err := parseProcLoadAvg([]byte("0.42 0.35 0.28 1/128 4321\n"))
	if err != nil {
		t.Fatalf("parseProcLoadAvg: %v", err)
	}
	if load1 != 0.42 {
		t.Fatalf("expected 0.42, got %.2f", load1)
	}
}

func TestParseProcNetDev(t *testing.T) {
	data := []byte(
		"Inter-|   Receive                                                |  Transmit\n" +
			" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
			"    lo: 9999999  100    0    0    0     0          0         0  9999999  100    0    0    0     0       0          0\n" +
			"  eth0: 123456   200    0    0    0     0          0         0   654321  150    0    0    0     0       0          0\n" +
			"  ens3:   1000    10    0    0    0     0          0         0     2000   20    0    0    0     0       0          0\n",
	)
	rx, tx, err := parseProcNetDev(data)
	if err != nil {
		t.Fatalf("parseProcNetDev: %v", err)
	}
	if rx != 124456 || tx != 656321 {
		t.Fatalf("expected rx=124456 tx=656321, got rx=%d tx=%d", rx, tx)
	}
}

func TestParseProcNetDevLargeCountersAndSampleFields(t *testing.T) {
	// Exceeds 32-bit counters to verify uint64 accumulation across non-lo interfaces.
	data := []byte(
		"Inter-|   Receive                                                |  Transmit\n" +
			" face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n" +
			"    lo: 999999999999 100 0 0 0 0 0 0 999999999999 100 0 0 0 0 0 0\n" +
			"  eth0: 5000000000 200 0 0 0 0 0 0 6000000000 150 0 0 0 0 0 0\n" +
			"  wg0:  1234567890  10 0 0 0 0 0 0  987654321  20 0 0 0 0 0 0\n",
	)
	rx, tx, err := parseProcNetDev(data)
	if err != nil {
		t.Fatalf("parseProcNetDev: %v", err)
	}
	if rx != 6234567890 || tx != 6987654321 {
		t.Fatalf("expected rx=6234567890 tx=6987654321, got rx=%d tx=%d", rx, tx)
	}

	col := New("/")
	sample, err := col.Collect(context.Background())
	if err != nil {
		t.Fatalf("Collect failed: %v", err)
	}
	// Verify new cumulative counter fields are accessible on Sample.
	_ = sample.NetRxTotalBytes
	_ = sample.NetTxTotalBytes
}

func TestParseProcUptime(t *testing.T) {
	sec, err := parseProcUptime([]byte("86400.75 170000.10\n"))
	if err != nil {
		t.Fatalf("parseProcUptime: %v", err)
	}
	if sec != 86400 {
		t.Fatalf("expected 86400, got %d", sec)
	}
}
