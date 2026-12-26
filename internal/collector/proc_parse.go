package collector

import (
	"bufio"
	"bytes"
	"fmt"
	"strconv"
	"strings"
)

type cpuTimes struct {
	idle  uint64
	total uint64
}

// parseProcStat parses the aggregate "cpu " line from /proc/stat.
func parseProcStat(data []byte) (cpuTimes, error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return cpuTimes{}, fmt.Errorf("unexpected /proc/stat cpu line: %q", line)
		}
		var vals []uint64
		for _, f := range fields[1:] {
			v, err := strconv.ParseUint(f, 10, 64)
			if err != nil {
				return cpuTimes{}, fmt.Errorf("parse cpu field %q: %w", f, err)
			}
			vals = append(vals, v)
		}
		var total uint64
		for _, v := range vals {
			total += v
		}
		idle := vals[3]
		if len(vals) > 4 {
			idle += vals[4] // iowait
		}
		return cpuTimes{idle: idle, total: total}, nil
	}
	if err := scanner.Err(); err != nil {
		return cpuTimes{}, err
	}
	return cpuTimes{}, fmt.Errorf("aggregate cpu line not found in /proc/stat")
}

// parseProcMemInfo parses /proc/meminfo and returns (usedMB, totalMB).
func parseProcMemInfo(data []byte) (usedMB float64, totalMB float64, err error) {
	var memTotalKB, memAvailKB, memFreeKB, buffersKB, cachedKB uint64
	var hasAvail bool

	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:colon])
		fields := strings.Fields(line[colon+1:])
		if len(fields) == 0 {
			continue
		}
		val, parseErr := strconv.ParseUint(fields[0], 10, 64)
		if parseErr != nil {
			continue
		}
		switch key {
		case "MemTotal":
			memTotalKB = val
		case "MemAvailable":
			memAvailKB = val
			hasAvail = true
		case "MemFree":
			memFreeKB = val
		case "Buffers":
			buffersKB = val
		case "Cached":
			cachedKB = val
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, 0, err
	}
	if memTotalKB == 0 {
		return 0, 0, fmt.Errorf("MemTotal missing in /proc/meminfo")
	}
	if !hasAvail {
		memAvailKB = memFreeKB + buffersKB + cachedKB
	}
	if memAvailKB > memTotalKB {
		memAvailKB = memTotalKB
	}
	usedKB := memTotalKB - memAvailKB
	return round2(float64(usedKB) / 1024.0), round2(float64(memTotalKB) / 1024.0), nil
}

// parseProcLoadAvg parses the 1-minute load average from /proc/loadavg.
func parseProcLoadAvg(data []byte) (float64, error) {
	fields := strings.Fields(string(data))
	if len(fields) < 1 {
		return 0, fmt.Errorf("empty /proc/loadavg")
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, fmt.Errorf("parse load1 %q: %w", fields[0], err)
	}
	return round2(v), nil
}

// parseProcNetDev sums cumulative RX and TX bytes across all non-loopback interfaces.
func parseProcNetDev(data []byte) (rxBytes uint64, txBytes uint64, err error) {
	scanner := bufio.NewScanner(bytes.NewReader(data))
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		if lineNo <= 2 {
			continue // skip header lines
		}
		line := strings.TrimSpace(scanner.Text())
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colon])
		if iface == "lo" {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 16 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		rxBytes += rx
		txBytes += tx
	}
	if err := scanner.Err(); err != nil {
		return 0, 0, err
	}
	return rxBytes, txBytes, nil
}

// parseProcUptime parses integer uptime seconds from /proc/uptime.
func parseProcUptime(data []byte) (uint64, error) {
	fields := strings.Fields(string(data))
	if len(fields) < 1 {
		return 0, fmt.Errorf("empty /proc/uptime")
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || v < 0 {
		return 0, fmt.Errorf("parse uptime %q: %w", fields[0], err)
	}
	return uint64(v), nil
}

func computeCPUPct(prev, curr cpuTimes) float64 {
	if curr.total <= prev.total {
		return 0
	}
	totalDelta := curr.total - prev.total
	var idleDelta uint64
	if curr.idle > prev.idle {
		idleDelta = curr.idle - prev.idle
	}
	if idleDelta >= totalDelta {
		return 0
	}
	busy := float64(totalDelta - idleDelta)
	return clampPct((busy / float64(totalDelta)) * 100.0)
}
