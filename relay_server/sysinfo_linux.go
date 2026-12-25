//go:build linux

package main

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

func readHostMetrics() HostMetrics {
	hm := HostMetrics{
		CPUCores: runtime.NumCPU(),
	}

	// /proc/stat
	if raw, err := os.ReadFile("/proc/stat"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.HasPrefix(line, "cpu ") {
				fields := strings.Fields(line)
				var total, idle uint64
				for i := 1; i < len(fields); i++ {
					v, _ := strconv.ParseUint(fields[i], 10, 64)
					total += v
					if i == 4 || i == 5 { // idle + iowait
						idle += v
					}
				}
				hm.CPUTotal = total
				hm.CPUIdle = idle
				break
			}
		}
	}

	// /proc/loadavg
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) >= 3 {
			hm.Load1, _ = strconv.ParseFloat(fields[0], 64)
			hm.Load5, _ = strconv.ParseFloat(fields[1], 64)
			hm.Load15, _ = strconv.ParseFloat(fields[2], 64)
		}
	}

	// /proc/meminfo
	if raw, err := os.ReadFile("/proc/meminfo"); err == nil {
		var memTotalKB, memAvailKB, swapTotalKB, swapFreeKB uint64
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			val, _ := strconv.ParseUint(fields[1], 10, 64)
			switch fields[0] {
			case "MemTotal:":
				memTotalKB = val
			case "MemAvailable:":
				memAvailKB = val
			case "SwapTotal:":
				swapTotalKB = val
			case "SwapFree:":
				swapFreeKB = val
			}
		}
		hm.MemTotalMB = memTotalKB / 1024
		hm.MemAvailMB = memAvailKB / 1024
		if memTotalKB >= memAvailKB {
			hm.MemUsedMB = (memTotalKB - memAvailKB) / 1024
		}
		hm.SwapTotalMB = swapTotalKB / 1024
		if swapTotalKB >= swapFreeKB {
			hm.SwapUsedMB = (swapTotalKB - swapFreeKB) / 1024
		}
	}

	// /proc/net/dev (sum non-loopback interfaces)
	if raw, err := os.ReadFile("/proc/net/dev"); err == nil {
		lines := strings.Split(string(raw), "\n")
		for i := 2; i < len(lines); i++ {
			line := strings.TrimSpace(lines[i])
			if line == "" {
				continue
			}
			parts := strings.SplitN(line, ":", 2)
			if len(parts) != 2 {
				continue
			}
			iface := strings.TrimSpace(parts[0])
			if iface == "lo" {
				continue
			}
			fields := strings.Fields(parts[1])
			if len(fields) >= 9 {
				rx, _ := strconv.ParseUint(fields[0], 10, 64)
				tx, _ := strconv.ParseUint(fields[8], 10, 64)
				hm.NICRxBytes += rx
				hm.NICTxBytes += tx
			}
		}
	}

	// Disk usage on "/"
	var st syscall.Statfs_t
	if err := syscall.Statfs("/", &st); err == nil && st.Blocks > 0 {
		total := float64(st.Blocks) * float64(st.Bsize)
		avail := float64(st.Bavail) * float64(st.Bsize)
		used := total - avail
		if used < 0 {
			used = 0
		}
		hm.DiskTotalGB = total / (1024 * 1024 * 1024)
		hm.DiskUsedGB = used / (1024 * 1024 * 1024)
		hm.DiskPercent = (used / total) * 100.0
	}

	return hm
}
