//go:build linux

package control

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func parseProcessStat(raw string) (ProcessInfo, bool) {
	end := strings.LastIndex(raw, ")")
	start := strings.Index(raw, " (")
	if end < start || start < 1 {
		return ProcessInfo{}, false
	}
	pid, err := strconv.Atoi(raw[:start])
	if err != nil {
		return ProcessInfo{}, false
	}
	fields := strings.Fields(raw[end+1:])
	if len(fields) < 22 {
		return ProcessInfo{}, false
	}
	parent, e1 := strconv.Atoi(fields[1])
	group, e2 := strconv.Atoi(fields[2])
	birth, e3 := strconv.ParseUint(fields[19], 10, 64)
	rss, e4 := strconv.ParseInt(fields[21], 10, 64)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || rss < 0 {
		return ProcessInfo{}, false
	}
	return ProcessInfo{PID: pid, Parent: parent, Group: group, State: fields[0], Started: birth, RSS: uint64(rss) * uint64(os.Getpagesize())}, true
}
func processInfo(pid int) (ProcessInfo, bool) {
	raw, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pid), "stat"))
	if err != nil || len(raw) > 16384 {
		return ProcessInfo{}, false
	}
	return parseProcessStat(string(raw))
}
func allProcesses() []ProcessInfo {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	out := []ProcessInfo{}
	for _, entry := range entries {
		if len(out) >= 8192 {
			break
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if process, ok := processInfo(pid); ok {
			out = append(out, process)
		}
	}
	return out
}
func cgroupNumber(name string) *uint64 {
	raw, err := os.ReadFile(filepath.Join("/sys/fs/cgroup", name))
	if err != nil {
		return nil
	}
	value, err := strconv.ParseUint(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return nil
	}
	return &value
}
func readRuntimeMetrics(report *RuntimeReport) []ProcessInfo {
	processes := allProcesses()
	report.Processes = len(processes)
	for _, p := range processes {
		report.SummedRSS += p.RSS
		if p.State == "Z" {
			report.Zombies++
		}
	}
	report.MemoryCurrent = cgroupNumber("memory.current")
	report.MemoryPeak = cgroupNumber("memory.peak")
	report.MemoryLimit = cgroupNumber("memory.max")
	report.PIDsCurrent = cgroupNumber("pids.current")
	if raw, err := os.ReadFile("/sys/fs/cgroup/cpu.stat"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[0] == "usage_usec" {
				if value, err := strconv.ParseFloat(fields[1], 64); err == nil {
					seconds := value / 1e6
					report.CPUSeconds = &seconds
				}
			}
		}
	}
	if raw, err := os.ReadFile("/sys/fs/cgroup/cpu.max"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) == 2 {
			quota, e1 := strconv.ParseFloat(fields[0], 64)
			period, e2 := strconv.ParseFloat(fields[1], 64)
			if e1 == nil && e2 == nil && period > 0 {
				value := quota / period
				report.CPULimit = &value
			}
		}
	}
	report.MetricCoverage = "partial"
	if report.MemoryCurrent != nil && report.MemoryPeak != nil && report.MemoryLimit != nil && report.CPUSeconds != nil && report.CPULimit != nil && report.PIDsCurrent != nil {
		report.MetricCoverage = "container-cgroup-v2"
	}
	return processes
}
