//go:build !linux

package control

func processInfo(pid int) (ProcessInfo, bool) { return ProcessInfo{}, false }
func allProcesses() []ProcessInfo             { return nil }
func readRuntimeMetrics(report *RuntimeReport) []ProcessInfo {
	report.MetricCoverage = "unsupported-host-runtime"
	return nil
}
