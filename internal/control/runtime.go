package control

import (
	"net"
	"net/http"
	"os"
	"runtime"
	"time"
)

type ProcessInfo struct {
	PID, Parent, Group int
	State              string
	Started            uint64
	RSS                uint64
}
type RuntimeWorker struct {
	Application   string `json:"application"`
	PID           int    `json:"pid"`
	LiveProcesses int    `json:"live_processes"`
	Zombies       int    `json:"zombies"`
}
type RuntimeReport struct {
	Version          int             `json:"version"`
	OS               string          `json:"os"`
	Architecture     string          `json:"architecture"`
	GoVersion        string          `json:"go_version"`
	Goroutines       int             `json:"goroutines"`
	Processes        int             `json:"processes"`
	Zombies          int             `json:"zombies"`
	SummedRSS        uint64          `json:"summed_rss_bytes"`
	MemoryCurrent    *uint64         `json:"memory_current_bytes"`
	MemoryPeak       *uint64         `json:"memory_peak_bytes"`
	MemoryLimit      *uint64         `json:"memory_limit_bytes"`
	CPUSeconds       *float64        `json:"cpu_seconds"`
	CPULimit         *float64        `json:"cpu_limit_cores"`
	PIDsCurrent      *uint64         `json:"cgroup_pids_current"`
	MetricCoverage   string          `json:"metric_coverage"`
	ActiveCalls      int             `json:"active_calls"`
	PendingOpen      int             `json:"pending_open"`
	Sessions         int             `json:"sessions"`
	SessionProcesses int             `json:"session_processes"`
	PolicyReady      bool            `json:"policy_ready"`
	Workers          []RuntimeWorker `json:"workers"`
}

func policyReady() bool {
	path := os.Getenv("HSM_POLICY_SOCKET")
	if path == "" {
		return true
	} // No listener in host-only unit fixtures.
	conn, err := net.DialTimeout("unix", path, 100*time.Millisecond)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
func (s *Server) runtimeReport() RuntimeReport {
	report := RuntimeReport{Version: 1, OS: runtime.GOOS, Architecture: runtime.GOARCH, GoVersion: runtime.Version(), Goroutines: runtime.NumGoroutine(), PolicyReady: policyReady(), Workers: []RuntimeWorker{}}
	processes := readRuntimeMetrics(&report)
	s.Store.mu.Lock()
	s.Store.reapSessionsLocked()
	report.ActiveCalls = s.Store.active
	report.PendingOpen = s.Store.pendingOpen
	report.SessionProcesses = len(s.Store.sessions)
	for _, sessions := range s.Store.sessions {
		report.Sessions += len(sessions)
	}
	s.Store.mu.Unlock()
	if p := s.Gateway.Partition; p != nil {
		p.mu.Lock()
		for name, worker := range p.workers {
			w := RuntimeWorker{Application: name, PID: worker.cmd.Process.Pid}
			for _, process := range processes {
				if process.Group == w.PID {
					if process.State == "Z" {
						w.Zombies++
					} else {
						w.LiveProcesses++
					}
				}
			}
			report.Workers = append(report.Workers, w)
		}
		p.mu.Unlock()
	}
	return report
}
func (s *Server) serveRuntime(w http.ResponseWriter, r *http.Request, p Principal) {
	respond(w, 200, s.runtimeReport())
}

// Sessions are transient and process-scoped. Do not retain exited/zombie
// providers or attribute a reused PID's sessions to its new incarnation.
func (s *Store) reapSessionsLocked() {
	for pid, sessions := range s.sessions {
		info, known := processInfo(pid)
		birth := s.sessionBirth[pid]
		if len(sessions) == 0 || !processAlive(pid) || birth != 0 && (!known || info.Started != birth) {
			delete(s.sessions, pid)
			delete(s.sessionBirth, pid)
		}
	}
}
