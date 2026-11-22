// Package retentionbudget shares collector limits without importing network or storage services.
package retentionbudget

import "errors"

type Settings struct {
	IntervalSeconds, StaleSeconds int
	MaxLagRecords, MaxBytes       int64
}

func Normalize(interval, stale int, lag, maxBytes int64) (Settings, error) {
	if interval == 0 {
		interval = 5
	}
	if stale == 0 {
		stale = 30
	}
	if lag == 0 {
		lag = 128
	}
	if maxBytes == 0 {
		maxBytes = 256 << 20
	}
	s := Settings{interval, stale, lag, maxBytes}
	if interval < 1 || interval > 300 || stale < interval*3 || stale > 3600 || lag < 0 || lag > 100000 || maxBytes < 256<<10 || maxBytes > 1<<30 {
		return s, errors.New("invalid retention budgets")
	}
	return s, nil
}
