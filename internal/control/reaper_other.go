//go:build !linux

package control

func StartProcessReaper() (func(), error) { return func() {}, nil }
