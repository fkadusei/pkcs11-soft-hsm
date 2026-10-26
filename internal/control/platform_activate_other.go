//go:build !linux && !darwin

package control

import "errors"

func activatePlatform(stage, target string) error {
	return errors.New("exclusive cold activation is qualified only on Linux and macOS")
}
