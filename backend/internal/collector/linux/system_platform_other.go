//go:build !linux

package linux

import "errors"

func liveArchitecture() (string, error) {
	return "", errors.New("linux uname architecture is unavailable")
}
