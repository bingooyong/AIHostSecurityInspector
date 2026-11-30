//go:build linux

package linux

import "syscall"

func liveArchitecture() (string, error) {
	var uts syscall.Utsname
	if err := syscall.Uname(&uts); err != nil {
		return "", err
	}
	name := make([]byte, 0, len(uts.Machine))
	for _, c := range uts.Machine {
		if c == 0 {
			break
		}
		name = append(name, byte(c))
	}
	return string(name), nil
}
