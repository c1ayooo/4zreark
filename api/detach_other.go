//go:build !linux

package api

import (
	"fmt"
)

func processAlive(pid int) bool { return false }

func terminateProcess(pid int) error {
	return fmt.Errorf("rem 反连自动化只支持 Linux Master")
}

func processMatches(pid int, marker string) bool { return false }
