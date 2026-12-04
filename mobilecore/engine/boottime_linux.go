//go:build linux || android

package engine

import (
	"syscall"
	"time"
	"unsafe"
)

const linuxClockBoottime = 7 // CLOCK_BOOTTIME (advances during Android Doze/deep sleep)

func bootTimeNowNS() int64 {
	var ts syscall.Timespec
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, linuxClockBoottime, uintptr(unsafe.Pointer(&ts)), 0)
	if errno != 0 {
		return time.Now().UnixNano()
	}
	return int64(ts.Sec)*int64(time.Second) + int64(ts.Nsec)
}
