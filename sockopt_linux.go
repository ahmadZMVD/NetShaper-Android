//go:build linux || android

package engine

import (
	"errors"
	"syscall"
	"time"
)

const (
	linuxTCPUserTimeout  = 18 // TCP_USER_TIMEOUT in <netinet/tcp.h>
	linuxTCPKeepIdleSec  = 8
	linuxTCPKeepIntvlSec = 4
	linuxTCPKeepCnt      = 3
)

func ignoreUnsupportedSockopt(err error) error {
	if err == nil || errors.Is(err, syscall.ENOPROTOOPT) || errors.Is(err, syscall.EOPNOTSUPP) {
		return nil
	}
	return err
}

// setTCPUserTimeout configures Linux/Android kernel TCP keepalive (SO_KEEPALIVE=1,
// TCP_KEEPIDLE=8s, TCP_KEEPINTVL=4s, TCP_KEEPCNT=3 -> 20s idle probe budget) and
// TCP_USER_TIMEOUT so unacknowledged packets over silently dropped CG-NAT flows abort
// in <=timeout instead of ~15 minutes.
func setTCPUserTimeout(rawConn syscall.RawConn, timeout time.Duration) error {
	if rawConn == nil {
		return nil
	}
	var firstErr error
	recordErr := func(err error) {
		if err = ignoreUnsupportedSockopt(err); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	err := rawConn.Control(func(fd uintptr) {
		fdInt := int(fd)
		recordErr(syscall.SetsockoptInt(fdInt, syscall.SOL_SOCKET, syscall.SO_KEEPALIVE, 1))
		recordErr(syscall.SetsockoptInt(fdInt, syscall.IPPROTO_TCP, syscall.TCP_KEEPIDLE, linuxTCPKeepIdleSec))
		recordErr(syscall.SetsockoptInt(fdInt, syscall.IPPROTO_TCP, syscall.TCP_KEEPINTVL, linuxTCPKeepIntvlSec))
		recordErr(syscall.SetsockoptInt(fdInt, syscall.IPPROTO_TCP, syscall.TCP_KEEPCNT, linuxTCPKeepCnt))
		if timeout > 0 {
			ms := int(timeout.Milliseconds())
			if ms < 1000 {
				ms = 1000
			}
			recordErr(syscall.SetsockoptInt(fdInt, syscall.IPPROTO_TCP, linuxTCPUserTimeout, ms))
		}
	})
	if err != nil {
		return err
	}
	return firstErr
}
