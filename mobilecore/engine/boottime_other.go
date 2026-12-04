//go:build !linux && !android

package engine

import "time"

var bootAnchor = time.Now()

func bootTimeNowNS() int64 {
	return time.Since(bootAnchor).Nanoseconds()
}
