//go:build !windows && !darwin

package oscompat

import "runtime"

func detectPlatform() Info {
	return Info{
		GOOS:            runtime.GOOS,
		GOARCH:          runtime.GOARCH,
		OSName:          runtime.GOOS,
		RecommendedMode: "mixed",
	}
}
