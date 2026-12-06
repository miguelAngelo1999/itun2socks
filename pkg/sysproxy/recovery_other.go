//go:build !windows && !darwin

package sysproxy

func forceResetPlatform() []RecoveryStep {
	if err := Clear(""); err != nil {
		return []RecoveryStep{{
			Name:   "System proxy & environment",
			OK:     false,
			Detail: err.Error(),
		}}
	}
	return []RecoveryStep{{
		Name:   "System proxy & environment",
		OK:     true,
		Detail: "Cleared system proxy settings",
	}}
}
