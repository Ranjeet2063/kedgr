//go:build !linux

package trivy

// Child refuses scanner child execution off Linux.
func Child(args []string) (handled bool, code int) {
	if len(args) == 0 || args[0] != childSentinel {
		return false, 0
	}
	return true, priorityFailure
}

func setScannerPriority() error {
	return errLinuxOnly
}
