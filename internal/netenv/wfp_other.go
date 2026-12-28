//go:build !windows

package netenv

// OpenTUNLeakGuard is a no-op on non-Windows platforms (macOS uses networksetup/pf/utun routing).
func OpenTUNLeakGuard(_ TUNLeakGuardOptions) (TUNLeakGuard, error) {
	return nil, nil
}
