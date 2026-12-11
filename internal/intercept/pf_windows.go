//go:build windows

package intercept

// PFManager is a no-op on Windows because MyHomeIP directly manages Windows Internet Settings
// System Proxy (127.0.0.1:21900) and sing-box WinTun ("MyHomeIP" virtual adapter).
type PFManager struct{}

func NewPFManager() *PFManager {
	return &PFManager{}
}

func (p *PFManager) Active() bool {
	return false
}

func (p *PFManager) Sync(enable bool, dispatcherPort int, sysHTTPPort, sysSOCKSPort int) error {
	return nil
}

func (p *PFManager) Teardown() {}
