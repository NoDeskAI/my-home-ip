//go:build darwin

package intercept

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"
)

const pfAnchorName = "com.apple/250.MyHomeIP"

type PFManager struct {
	mu          sync.Mutex
	pfToken     string
	activeRules string
	aliasAdded  bool
}

func NewPFManager() *PFManager {
	return &PFManager{}
}

func (p *PFManager) Active() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.activeRules != ""
}

// Sync applies or clears the lo0 redirect rule so traffic sent by pinned apps to the macOS System Proxy
// (e.g. Clash 127.0.0.1:7897) enters our local Dispatcher first, while our Dispatcher forwards non-pinned
// apps from source IP 127.0.0.2 straight into Clash with zero loop.
func (p *PFManager) Sync(enable bool, dispatcherPort int, sysHTTPPort, sysSOCKSPort int) error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if os.Geteuid() != 0 || !enable || dispatcherPort <= 0 || (sysHTTPPort <= 0 && sysSOCKSPort <= 0) {
		p.teardownLocked()
		return nil
	}

	// Ensure 127.0.0.2 alias exists on lo0 for loop-free passthrough to Clash.
	if out, err := exec.Command("/sbin/ifconfig", "lo0", "alias", "127.0.0.2", "up").CombinedOutput(); err != nil {
		return fmt.Errorf("配置 lo0 127.0.0.2 别名失败: %s (%w)", strings.TrimSpace(string(out)), err)
	}
	p.aliasAdded = true

	ports := map[int]bool{}
	var lines []string
	for _, targetPort := range []int{sysHTTPPort, sysSOCKSPort} {
		if targetPort <= 0 || targetPort == dispatcherPort || ports[targetPort] {
			continue
		}
		ports[targetPort] = true
		lines = append(lines, fmt.Sprintf(
			"rdr pass on lo0 inet proto tcp from 127.0.0.1 to 127.0.0.1 port %d -> 127.0.0.1 port %d",
			targetPort, dispatcherPort,
		))
	}
	if len(lines) == 0 {
		p.teardownLocked()
		return nil
	}

	ruleText := strings.Join(lines, "\n") + "\n"
	if ruleText == p.activeRules && p.pfToken != "" {
		return nil
	}

	cmd := exec.Command("/sbin/pfctl", "-a", pfAnchorName, "-f", "-")
	cmd.Stdin = strings.NewReader(ruleText)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("加载 pf 分流规则失败: %s (%w)", strings.TrimSpace(string(out)), err)
	}

	if p.pfToken == "" {
		out, _ := exec.Command("/sbin/pfctl", "-E").CombinedOutput()
		re := regexp.MustCompile(`Token\s*:\s*([0-9]+)`)
		if m := re.FindStringSubmatch(string(out)); len(m) == 2 {
			p.pfToken = m[1]
		} else {
			p.pfToken = "enabled"
		}
	}

	p.activeRules = ruleText
	return nil
}

func (p *PFManager) Teardown() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.teardownLocked()
}

func (p *PFManager) teardownLocked() {
	if os.Geteuid() != 0 {
		return
	}
	if p.activeRules != "" {
		_ = exec.Command("/sbin/pfctl", "-a", pfAnchorName, "-F", "all").Run()
		p.activeRules = ""
	}
	if p.pfToken != "" && p.pfToken != "enabled" {
		_ = exec.Command("/sbin/pfctl", "-X", p.pfToken).Run()
	}
	p.pfToken = ""
}
