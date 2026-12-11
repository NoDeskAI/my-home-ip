//go:build darwin

package procmap

/*
#include <arpa/inet.h>
#include <libproc.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/socket.h>

static int pid_owns_local_tcp_port(pid_t pid, uint16_t port_host_order) {
    int byte_size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (byte_size <= 0) {
        return 0;
    }
    size_t alloc_size = (size_t)byte_size + 64 * sizeof(struct proc_fdinfo);
    struct proc_fdinfo *fds = (struct proc_fdinfo *)malloc(alloc_size);
    if (!fds) {
        return 0;
    }
    int actual = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, (int)alloc_size);
    if (actual <= 0) {
        free(fds);
        return 0;
    }
    int count = actual / (int)sizeof(struct proc_fdinfo);
    uint16_t target_net = htons(port_host_order);
    int matched = 0;

    for (int i = 0; i < count; i++) {
        if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET) {
            continue;
        }
        struct socket_fdinfo sinfo;
        int n = proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO, &sinfo, sizeof(sinfo));
        if (n != (int)sizeof(sinfo)) {
            continue;
        }
        if (sinfo.psi.soi_kind != SOCKINFO_TCP) {
            continue;
        }
        int fam = sinfo.psi.soi_family;
        if (fam != AF_INET && fam != AF_INET6) {
            continue;
        }
        uint16_t lport = (uint16_t)sinfo.psi.soi_proto.pri_tcp.tcpsi_ini.insi_lport;
        if (lport == target_net) {
            matched = 1;
            break;
        }
    }
    free(fds);
    return matched;
}

static int list_all_pids(pid_t **out_pids) {
    int bytes = proc_listpids(PROC_ALL_PIDS, 0, NULL, 0);
    if (bytes <= 0) {
        return 0;
    }
    size_t alloc = (size_t)bytes + 64 * sizeof(pid_t);
    pid_t *buf = (pid_t *)malloc(alloc);
    if (!buf) {
        return 0;
    }
    int actual = proc_listpids(PROC_ALL_PIDS, 0, buf, (int)alloc);
    if (actual <= 0) {
        free(buf);
        return 0;
    }
    *out_pids = buf;
    return actual / (int)sizeof(pid_t);
}

static int get_pid_path(pid_t pid, char *buf, uint32_t bufsize) {
    return proc_pidpath(pid, buf, bufsize);
}
*/
import "C"

import (
	"path/filepath"
	"strings"
	"sync"
	"unsafe"

	"my-home-ip/internal/model"
)

var (
	mruMu   sync.Mutex
	mruPIDs []C.pid_t
)

func rememberMRUPID(pid C.pid_t) {
	mruMu.Lock()
	defer mruMu.Unlock()
	for i, existing := range mruPIDs {
		if existing == pid {
			if i > 0 {
				copy(mruPIDs[1:i+1], mruPIDs[0:i])
				mruPIDs[0] = pid
			}
			return
		}
	}
	mruPIDs = append([]C.pid_t{pid}, mruPIDs...)
	if len(mruPIDs) > 12 {
		mruPIDs = mruPIDs[:12]
	}
}

func snapshotMRUPIDs() []C.pid_t {
	mruMu.Lock()
	defer mruMu.Unlock()
	return append([]C.pid_t(nil), mruPIDs...)
}

// LookupClientProcess resolves the owning process & outermost .app bundle for a local TCP source port.
func LookupClientProcess(clientPort uint16) ProcessInfo {
	if clientPort == 0 {
		return ProcessInfo{}
	}
	var pathBuf [C.PROC_PIDPATHINFO_MAXSIZE]C.char

	// Fast-path: check recently active client PIDs first (typically resolves in 1-3 syscalls).
	for _, cpid := range snapshotMRUPIDs() {
		if cpid > 0 && C.pid_owns_local_tcp_port(cpid, C.uint16_t(clientPort)) == 1 {
			rememberMRUPID(cpid)
			execPath := ""
			if rc := C.get_pid_path(cpid, &pathBuf[0], C.PROC_PIDPATHINFO_MAXSIZE); rc > 0 {
				execPath = C.GoString(&pathBuf[0])
			}
			bundle, name := ExtractOuterAppBundle(execPath)
			return ProcessInfo{
				PID:           int(cpid),
				ProcessName:   name,
				AppBundlePath: bundle,
				ExecPath:      execPath,
			}
		}
	}

	var cPids *C.pid_t
	n := int(C.list_all_pids(&cPids))
	if n <= 0 || cPids == nil {
		return ProcessInfo{}
	}
	defer C.free(unsafe.Pointer(cPids))

	pids := unsafe.Slice(cPids, n)
	for _, cpid := range pids {
		if cpid <= 0 {
			continue
		}
		if C.pid_owns_local_tcp_port(cpid, C.uint16_t(clientPort)) == 1 {
			rememberMRUPID(cpid)
			execPath := ""
			if rc := C.get_pid_path(cpid, &pathBuf[0], C.PROC_PIDPATHINFO_MAXSIZE); rc > 0 {
				execPath = C.GoString(&pathBuf[0])
			}
			bundle, name := ExtractOuterAppBundle(execPath)
			return ProcessInfo{
				PID:           int(cpid),
				ProcessName:   name,
				AppBundlePath: bundle,
				ExecPath:      execPath,
			}
		}
	}
	return ProcessInfo{}
}

// MatchClientPort finds whether a loopback TCP client ephemeral port belongs to any enabled AppRule.
// It filters by proc_pidpath FIRST so only processes inside pinned .app bundles have their socket FDs inspected.
func MatchClientPort(clientPort uint16, rules []model.AppRule) MatchResult {
	if clientPort == 0 || len(rules) == 0 {
		return MatchResult{}
	}

	type normRule struct {
		rule   model.AppRule
		prefix string
		exact  string
	}
	var active []normRule
	for _, r := range rules {
		if !r.Enabled || strings.TrimSpace(r.AppPath) == "" {
			continue
		}
		clean := filepath.Clean(strings.TrimSpace(r.AppPath))
		nr := normRule{rule: r, exact: clean}
		if strings.HasSuffix(strings.ToLower(clean), ".app") {
			nr.prefix = clean + "/"
		} else {
			nr.prefix = clean + "/"
		}
		active = append(active, nr)
	}
	if len(active) == 0 {
		return MatchResult{}
	}

	var cPids *C.pid_t
	n := int(C.list_all_pids(&cPids))
	if n <= 0 || cPids == nil {
		return MatchResult{}
	}
	defer C.free(unsafe.Pointer(cPids))

	pids := unsafe.Slice(cPids, n)
	var pathBuf [C.PROC_PIDPATHINFO_MAXSIZE]C.char

	for _, cpid := range pids {
		if cpid <= 0 {
			continue
		}
		rc := C.get_pid_path(cpid, &pathBuf[0], C.PROC_PIDPATHINFO_MAXSIZE)
		if rc <= 0 {
			continue
		}
		execPath := C.GoString(&pathBuf[0])
		for _, nr := range active {
			if execPath == nr.exact || strings.HasPrefix(execPath, nr.prefix) {
				if C.pid_owns_local_tcp_port(cpid, C.uint16_t(clientPort)) == 1 {
					return MatchResult{
						Matched:  true,
						Rule:     nr.rule,
						PID:      int(cpid),
						ExecPath: execPath,
					}
				}
				break
			}
		}
	}
	return MatchResult{}
}
