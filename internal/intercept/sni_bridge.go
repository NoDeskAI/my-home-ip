package intercept

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"my-home-ip/internal/model"
	"my-home-ip/internal/procmap"
)

// SNIBridge receives SOCKS5 connections from sing-box for pinned apps, peeks the initial
// TLS ClientHello SNI or HTTP Host header, and re-dials the residential SOCKS5 inbound
// using ATYP=0x03 (Domain Name) so domestic DNS pollution is bypassed automatically.
type SNIBridge struct {
	mu         sync.RWMutex
	ln         net.Listener
	listenPort int
	clashPort  int
	rules      map[string]model.AppRule
	series     map[string]model.Series
	proxies    map[string]model.ResidentialProxy
	disp       *Dispatcher
	onHit      func(seriesID, seriesName, sourceApp, sourceIcon, target, proxyName string)
}

func (b *SNIBridge) SetDispatcher(d *Dispatcher) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.disp = d
}

func (b *SNIBridge) SetClashPort(port int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.clashPort = port
}

func NewSNIBridge(onHit func(seriesID, seriesName, sourceApp, sourceIcon, target, proxyName string)) *SNIBridge {
	return &SNIBridge{
		rules:   map[string]model.AppRule{},
		series:  map[string]model.Series{},
		proxies: map[string]model.ResidentialProxy{},
		onHit:   onHit,
	}
}

func (b *SNIBridge) Start(preferredPort int) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ln != nil {
		return nil
	}
	var ln net.Listener
	var err error
	if preferredPort > 0 {
		ln, err = net.Listen("tcp4", "127.0.0.1:"+strconv.Itoa(preferredPort))
	}
	if ln == nil {
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
	}
	if err != nil {
		return fmt.Errorf("启动 SNI 域名桥接服务失败: %w", err)
	}
	b.ln = ln
	b.listenPort = ln.Addr().(*net.TCPAddr).Port
	go b.acceptLoop(ln)
	return nil
}

func (b *SNIBridge) Port() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.listenPort
}

func (b *SNIBridge) Stop() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ln != nil {
		_ = b.ln.Close()
		b.ln = nil
		b.listenPort = 0
	}
}

func (b *SNIBridge) UpdateRouting(appRules []model.AppRule, series []model.Series, proxies []model.ResidentialProxy) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rm := make(map[string]model.AppRule, len(appRules))
	for _, r := range appRules {
		rm[r.ID] = r
	}
	sm := make(map[string]model.Series, len(series))
	for _, s := range series {
		sm[s.ID] = s
	}
	pm := make(map[string]model.ResidentialProxy, len(proxies))
	for _, p := range proxies {
		pm[p.ID] = p
	}
	b.rules = rm
	b.series = sm
	b.proxies = pm
}

func (b *SNIBridge) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go b.handleConn(conn)
	}
}

func (b *SNIBridge) handleConn(client net.Conn) {
	defer client.Close()

	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	ruleID, proxyID, origHost, dstPort, err := readSOCKS5ServerRequest(client)
	if err != nil {
		return
	}

	b.mu.RLock()
	rule, hasRule := b.rules[ruleID]
	ser, hasSeries := b.series[ruleID]
	proxiesMap := b.proxies
	clashPort := b.clashPort
	disp := b.disp
	onHit := b.onHit
	b.mu.RUnlock()

	isClashTUN := ruleID == "__clash__" && clashPort > 0
	var primaryID, backupID, failMode string
	if !isClashTUN {
		switch {
		case hasSeries:
			primaryID = ser.ProxyID
			backupID = ser.BackupProxyID
			failMode = model.EffectiveSeriesFailMode(ser.FailMode)
		case hasRule:
			primaryID = rule.ProxyID
			backupID = rule.BackupProxyID
			failMode = model.EffectiveSeriesFailMode(rule.FailMode)
		default:
			primaryID = proxyID
			failMode = model.SeriesFailModeStrict
		}
	}

	var candidates []model.ResidentialProxy
	if !isClashTUN {
		if disp != nil {
			candidates = disp.ResolveResidentialCandidates(proxiesMap, primaryID, backupID)
		} else if p, ok := proxiesMap[primaryID]; ok && p.LocalPort > 0 {
			candidates = []model.ResidentialProxy{p}
		}
		if len(candidates) == 0 && !(failMode == model.SeriesFailModeFallbackProxy && clashPort > 0) {
			_, _ = client.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
	}

	// Acknowledge local sing-box SOCKS5 CONNECT so the client starts sending ClientHello / HTTP request.
	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})

	// Peek initial payload (up to 16 KiB TLS ClientHello or HTTP headers) with short deadline so server-speaks-first still works.
	buf := make([]byte, 16384)
	_ = client.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	n, readErr := client.Read(buf)
	if n > 0 && buf[0] == 0x16 && (n < 2 || buf[1] == 0x03) {
		for n < 5 {
			more, err := client.Read(buf[n:])
			if more > 0 {
				n += more
			}
			if err != nil {
				break
			}
		}
		if n >= 5 && buf[0] == 0x16 && buf[1] == 0x03 {
			recLen := int(buf[3])<<8 | int(buf[4])
			need := 5 + recLen
			if recLen > 0 && need <= len(buf) {
				for n < need {
					more, err := client.Read(buf[n:])
					if more > 0 {
						n += more
					}
					if err != nil {
						break
					}
				}
			}
		}
	}
	_ = client.SetReadDeadline(time.Time{})
	if n == 0 && readErr != nil {
		if ne, ok := readErr.(net.Error); !ok || !ne.Timeout() {
			return
		}
	}

	targetHost := origHost
	if n > 0 {
		if sni := extractTLSSNI(buf[:n]); isValidHostname(sni) {
			targetHost = sni
		} else if host := extractHTTPHost(buf[:n]); isValidHostname(host) {
			targetHost = host
		}
	}

	var metaSeriesID, metaSeriesName, metaApp, metaIcon, metaExec string
	if !isClashTUN {
		if hasSeries {
			metaSeriesID = ser.ID
			metaSeriesName = ser.Name
			if len(ser.Apps) == 1 {
				metaApp = ser.Apps[0].AppName
				metaIcon = ser.Apps[0].AppPath
				metaExec = ser.Apps[0].AppPath
			}
		} else if hasRule {
			bundle, dispName := procmap.ExtractOuterAppBundle(rule.AppPath)
			metaSeriesID = rule.ID
			metaSeriesName = rule.AppName
			metaApp = dispName
			metaIcon = bundle
			metaExec = rule.AppPath
		}
	}

	if isClashTUN {
		upstream, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(clashPort), 5*time.Second)
		if err != nil {
			return
		}
		defer upstream.Close()
		_ = upstream.SetDeadline(time.Now().Add(8 * time.Second))
		if err := dialSOCKS5ClientConnect(upstream, targetHost, dstPort); err != nil {
			return
		}
		_ = upstream.SetDeadline(time.Time{})
		if n > 0 {
			if _, err := upstream.Write(buf[:n]); err != nil {
				return
			}
		}
		pipeBidirectional(client, upstream, client)
		return
	}

	for _, cand := range candidates {
		upstream, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(cand.LocalPort), 5*time.Second)
		if err != nil {
			if disp != nil {
				disp.MarkProxyUnhealthy(cand.ID, 60*time.Second)
			}
			continue
		}
		_ = upstream.SetDeadline(time.Now().Add(8 * time.Second))
		if err := dialSOCKS5ClientConnect(upstream, targetHost, dstPort); err != nil {
			_ = upstream.Close()
			if disp != nil {
				disp.MarkProxyUnhealthy(cand.ID, 60*time.Second)
			}
			continue
		}
		_ = upstream.SetDeadline(time.Time{})
		if disp != nil {
			disp.ClearProxyUnhealthy(cand.ID)
		}
		exitLabel := cand.Name
		if primaryID != "" && cand.ID != primaryID {
			exitLabel = cand.Name + " [备用容灾]"
		}
		if onHit != nil && metaSeriesID != "" {
			onHit(metaSeriesID, metaSeriesName, metaApp, metaIcon, targetHost, exitLabel)
		}
		var upPort uint16
		if la, ok := upstream.LocalAddr().(*net.TCPAddr); ok {
			upPort = uint16(la.Port)
		}
		if disp != nil && upPort > 0 {
			disp.RegisterResidentialPort(upPort, ResidentialPortMeta{
				MatchType:  "tun",
				SeriesID:   metaSeriesID,
				SeriesName: metaSeriesName,
				Host:       targetHost,
				ProxyID:    cand.ID,
				ProxyName:  cand.Name,
				Proc: procmap.ProcessInfo{
					ProcessName:   metaApp,
					AppBundlePath: metaIcon,
					ExecPath:      metaExec,
				},
			})
		}
		defer func() {
			_ = upstream.Close()
			if disp != nil && upPort > 0 {
				disp.FinishResidentialPort(upPort)
			}
		}()
		if n > 0 {
			if _, err := upstream.Write(buf[:n]); err != nil {
				return
			}
		}
		pipeBidirectional(client, upstream, client)
		return
	}

	// All residential candidates failed: either fail back to clashPort (only if explicitly permitted) or enforce Kill-Switch
	if failMode == model.SeriesFailModeFallbackProxy && clashPort > 0 {
		upstream, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(clashPort), 5*time.Second)
		if err != nil {
			return
		}
		defer upstream.Close()
		_ = upstream.SetDeadline(time.Now().Add(8 * time.Second))
		if err := dialSOCKS5ClientConnect(upstream, targetHost, dstPort); err != nil {
			return
		}
		_ = upstream.SetDeadline(time.Time{})
		if onHit != nil && metaSeriesID != "" {
			onHit(metaSeriesID, metaSeriesName, metaApp, metaIcon, targetHost, "常规代理兜底")
		}
		if n > 0 {
			if _, err := upstream.Write(buf[:n]); err != nil {
				return
			}
		}
		pipeBidirectional(client, upstream, client)
		return
	}
	if onHit != nil && metaSeriesID != "" {
		onHit(metaSeriesID, metaSeriesName, metaApp, metaIcon, targetHost, "防泄漏熔断阻断")
	}
}

func readSOCKS5ServerRequest(c net.Conn) (username, password, host string, port uint16, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(c, hdr[:]); err != nil {
		return
	}
	if hdr[0] != 0x05 || hdr[1] == 0 {
		err = errors.New("invalid socks5 greeting")
		return
	}
	methods := make([]byte, hdr[1])
	if _, err = io.ReadFull(c, methods); err != nil {
		return
	}
	hasUserPass := false
	hasNoAuth := false
	for _, m := range methods {
		if m == 0x02 {
			hasUserPass = true
		} else if m == 0x00 {
			hasNoAuth = true
		}
	}
	switch {
	case hasUserPass:
		if _, err = c.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		var authVer [2]byte
		if _, err = io.ReadFull(c, authVer[:]); err != nil {
			return
		}
		if authVer[0] != 0x01 {
			err = errors.New("invalid rfc1929 auth version")
			return
		}
		uBuf := make([]byte, authVer[1])
		if _, err = io.ReadFull(c, uBuf); err != nil {
			return
		}
		var pLen [1]byte
		if _, err = io.ReadFull(c, pLen[:]); err != nil {
			return
		}
		pBuf := make([]byte, pLen[0])
		if _, err = io.ReadFull(c, pBuf); err != nil {
			return
		}
		username = string(uBuf)
		password = string(pBuf)
		if _, err = c.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	case hasNoAuth:
		if _, err = c.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	default:
		_, _ = c.Write([]byte{0x05, 0xFF})
		err = errors.New("no supported socks5 auth method")
		return
	}

	var req [4]byte
	if _, err = io.ReadFull(c, req[:]); err != nil {
		return
	}
	if req[0] != 0x05 || req[1] != 0x01 {
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		err = errors.New("unsupported socks5 cmd")
		return
	}
	switch req[3] {
	case 0x01:
		var ip4 [4]byte
		if _, err = io.ReadFull(c, ip4[:]); err != nil {
			return
		}
		host = net.IP(ip4[:]).String()
	case 0x03:
		var l [1]byte
		if _, err = io.ReadFull(c, l[:]); err != nil {
			return
		}
		dom := make([]byte, l[0])
		if _, err = io.ReadFull(c, dom); err != nil {
			return
		}
		host = string(dom)
	case 0x04:
		var ip6 [16]byte
		if _, err = io.ReadFull(c, ip6[:]); err != nil {
			return
		}
		host = net.IP(ip6[:]).String()
	default:
		err = errors.New("unsupported socks5 atyp")
		return
	}
	var pBytes [2]byte
	if _, err = io.ReadFull(c, pBytes[:]); err != nil {
		return
	}
	port = binary.BigEndian.Uint16(pBytes[:])
	return
}

func dialSOCKS5ClientConnect(c net.Conn, host string, port uint16) error {
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	var resp [2]byte
	if _, err := io.ReadFull(c, resp[:]); err != nil {
		return err
	}
	if resp[0] != 0x05 || resp[1] != 0x00 {
		return errors.New("upstream socks5 greeting rejected")
	}

	var pkt bytes.Buffer
	pkt.Write([]byte{0x05, 0x01, 0x00})
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			pkt.WriteByte(0x01)
			pkt.Write(ip4)
		} else {
			pkt.WriteByte(0x04)
			pkt.Write(ip.To16())
		}
	} else {
		if len(host) == 0 || len(host) > 253 {
			return errors.New("invalid target domain length")
		}
		pkt.WriteByte(0x03)
		pkt.WriteByte(byte(len(host)))
		pkt.WriteString(host)
	}
	var pBytes [2]byte
	binary.BigEndian.PutUint16(pBytes[:], port)
	pkt.Write(pBytes[:])
	if _, err := c.Write(pkt.Bytes()); err != nil {
		return err
	}

	var rep [4]byte
	if _, err := io.ReadFull(c, rep[:]); err != nil {
		return err
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		return fmt.Errorf("upstream socks5 connect failed: rep=%d", rep[1])
	}
	switch rep[3] {
	case 0x01:
		var skip [6]byte
		_, err := io.ReadFull(c, skip[:])
		return err
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return err
		}
		skip := make([]byte, int(l[0])+2)
		_, err := io.ReadFull(c, skip)
		return err
	case 0x04:
		var skip [18]byte
		_, err := io.ReadFull(c, skip[:])
		return err
	default:
		return errors.New("invalid upstream socks5 bound atyp")
	}
}

func extractTLSSNI(data []byte) string {
	if len(data) < 5 || data[0] != 0x16 || data[1] != 0x03 {
		return ""
	}
	recLen := int(data[3])<<8 | int(data[4])
	end := 5 + recLen
	if end > len(data) {
		end = len(data)
	}
	hs := data[5:end]
	// HandshakeType == ClientHello (1), 3-byte length, 2-byte version, 32-byte random
	if len(hs) < 4+2+32+1 || hs[0] != 0x01 {
		return ""
	}
	pos := 4 + 2 + 32
	sessLen := int(hs[pos])
	pos += 1 + sessLen
	if pos+2 > len(hs) {
		return ""
	}
	csLen := int(hs[pos])<<8 | int(hs[pos+1])
	pos += 2 + csLen
	if pos+1 > len(hs) {
		return ""
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return ""
	}
	extTotal := int(hs[pos])<<8 | int(hs[pos+1])
	pos += 2
	extEnd := pos + extTotal
	if extEnd > len(hs) {
		extEnd = len(hs)
	}
	for pos+4 <= extEnd {
		extType := int(hs[pos])<<8 | int(hs[pos+1])
		extLen := int(hs[pos+2])<<8 | int(hs[pos+3])
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 && extLen >= 2 {
			listLen := int(hs[pos])<<8 | int(hs[pos+1])
			p := pos + 2
			listEnd := p + listLen
			if listEnd > pos+extLen {
				listEnd = pos + extLen
			}
			for p+3 <= listEnd {
				nameType := hs[p]
				nameLen := int(hs[p+1])<<8 | int(hs[p+2])
				p += 3
				if p+nameLen > listEnd {
					break
				}
				if nameType == 0x00 && nameLen > 0 {
					return strings.ToLower(strings.TrimSpace(string(hs[p : p+nameLen])))
				}
				p += nameLen
			}
		}
		pos += extLen
	}
	return ""
}

func extractHTTPHost(data []byte) string {
	prefixes := []string{"GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH "}
	matched := false
	for _, p := range prefixes {
		if len(data) >= len(p) && string(data[:len(p)]) == p {
			matched = true
			break
		}
	}
	if !matched {
		return ""
	}
	idx := bytes.Index(data, []byte("\r\n\r\n"))
	hdrBlock := data
	if idx > 0 {
		hdrBlock = data[:idx]
	}
	for _, line := range strings.Split(string(hdrBlock), "\r\n") {
		if len(line) > 5 && strings.EqualFold(line[:5], "host:") {
			val := strings.TrimSpace(line[5:])
			if h, _, err := net.SplitHostPort(val); err == nil {
				val = h
			}
			return strings.ToLower(strings.Trim(val, "[]"))
		}
	}
	return ""
}

func isValidHostname(h string) bool {
	if len(h) == 0 || len(h) > 253 || net.ParseIP(h) != nil {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_') {
			return false
		}
	}
	return strings.Contains(h, ".")
}
