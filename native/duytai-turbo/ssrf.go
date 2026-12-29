// [VERIFIED-GOLDEN: part1-native-turbo-ssrf-redirect | 2026-12-06 | DO NOT MODIFY UNLESS TARGETED]
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	nat64Prefix  = netip.MustParsePrefix("64:ff9b::/96")
	nat64Local   = netip.MustParsePrefix("64:ff9b:1::/48")
	cgnatPrefix  = netip.MustParsePrefix("100.64.0.0/10")
	benchPrefix  = netip.MustParsePrefix("198.18.0.0/15")
	zeroPrefixV4 = netip.MustParsePrefix("0.0.0.0/8")
)

func isDisallowedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return true
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() || addr.IsUnspecified() || addr.IsInterfaceLocalMulticast() {
		return true
	}
	if addr.Is4() {
		if cgnatPrefix.Contains(addr) || benchPrefix.Contains(addr) || zeroPrefixV4.Contains(addr) {
			return true
		}
		b := addr.As4()
		if b[0] >= 240 {
			return true
		}
		return false
	}
	if nat64Prefix.Contains(addr) || nat64Local.Contains(addr) {
		b := addr.As16()
		embedded := net.IPv4(b[12], b[13], b[14], b[15])
		if isDisallowedIP(embedded) {
			return true
		}
	}
	return false
}

func isHostPublic(rawURL string) bool {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return false
	}
	host := strings.Trim(strings.ToLower(u.Hostname()), "[]")
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") {
		return false
	}
	if ip := net.ParseIP(host); ip != nil {
		return !isDisallowedIP(ip)
	}
	return true
}

func urlOrigin(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return scheme + "://" + host + ":" + port
	}
	return scheme + "://" + host
}

func stripSensitiveHeaders(dst http.Header, fromOrigin, targetURL string) {
	targetOrigin := urlOrigin(targetURL)
	if fromOrigin == "" || targetOrigin == "" || fromOrigin == targetOrigin {
		return
	}
	for k := range dst {
		low := strings.ToLower(k)
		switch low {
		case "cookie", "authorization", "proxy-authorization", "x-auth-token", "x-api-key":
			dst.Del(k)
		case "referer":
			if ref := dst.Get(k); ref != "" {
				ru, err1 := url.Parse(ref)
				tu, err2 := url.Parse(targetURL)
				if err1 != nil || err2 != nil || (strings.EqualFold(ru.Scheme, "https") && strings.EqualFold(tu.Scheme, "http")) {
					dst.Del(k)
				} else {
					dst.Set(k, ru.Scheme+"://"+ru.Host+"/")
				}
			}
		}
	}
}

type dnsCacheEntry struct {
	ips       []net.IP
	expiresAt time.Time
}

type safeDialer struct {
	enforceSafe  bool
	mu           sync.Mutex
	cache        map[string]dnsCacheEntry
	seenIPs      map[string]struct{}
	badUntil     map[string]time.Time
	ipLatencyMs  map[string]float64
	ipv6FailedAt time.Time
	dialSeq      atomic.Uint64
	baseDialer   *net.Dialer
}

func newSafeDialer(enforceSafe bool) *safeDialer {
	return &safeDialer{
		enforceSafe: enforceSafe,
		cache:       make(map[string]dnsCacheEntry),
		seenIPs:     make(map[string]struct{}),
		badUntil:    make(map[string]time.Time),
		ipLatencyMs: make(map[string]float64),
		baseDialer: &net.Dialer{
			Timeout:   12 * time.Second,
			KeepAlive: 20 * time.Second,
			DualStack: true,
		},
	}
}

func (d *safeDialer) avgLatencyMs() int64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.ipLatencyMs) == 0 {
		return 0
	}
	var sum float64
	for _, v := range d.ipLatencyMs {
		sum += v
	}
	return int64(sum / float64(len(d.ipLatencyMs)))
}

// dialSOCKS5 establishes an RFC 1928 SOCKS5 tunnel with bounded handshake deadline and cancellation safety.
func (d *safeDialer) dialSOCKS5(ctx context.Context, proxyURL *url.URL, network, addr string) (net.Conn, error) {
	if !strings.HasPrefix(network, "tcp") {
		return nil, fmt.Errorf("unsupported SOCKS5 network: %s", network)
	}
	proxyAddr := proxyURL.Host
	if proxyURL.Port() == "" {
		proxyAddr = net.JoinHostPort(proxyURL.Hostname(), "1080")
	}
	conn, err := d.baseDialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	// Bounded handshake deadline even when ctx has no deadline (#20)
	handshakeDeadline := time.Now().Add(12 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(handshakeDeadline) {
		handshakeDeadline = dl
	}
	_ = conn.SetDeadline(handshakeDeadline)
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer func() {
		stopCancel()
		_ = conn.SetDeadline(time.Time{})
	}()
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		_ = conn.Close()
		return nil, fmt.Errorf("invalid target port: %s", portStr)
	}

	hasAuth := proxyURL.User != nil && proxyURL.User.Username() != ""
	greeting := []byte{0x05, 0x01, 0x00}
	if hasAuth {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	}
	if _, err := conn.Write(greeting); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var choice [2]byte
	if _, err := io.ReadFull(conn, choice[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if choice[0] != 0x05 {
		_ = conn.Close()
		return nil, errors.New("invalid SOCKS5 greeting response")
	}
	if choice[1] == 0x02 {
		if !hasAuth {
			_ = conn.Close()
			return nil, errors.New("SOCKS5 proxy requires authentication")
		}
		user := proxyURL.User.Username()
		pass, _ := proxyURL.User.Password()
		if len(user) > 255 || len(pass) > 255 {
			_ = conn.Close()
			return nil, errors.New("SOCKS5 credentials exceed 255 bytes")
		}
		authReq := make([]byte, 0, 3+len(user)+len(pass))
		authReq = append(authReq, 0x01, byte(len(user)))
		authReq = append(authReq, user...)
		authReq = append(authReq, byte(len(pass)))
		authReq = append(authReq, pass...)
		if _, err := conn.Write(authReq); err != nil {
			_ = conn.Close()
			return nil, err
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil || authResp[1] != 0x00 {
			_ = conn.Close()
			return nil, errors.New("SOCKS5 authentication failed")
		}
	} else if choice[1] != 0x00 {
		_ = conn.Close()
		return nil, errors.New("SOCKS5 proxy rejected auth methods")
	}

	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			_ = conn.Close()
			return nil, errors.New("SOCKS5 hostname too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var pbuf [2]byte
	binary.BigEndian.PutUint16(pbuf[:], uint16(port))
	req = append(req, pbuf[:]...)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	var rep [4]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("SOCKS5 connect failed (code %d)", rep[1])
	}
	var skipLen int
	switch rep[3] {
	case 0x01:
		skipLen = 4 + 2
	case 0x04:
		skipLen = 16 + 2
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			_ = conn.Close()
			return nil, err
		}
		skipLen = int(l[0]) + 2
	default:
		_ = conn.Close()
		return nil, errors.New("invalid SOCKS5 bind address type")
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skipLen)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// dialHTTPConnectProxy establishes an HTTP/HTTPS CONNECT tunnel to targetAddr (supports IP-pinned targets).
func (d *safeDialer) dialHTTPConnectProxy(ctx context.Context, proxyURL *url.URL, targetAddr string) (net.Conn, error) {
	defaultPort := "80"
	if strings.EqualFold(proxyURL.Scheme, "https") {
		defaultPort = "443"
	}
	proxyAddr := proxyURL.Host
	if proxyURL.Port() == "" {
		proxyAddr = net.JoinHostPort(proxyURL.Hostname(), defaultPort)
	}
	rawConn, err := d.baseDialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	conn := rawConn
	handshakeDeadline := time.Now().Add(12 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(handshakeDeadline) {
		handshakeDeadline = dl
	}
	_ = conn.SetDeadline(handshakeDeadline)
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer func() {
		stopCancel()
		_ = conn.SetDeadline(time.Time{})
	}()

	if strings.EqualFold(proxyURL.Scheme, "https") {
		tlsConn := tls.Client(rawConn, &tls.Config{ServerName: proxyURL.Hostname(), MinVersion: tls.VersionTLS12})
		if err := tlsConn.Handshake(); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		conn = tlsConn
	}

	var b strings.Builder
	b.WriteString("CONNECT ")
	b.WriteString(targetAddr)
	b.WriteString(" HTTP/1.1\r\nHost: ")
	b.WriteString(targetAddr)
	b.WriteString("\r\nProxy-Connection: keep-alive\r\n")
	if proxyURL.User != nil {
		user := proxyURL.User.Username()
		pass, _ := proxyURL.User.Password()
		tok := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		b.WriteString("Proxy-Authorization: Basic ")
		b.WriteString(tok)
		b.WriteString("\r\n")
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(conn, b.String()); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_ = conn.Close()
		return nil, fmt.Errorf("HTTP proxy CONNECT failed: %s", resp.Status)
	}
	return conn, nil
}

// reportBadIP temporarily quarantines a stalling/failing CDN edge IP so subsequent dials route to healthy edges.
func (d *safeDialer) reportBadIP(ip string) {
	if ip == "" {
		return
	}
	d.mu.Lock()
	d.badUntil[ip] = time.Now().Add(15 * time.Second)
	d.mu.Unlock()
}

func (d *safeDialer) getRecordedIPs() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]string, 0, len(d.seenIPs))
	for ip := range d.seenIPs {
		out = append(out, ip)
	}
	return out
}

func (d *safeDialer) resolveVetted(ctx context.Context, host string) ([]net.IP, error) {
	cleanHost := strings.Trim(host, "[]")
	if ip := net.ParseIP(cleanHost); ip != nil {
		if d.enforceSafe && isDisallowedIP(ip) {
			return nil, fmt.Errorf("SSRF blocked private/local IP: %s", cleanHost)
		}
		return []net.IP{ip}, nil
	}

	d.mu.Lock()
	if ent, ok := d.cache[cleanHost]; ok && time.Now().Before(ent.expiresAt) && len(ent.ips) > 0 {
		ips := make([]net.IP, len(ent.ips))
		copy(ips, ent.ips)
		d.mu.Unlock()
		return ips, nil
	}
	d.mu.Unlock()

	resolveCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(resolveCtx, cleanHost)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no IP addresses for host %s", cleanHost)
	}

	// Interleave IPv6 and IPv4 vetted addresses for Happy Eyeballs dual-stack racing.
	var v4, v6 []net.IP
	for _, a := range addrs {
		if d.enforceSafe && isDisallowedIP(a.IP) {
			return nil, fmt.Errorf("SSRF blocked resolved IP %s for host %s", a.IP.String(), cleanHost)
		}
		if a.IP.To4() != nil {
			v4 = append(v4, a.IP)
		} else {
			v6 = append(v6, a.IP)
		}
	}
	var merged []net.IP
	maxLen := len(v4)
	if len(v6) > maxLen {
		maxLen = len(v6)
	}
	for i := 0; i < maxLen; i++ {
		if i < len(v4) {
			merged = append(merged, v4[i])
		}
		if i < len(v6) {
			merged = append(merged, v6[i])
		}
	}
	if len(merged) == 0 {
		return nil, fmt.Errorf("no permitted IP addresses for host %s", cleanHost)
	}

	d.mu.Lock()
	d.cache[cleanHost] = dnsCacheEntry{ips: merged, expiresAt: time.Now().Add(30 * time.Second)}
	d.mu.Unlock()
	return merged, nil
}

// DialContext resolves DNS once, vets every address against SSRF policy, and races up to 2 candidates
// (Happy Eyeballs IPv4/IPv6) by numeric IP so DNS rebinding is impossible.
func (d *safeDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := d.resolveVetted(ctx, host)
	if err != nil {
		return nil, err
	}

	dialOne := func(c context.Context, ip net.IP) (net.Conn, error) {
		target := net.JoinHostPort(ip.String(), port)
		t0 := time.Now()
		conn, err := d.baseDialer.DialContext(c, network, target)
		if err == nil {
			rttMs := float64(time.Since(t0).Microseconds()) / 1000.0
			if tc, ok := conn.(*net.TCPConn); ok {
				// CRITICAL: Do NOT call SetReadBuffer on Windows — setting SO_RCVBUF disables
				// Windows TCP Receive Window Auto-Tuning (up to 16MB RWIN) and caps single-stream speed by ~3x!
				_ = tc.SetNoDelay(true)
				_ = tc.SetKeepAlive(true)
				_ = tc.SetKeepAlivePeriod(15 * time.Second)
			}
			ipKey := ip.String()
			d.mu.Lock()
			if len(d.seenIPs) < 32 {
				d.seenIPs[ipKey] = struct{}{}
			}
			if prev, ok := d.ipLatencyMs[ipKey]; ok {
				d.ipLatencyMs[ipKey] = prev*0.7 + rttMs*0.3
			} else if len(d.ipLatencyMs) < 64 {
				d.ipLatencyMs[ipKey] = rttMs
			}
			d.mu.Unlock()
		} else if !errors.Is(err, context.Canceled) && c.Err() == nil {
			// Only quarantine real dial failures, never Happy Eyeballs race cancellations!
			d.mu.Lock()
			if ip.To4() == nil {
				d.ipv6FailedAt = time.Now()
			}
			d.badUntil[ip.String()] = time.Now().Add(15 * time.Second)
			d.mu.Unlock()
		}
		return conn, err
	}

	// Filter out unreachable IPv6 (60s cache) and temporarily quarantined failing edge IPs (15s cache).
	now := time.Now()
	d.mu.Lock()
	skipV6 := !d.ipv6FailedAt.IsZero() && now.Sub(d.ipv6FailedAt) < 60*time.Second
	var healthy []net.IP
	for _, ip := range ips {
		if skipV6 && ip.To4() == nil {
			continue
		}
		if until, bad := d.badUntil[ip.String()]; bad && now.Before(until) {
			continue
		}
		healthy = append(healthy, ip)
	}
	d.mu.Unlock()
	if len(healthy) > 0 {
		ips = healthy
	} else if skipV6 {
		var v4Only []net.IP
		for _, ip := range ips {
			if ip.To4() != nil {
				v4Only = append(v4Only, ip)
			}
		}
		if len(v4Only) > 0 {
			ips = v4Only
		}
	}

	// Single IP: dial directly.
	if len(ips) == 1 {
		return dialOne(ctx, ips[0])
	}

	// Multi-IP EWMA Edge Scoring + 15% Exploration: prefer fastest healthy CDN PoP while still probing alternate edges.
	seq := d.dialSeq.Add(1) - 1
	var primary net.IP
	if seq%7 == 0 {
		primary = ips[int(seq%uint64(len(ips)))]
	} else {
		d.mu.Lock()
		bestIdx := int(seq % uint64(len(ips)))
		bestLat := 1e18
		hasKnown := false
		for i, cand := range ips {
			if lat, ok := d.ipLatencyMs[cand.String()]; ok && lat < bestLat {
				bestLat = lat
				bestIdx = i
				hasKnown = true
			}
		}
		d.mu.Unlock()
		if hasKnown {
			primary = ips[bestIdx]
		} else {
			primary = ips[int(seq%uint64(len(ips)))]
		}
	}
	var fallback net.IP
	for _, cand := range ips {
		if cand.Equal(primary) {
			continue
		}
		if (cand.To4() == nil) != (primary.To4() == nil) {
			fallback = cand
			break
		}
	}
	if fallback == nil {
		for _, cand := range ips {
			if !cand.Equal(primary) {
				fallback = cand
				break
			}
		}
	}
	if fallback == nil {
		fallback = primary
	}

	type dialRes struct {
		conn net.Conn
		err  error
	}
	raceCtx, cancelRace := context.WithCancel(ctx)
	defer cancelRace()
	ch := make(chan dialRes, 2)

	go func() {
		c, e := dialOne(raceCtx, primary)
		ch <- dialRes{c, e}
	}()

	timer := time.NewTimer(150 * time.Millisecond)
	defer timer.Stop()
	var firstErr error
	startedFallback := false
	pending := 1

	for pending > 0 {
		select {
		case res := <-ch:
			pending--
			if res.err == nil && res.conn != nil {
				cancelRace()
				if pending > 0 {
					go func() {
						if extra := <-ch; extra.conn != nil {
							_ = extra.conn.Close()
						}
					}()
				}
				return res.conn, nil
			}
			if firstErr == nil {
				firstErr = res.err
			}
			if !startedFallback {
				startedFallback = true
				pending++
				go func() {
					c, e := dialOne(raceCtx, fallback)
					ch <- dialRes{c, e}
				}()
			}
		case <-timer.C:
			if !startedFallback {
				startedFallback = true
				pending++
				go func() {
					c, e := dialOne(raceCtx, fallback)
					ch <- dialRes{c, e}
				}()
			}
		case <-ctx.Done():
			cancelRace()
			return nil, ctx.Err()
		}
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return nil, errors.New("all vetted CDN dial attempts failed")
}

func makeRedirectChecker(initialOrigin string, origHeaders http.Header, enforceSafe bool) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("too many redirects (>10)")
		}
		scheme := strings.ToLower(req.URL.Scheme)
		if scheme != "http" && scheme != "https" {
			return fmt.Errorf("blocked redirect to non-http(s) scheme: %s", scheme)
		}
		if enforceSafe && !isHostPublic(req.URL.String()) {
			return fmt.Errorf("SSRF blocked redirect to private/local host: %s", req.URL.Hostname())
		}
		// Never leak Go's auto-generated Referer with signed query params across redirects.
		req.Header.Del("Referer")
		// Copy safe headers from original request and scrub sensitive ones if origin changed.
		nextOrigin := urlOrigin(req.URL.String())
		for k, vals := range origHeaders {
			low := strings.ToLower(k)
			if low == "host" || low == "range" || low == "if-range" || low == "accept-encoding" {
				continue
			}
			if initialOrigin != "" && nextOrigin != "" && initialOrigin != nextOrigin {
				if low == "cookie" || low == "authorization" || low == "proxy-authorization" || low == "x-auth-token" || low == "x-api-key" {
					continue
				}
				if low == "referer" {
					if len(vals) > 0 {
						if ru, err := url.Parse(vals[0]); err == nil {
							if !(strings.EqualFold(ru.Scheme, "https") && scheme == "http") {
								req.Header.Set("Referer", ru.Scheme+"://"+ru.Host+"/")
							}
						}
					}
					continue
				}
			}
			req.Header[k] = append([]string(nil), vals...)
		}
		stripSensitiveHeaders(req.Header, initialOrigin, req.URL.String())
		return nil
	}
}
// [/VERIFIED-GOLDEN]
