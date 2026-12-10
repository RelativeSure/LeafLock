package utils

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/gofiber/fiber/v2"
)

var privateIPBlocks []*net.IPNet

// TrustProxyHeaders is kept for compatibility: when true and no explicit
// trusted proxies are configured, private network ranges are trusted.
var TrustProxyHeaders atomic.Bool

// trustedProxies holds the networks whose X-Forwarded-For we believe.
var trustedProxies atomic.Value // []*net.IPNet

// clientIPHeader optionally names a single-IP header set by a trusted edge,
// e.g. "CF-Connecting-IP". Empty means only X-Forwarded-For is used.
var clientIPHeader atomic.Value // string

// ConfigureClientIP sets which peers may supply forwarded client addresses.
// cidrs may contain CIDRs or single IPs. If cidrs is empty and trustPrivate
// is true, private and loopback ranges are trusted.
func ConfigureClientIP(cidrs []string, trustPrivate bool, header string) error {
	var nets []*net.IPNet
	for _, raw := range cidrs {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if !strings.Contains(entry, "/") {
			if ip := net.ParseIP(entry); ip != nil {
				bits := 32
				if ip.To4() == nil {
					bits = 128
				}
				entry = entry + "/" + strconv.Itoa(bits)
			}
		}
		_, block, err := net.ParseCIDR(entry)
		if err != nil {
			return fmt.Errorf("invalid trusted proxy %q: %w", raw, err)
		}
		nets = append(nets, block)
	}
	if len(nets) == 0 && trustPrivate {
		nets = append(nets, privateIPBlocks...)
	}
	trustedProxies.Store(nets)
	clientIPHeader.Store(strings.TrimSpace(header))
	return nil
}

func isTrustedProxy(ip net.IP) bool {
	nets, _ := trustedProxies.Load().([]*net.IPNet)
	for _, block := range nets {
		if block.Contains(ip) {
			return true
		}
	}
	return false
}

func init() {
	blocks := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"127.0.0.0/8",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
	}
	for _, cidr := range blocks {
		if _, block, err := net.ParseCIDR(cidr); err == nil {
			privateIPBlocks = append(privateIPBlocks, block)
		}
	}
}

// ClientIP returns the address used for rate limiting, lockouts and audit.
//
// Forwarded headers are only believed when the TCP peer is a trusted proxy.
// X-Forwarded-For is then read right to left, skipping trusted hops, and the
// first untrusted address is returned. The leftmost entries are whatever the
// client sent and must never be trusted on their own.
func ClientIP(c *fiber.Ctx) string {
	peer := c.Context().RemoteIP()
	if !isTrustedProxy(peer) {
		return peer.String()
	}

	if header, _ := clientIPHeader.Load().(string); header != "" {
		if ip := net.ParseIP(strings.TrimSpace(c.Get(header))); ip != nil {
			return ip.String()
		}
	}

	// Several X-Forwarded-For headers are equivalent to one comma-joined list
	var hops []string
	for _, value := range c.Request().Header.PeekAll(fiber.HeaderXForwardedFor) {
		hops = append(hops, strings.Split(string(value), ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		ip := net.ParseIP(strings.TrimSpace(hops[i]))
		if ip == nil {
			break // malformed chain: stop and use the last trusted address
		}
		if !isTrustedProxy(ip) {
			return ip.String()
		}
		peer = ip
	}
	return peer.String()
}

// IsPublicIP returns true if the IP is a public IP address
func IsPublicIP(ip net.IP) bool {
	if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
		return false
	}
	for _, block := range privateIPBlocks {
		if block.Contains(ip) {
			return false
		}
	}
	return true
}
