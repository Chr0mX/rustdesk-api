package utils

import (
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
)

const (
	HeaderForwardedFor = "X-Forwarded-For"
	HeaderCloudflareIP = "CF-Connecting-IP"
	headerRealIP       = "X-Real-IP"
)

type clientIPSettings struct {
	trusted []*net.IPNet
	header  string
}

// ClientIPResolver decides which address a request really came from. Forwarding
// headers are only believed when the connection itself comes from a trusted
// proxy. It can be reconfigured while requests are being served.
type ClientIPResolver struct {
	settings atomic.Pointer[clientIPSettings]
}

// ParseTrustedProxies accepts a comma-separated list of IP addresses and CIDRs.
func ParseTrustedProxies(list string) ([]*net.IPNet, error) {
	var nets []*net.IPNet
	for _, item := range strings.Split(list, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if !strings.Contains(item, "/") {
			ip := net.ParseIP(item)
			if ip == nil {
				return nil, fmt.Errorf("%q is not an IP address or CIDR", item)
			}
			if ip.To4() != nil {
				item += "/32"
			} else {
				item += "/128"
			}
		}
		_, ipNet, err := net.ParseCIDR(item)
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP address or CIDR", item)
		}
		if ones, _ := ipNet.Mask.Size(); ones == 0 {
			return nil, fmt.Errorf("%q would trust every address", item)
		}
		nets = append(nets, ipNet)
	}
	return nets, nil
}

// Configure replaces the settings. header is "", X-Forwarded-For or CF-Connecting-IP.
func (r *ClientIPResolver) Configure(trustProxy, header string) error {
	nets, err := ParseTrustedProxies(trustProxy)
	if err != nil {
		return err
	}
	switch {
	case header == "" || strings.EqualFold(header, HeaderForwardedFor):
		header = HeaderForwardedFor
	case strings.EqualFold(header, HeaderCloudflareIP):
		header = HeaderCloudflareIP
	default:
		return fmt.Errorf("unsupported client IP header %q", header)
	}
	r.settings.Store(&clientIPSettings{trusted: nets, header: header})
	return nil
}

func (s *clientIPSettings) isTrusted(ip net.IP) bool {
	if s == nil {
		return false
	}
	for _, n := range s.trusted {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// IsTrusted reports whether ip is one of the configured proxies.
func (r *ClientIPResolver) IsTrusted(ip string) bool {
	parsed := net.ParseIP(ip)
	return parsed != nil && r.settings.Load().isTrusted(parsed)
}

// Resolve returns the visitor address for a connection from peer.
func (r *ClientIPResolver) Resolve(peer string, h http.Header) string {
	s := r.settings.Load()
	peerIP := net.ParseIP(peer)
	if peerIP == nil || !s.isTrusted(peerIP) {
		return peer
	}
	if s.header == HeaderCloudflareIP {
		if ip := net.ParseIP(strings.TrimSpace(h.Get(HeaderCloudflareIP))); ip != nil {
			return ip.String()
		}
	}
	// Right to left: the first address that is not one of our proxies. Anything
	// further left was supplied by the visitor and cannot be believed.
	items := strings.Split(strings.Join(h.Values(HeaderForwardedFor), ","), ",")
	for i := len(items) - 1; i >= 0; i-- {
		ip := net.ParseIP(strings.TrimSpace(items[i]))
		if ip == nil {
			break
		}
		if i == 0 || !s.isTrusted(ip) {
			return ip.String()
		}
	}
	if ip := net.ParseIP(strings.TrimSpace(h.Get(headerRealIP))); ip != nil {
		return ip.String()
	}
	return peer
}
