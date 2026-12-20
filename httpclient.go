package uapki

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"syscall"
	"time"
)

// HTTPOptions configure NewHTTPClient.
type HTTPOptions struct {
	// Timeout of one request. Zero means 20 seconds.
	Timeout time.Duration
	// AllowPrivate lets requests reach loopback, private, link-local and
	// other non-public addresses. Off by default: the URLs UAPKI calls come
	// from certificates inside signatures, which anyone can make, so a
	// crafted signature must not make the server call its own network.
	AllowPrivate bool
}

// ErrAddressNotAllowed is returned for a connection to a refused address.
var ErrAddressNotAllowed = errors.New("uapki: address not allowed")

// NewHTTPClient returns the client an Engine uses by default: http and https
// only, no redirects to other schemes, a timeout, and (unless AllowPrivate)
// only public addresses, checked on the resolved IP at connect time.
func NewHTTPClient(o HTTPOptions) *http.Client {
	if o.Timeout == 0 {
		o.Timeout = 20 * time.Second
	}
	d := &net.Dialer{Timeout: 10 * time.Second}
	if !o.AllowPrivate {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || !publicAddr(ap.Addr()) {
				return ErrAddressNotAllowed
			}

			return nil
		}
	}
	tr, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		tr = &http.Transport{}
	}
	tr = tr.Clone()
	tr.DialContext = d.DialContext
	if !o.AllowPrivate {
		tr.Proxy = nil // a proxy would hide the real target from the check
	}

	return &http.Client{
		Timeout:   o.Timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("uapki: too many redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return errors.New("uapki: redirect to another scheme")
			}

			return nil
		},
	}
}

func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() || a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(a) {
			return false
		}
	}

	return true
}

var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"), // NAT64 can reach IPv4 private ranges
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2001::/32"), // Teredo: the IPv4 address is inside
	netip.MustParsePrefix("2002::/16"), // 6to4: so is this one, private ranges included
	netip.MustParsePrefix("2001:db8::/32"),
}
