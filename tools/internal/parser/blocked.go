package parser

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/creachadair/taskgroup"
	"github.com/publicsuffix/list/tools/internal/domain"
	"golang.org/x/net/dns/dnsmessage"
)

// dnsResolver is a public DNS-over-HTTPS resolver.
type dnsResolver struct {
	Name string
	URL  string
}

// unfilteredResolvers don't block any domains.
var unfilteredResolvers = []dnsResolver{
	{"Cloudflare", "https://cloudflare-dns.com/dns-query"},
	{"Google", "https://dns.google/dns-query"},
}

// securityResolvers block domains that they consider malicious, but not
// other categories such as ads.
//
// Resolvers must also block NS and SOA queries to be useful here. Cisco
// OpenDNS, for example, only blocks queries for addresses.
var securityResolvers = []dnsResolver{
	{"Quad9", "https://dns.quad9.net/dns-query"},
	{"ControlD", "https://freedns.controld.com/p1"},
	{"Cloudflare", "https://security.cloudflare-dns.com/dns-query"},
	{"CleanBrowsing", "https://doh.cleanbrowsing.org/doh/security-filter/"},
	{"CIRA Canadian Shield", "https://protected.canadianshield.cira.ca/dns-query"},
	{"DNS4EU", "https://protective.joindns4.eu/dns-query"},
	{"SWITCH", "https://dns.switch.ch/dns-query"},
	{"CERT-EE", "https://dns.cert.ee/dns-query"},
}

// controlDomain is a domain that no resolver blocks.
const controlDomain = "example.com"

// BlockedDomain is a registrable domain that is blocked by at least one
// security DNS resolver.
type BlockedDomain struct {
	Domain    domain.Name
	Resolvers []string // names of the resolvers that block Domain
}

func (b BlockedDomain) String() string {
	return fmt.Sprintf("domain %s is blocked by security DNS resolvers: %s", b.Domain, strings.Join(b.Resolvers, ", "))
}

// FindBlockedDomains returns the registrable domains of all
// organizations changed in the PRIVATE section that are blocked by
// security DNS resolvers. Any change, including to comments, causes all
// domains of the organization to be checked.
//
// Resolvers can block harmless domains, so a result is a reason for a
// human to take a look, not an error. The check is opportunistic:
// domains that don't resolve and resolvers that fail are skipped.
func FindBlockedDomains(ctx context.Context, l *List) []BlockedDomain {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return findBlockedDomains(ctx, changedRegistrableDomains(l), queryDNS)
}

// dnsQueryFunc reports whether resolver returns a record of type typ
// for name. It returns an error if the resolver gives no usable answer.
type dnsQueryFunc func(ctx context.Context, resolver dnsResolver, name string, typ dnsmessage.Type) (bool, error)

func findBlockedDomains(ctx context.Context, doms []domain.Name, query dnsQueryFunc) []BlockedDomain {
	// Every resolver gets at most this many queries at a time.
	const concurrentDomains = 4

	blockedBy := make([][]string, len(doms))
	group, start := taskgroup.New(nil).Limit(concurrentDomains)
	for i, dom := range doms {
		start.Run(func() {
			blockedBy[i] = blockingResolvers(ctx, dom.ASCIIString(), query)
		})
	}
	group.Wait()

	var ret []BlockedDomain
	for i, resolvers := range blockedBy {
		if len(resolvers) > 0 {
			ret = append(ret, BlockedDomain{doms[i], resolvers})
		}
	}
	return ret
}

// blockingResolvers returns the names of the securityResolvers that
// block name.
func blockingResolvers(ctx context.Context, name string, query dnsQueryFunc) []string {
	typ, ok := resolvableType(ctx, name, query)
	if !ok {
		log.Printf("Skipping security DNS resolvers for %s: couldn't resolve domain", name)
		return nil
	}

	log.Printf("Checking security DNS resolvers for %s", name)
	blocked := make([]bool, len(securityResolvers))
	group := taskgroup.New(nil)
	for i, resolver := range securityResolvers {
		group.Run(func() {
			var err error
			blocked[i], err = isBlocked(ctx, resolver, name, typ, query)
			if err != nil {
				log.Printf("Skipping %s for %s: %v", resolver.Name, name, err)
			}
		})
	}
	group.Wait()

	var ret []string
	for i, resolver := range securityResolvers {
		if blocked[i] {
			ret = append(ret, resolver.Name)
		}
	}
	return ret
}

// resolvableType returns a record type that name has according to the
// unfilteredResolvers: NS, or SOA for domains that lack NS records. ok
// is false if name has neither.
func resolvableType(ctx context.Context, name string, query dnsQueryFunc) (typ dnsmessage.Type, ok bool) {
	const attempts = 3
	for range attempts {
		for _, typ := range []dnsmessage.Type{dnsmessage.TypeNS, dnsmessage.TypeSOA} {
			for _, resolver := range unfilteredResolvers {
				if found, err := query(ctx, resolver, name, typ); err == nil && found {
					return typ, true
				}
			}
		}
	}
	return 0, false
}

// isBlocked reports whether resolver blocks name, which is known to
// have a record of type typ.
func isBlocked(ctx context.Context, resolver dnsResolver, name string, typ dnsmessage.Type, query dnsQueryFunc) (bool, error) {
	// Ask twice, to rule out a temporary failure.
	for range 2 {
		if found, err := query(ctx, resolver, name, typ); err != nil || found {
			return false, err
		}
	}
	// The resolver may refuse to answer us at all.
	found, err := query(ctx, resolver, controlDomain, dnsmessage.TypeNS)
	if err == nil && !found {
		err = errors.New("resolver doesn't resolve " + controlDomain)
	}
	return err == nil, err
}

// queryDNS is a dnsQueryFunc that uses DNS over HTTPS (RFC 8484).
func queryDNS(ctx context.Context, resolver dnsResolver, name string, typ dnsmessage.Type) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	qname, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return false, err
	}
	msg := dnsmessage.Message{
		Header:    dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: qname, Type: typ, Class: dnsmessage.ClassINET}},
	}
	body, err := msg.Pack()
	if err != nil {
		return false, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, resolver.URL, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("unexpected HTTP status %s", resp.Status)
	}
	const maxDNSMessageSize = 65535
	body, err = io.ReadAll(io.LimitReader(resp.Body, maxDNSMessageSize))
	if err != nil {
		return false, err
	}
	return parseDNSResponse(body)
}

// parseDNSResponse reports whether a response to an NS or SOA query
// contains such a record. It returns an error for responses that say
// nothing about the queried domain, such as a server failure.
//
// Resolvers block domains in different ways: with an NXDOMAIN or
// REFUSED status, no records, a CNAME record to a landing page, or an
// NS record that contains an IP address. None of these count as a
// record.
func parseDNSResponse(body []byte) (bool, error) {
	var msg dnsmessage.Message
	if err := msg.Unpack(body); err != nil {
		return false, err
	}
	switch msg.RCode {
	case dnsmessage.RCodeSuccess, dnsmessage.RCodeNameError, dnsmessage.RCodeRefused:
	default:
		return false, fmt.Errorf("unexpected DNS status %v", msg.RCode)
	}
	return slices.ContainsFunc(msg.Answers, func(answer dnsmessage.Resource) bool {
		switch record := answer.Body.(type) {
		case *dnsmessage.NSResource:
			_, err := netip.ParseAddr(strings.TrimSuffix(record.NS.String(), "."))
			return err != nil
		case *dnsmessage.SOAResource:
			return true
		}
		return false
	}), nil
}
