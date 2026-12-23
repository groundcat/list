package parser

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/publicsuffix/list/tools/internal/domain"
	"golang.org/x/net/dns/dnsmessage"
)

func TestFindBlockedDomains(t *testing.T) {
	// answers of a resolver to successive queries. The last one repeats.
	// Queries without any answers find a record.
	type answers []string
	const found, none, failure = "found", "none", "failure"

	tests := []struct {
		name string
		// answers are keyed by "<resolver> <domain> <type>", where
		// the resolver is "unfiltered" for all unfilteredResolvers.
		answers map[string]answers
		want    []string
	}{
		{
			name: "not_blocked",
		},
		{
			name: "blocked",
			answers: map[string]answers{
				"Quad9 foo.com TypeNS":   {none},
				"CERT-EE foo.com TypeNS": {none},
			},
			want: []string{"domain foo.com is blocked by security DNS resolvers: Quad9, CERT-EE"},
		},
		{
			name: "multiple_domains",
			answers: map[string]answers{
				"Quad9 foo.com TypeNS":   {none},
				"CERT-EE bar.com TypeNS": {none},
			},
			want: []string{
				"domain foo.com is blocked by security DNS resolvers: Quad9",
				"domain bar.com is blocked by security DNS resolvers: CERT-EE",
			},
		},
		{
			name: "resolver_fails",
			answers: map[string]answers{
				"Quad9 foo.com TypeNS": {failure},
			},
		},
		{
			name: "block_not_confirmed",
			answers: map[string]answers{
				"Quad9 foo.com TypeNS": {none, found},
			},
		},
		{
			name: "resolver_refuses_everything",
			answers: map[string]answers{
				"Quad9 foo.com TypeNS":     {none},
				"Quad9 example.com TypeNS": {none},
			},
		},
		{
			name: "domain_does_not_resolve",
			answers: map[string]answers{
				"unfiltered foo.com TypeNS":  {none},
				"unfiltered foo.com TypeSOA": {none},
				"Quad9 foo.com TypeNS":       {none},
				"Quad9 foo.com TypeSOA":      {none},
			},
		},
		{
			name: "unfiltered_resolvers_recover",
			answers: map[string]answers{
				"unfiltered foo.com TypeNS":  {failure, failure, failure, found},
				"unfiltered foo.com TypeSOA": {failure},
				"Quad9 foo.com TypeNS":       {none},
			},
			want: []string{"domain foo.com is blocked by security DNS resolvers: Quad9"},
		},
		{
			name: "only_soa",
			answers: map[string]answers{
				"unfiltered foo.com TypeNS": {none},
				"Quad9 foo.com TypeSOA":     {none},
			},
			want: []string{"domain foo.com is blocked by security DNS resolvers: Quad9"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var mu sync.Mutex
			query := func(_ context.Context, resolver dnsResolver, name string, typ dnsmessage.Type) (bool, error) {
				mu.Lock()
				defer mu.Unlock()
				key := resolver.Name
				if slices.Contains(unfilteredResolvers, resolver) {
					key = "unfiltered"
				}
				key += " " + name + " " + typ.String()
				queue := tc.answers[key]
				if len(queue) == 0 {
					return true, nil
				}
				if len(queue) > 1 {
					tc.answers[key] = queue[1:]
				}
				if queue[0] == failure {
					return false, errors.New("unavailable")
				}
				return queue[0] == found, nil
			}

			doms := []domain.Name{mustParseDomain("foo.com"), mustParseDomain("bar.com")}
			var got []string
			for _, blocked := range findBlockedDomains(context.Background(), doms, query) {
				got = append(got, blocked.String())
			}
			checkDiff(t, "findBlockedDomains", got, tc.want)
		})
	}
}

func TestQueryDNS(t *testing.T) {
	name := dnsmessage.MustNewName("foo.com.")
	record := func(body dnsmessage.ResourceBody) []dnsmessage.Resource {
		return []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: name, Class: dnsmessage.ClassINET},
			Body:   body,
		}}
	}
	ns := record(&dnsmessage.NSResource{NS: dnsmessage.MustNewName("ns1.foo.com.")})
	soa := record(&dnsmessage.SOAResource{NS: name, MBox: name})

	tests := []struct {
		name       string
		httpStatus int
		response   dnsmessage.Message
		want       bool
		wantErr    bool
	}{
		{name: "ns", response: dnsmessage.Message{Answers: ns}, want: true},
		{name: "soa", response: dnsmessage.Message{Answers: soa}, want: true},
		{name: "no_records", response: dnsmessage.Message{}},
		{name: "soa_of_parent", response: dnsmessage.Message{Authorities: soa}},
		{name: "nxdomain", response: dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeNameError}}},
		{name: "refused", response: dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeRefused}}},
		{name: "landing_page", response: dnsmessage.Message{Answers: record(&dnsmessage.CNAMEResource{CNAME: name})}},
		{name: "ip_address_as_ns", response: dnsmessage.Message{Answers: record(&dnsmessage.NSResource{NS: dnsmessage.MustNewName("192.0.2.1.")})}},
		{name: "server_failure", response: dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeServerFailure}}, wantErr: true},
		{name: "rate_limited", httpStatus: http.StatusForbidden, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.httpStatus != 0 {
					w.WriteHeader(tc.httpStatus)
					return
				}
				body, err := tc.response.Pack()
				if err != nil {
					t.Error(err)
				}
				w.Write(body)
			}))
			defer server.Close()

			got, err := queryDNS(context.Background(), dnsResolver{"Test", server.URL}, "foo.com", dnsmessage.TypeNS)
			if got != tc.want || (err != nil) != tc.wantErr {
				t.Errorf("queryDNS() = %v, %v, want %v, error: %v", got, err, tc.want, tc.wantErr)
			}
		})
	}
}
