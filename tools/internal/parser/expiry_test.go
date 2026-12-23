package parser

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/publicsuffix/list/tools/internal/domain"
)

const expiryTestPSL = `// ===BEGIN ICANN DOMAINS===

// com : https://example.com
com

// uk : https://example.com
uk
co.uk

// ===END ICANN DOMAINS===
// ===BEGIN PRIVATE DOMAINS===

// Changed : https://example.com
// Submitted by Someone <old@example.com>
bar.co.uk
full.bar.co.uk
*.a.foo.com
short.de

// Other : https://example.com
// Submitted by Someone <other@example.com>
other.com

// Amazon : https://www.amazon.com/
// Submitted by Someone <amazon@example.com>

// Amazon One
// Submitted by Someone <one@example.com>
one.com

// Amazon Two
// Submitted by Someone <two@example.com>
two.com

// concludes Amazon

// ===END PRIVATE DOMAINS===
`

func TestChangedRegistrableDomains(t *testing.T) {
	// Suffixes come before wildcards.
	all := []string{"bar.co.uk", "short.de", "foo.com"}
	tests := []struct {
		name     string
		old, new string
		want     []string
	}{
		{"unchanged", "", "", nil},
		{"add_suffix", "short.de\n", "short.de\nc.new.com\n", []string{"bar.co.uk", "short.de", "new.com", "foo.com"}},
		{"remove_suffix", "full.bar.co.uk\n", "", all},
		{"contact", "old@example.com", "new@example.com", all},
		{"organization_name", "// Changed :", "// Renamed :", all},
		{"remove_comment", "// Submitted by Someone <old@example.com>\n", "", all},
		{"amazon_group", "Amazon One", "Amazon 1", []string{"one.com", "two.com"}},
		{"icann_section", "co.uk\n\n", "co.uk\norg.uk\n\n", nil},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before, _ := Parse([]byte(expiryTestPSL))
			after, _ := Parse([]byte(strings.Replace(expiryTestPSL, tc.old, tc.new, 1)))
			after.SetBaseVersion(before, true)

			var got []string
			for _, dom := range changedRegistrableDomains(after) {
				got = append(got, dom.String())
			}
			checkDiff(t, "changedRegistrableDomains", got, tc.want)
		})
	}
}

func TestValidateDomainExpiry(t *testing.T) {
	now := time.Date(2026, 12, 23, 15, 0, 0, 0, time.UTC)
	const soon = "domain foo.com expires on 2028-12-22, but must have at least two years of registration remaining"

	tests := []struct {
		name          string
		expiry        map[string]string
		want          []string
		wantConfirmed bool
	}{
		{"exactly_two_years", map[string]string{"bar.co.uk": "2028-12-23", "foo.com": "2030-01-01", "other.com": "2030-01-01", "one.com": "2030-01-01", "two.com": "2030-01-01"}, nil, true},
		{"too_soon", map[string]string{"bar.co.uk": "2028-12-23", "foo.com": "2028-12-22", "other.com": "2030-01-01", "one.com": "2030-01-01", "two.com": "2030-01-01"}, []string{soon}, false},
		{"unknown", map[string]string{"bar.co.uk": "2028-12-23", "other.com": "2030-01-01", "one.com": "2030-01-01", "two.com": "2030-01-01"}, nil, false},
		{"too_soon_and_unknown", map[string]string{"foo.com": "2028-12-22"}, []string{soon}, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Without a base version, everything counts as changed.
			psl, _ := Parse([]byte(expiryTestPSL))
			errs, confirmed := validateDomainExpiry(psl, now, func(dom domain.Name) (time.Time, error) {
				if exemptFromExpiry(dom) {
					t.Errorf("fetched expiration date of exempt domain %s", dom)
				}
				if date, ok := tc.expiry[dom.String()]; ok {
					return time.Parse(time.DateOnly, date)
				}
				return time.Time{}, errors.New("unavailable")
			})

			var got []string
			for _, err := range errs {
				got = append(got, err.Error())
			}
			checkDiff(t, "validateDomainExpiry errors", got, tc.want)
			if confirmed != tc.wantConfirmed {
				t.Errorf("confirmed = %v, want %v", confirmed, tc.wantConfirmed)
			}
		})
	}
}

func TestShortTermTLDs(t *testing.T) {
	for tld := range shortTermTLDs {
		dom, err := domain.Parse("example." + tld)
		if err != nil {
			t.Errorf("invalid TLD %q: %v", tld, err)
		} else if !exemptFromExpiry(dom) {
			t.Errorf("TLD %q is not in canonical form", tld)
		}
	}
}
