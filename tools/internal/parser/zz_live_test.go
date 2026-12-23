package parser

import (
	"context"
	"testing"

	"github.com/publicsuffix/list/tools/internal/domain"
)

func TestLive(t *testing.T) {
	var doms []domain.Name
	for _, name := range []string{
		"copium.org",
		"cpc188.day",
		"satinmaple4.com",
		"postelnini.mk",
		"rajr-sroc.pt",
		"swiftonyx16.com",
		"bridge73.com",
		"schubert-kamphausen.de",
		"nextpower-official.com",
		"oblg461388.pro",
		"stepupnetworks.com",
		"intelli-sys.co.zw",
		"wnetria.shop",
		"zektforcoify.site",
		"xenotra.site",
		"vredovantex-si.net",
		"yourminecraft.com",
		"zamanexvoltara-platform.com",
		"zahab-ai.com",
		"wildharborunion.info",
		"vugurafesoru.com",
		"wuzameda.net",
		"yatirozix.net",
		"zentorkraft-ai.org",
		"example.com",
		"github.io",
		"keenetic.io",
		"nx-zz93kd81.com",
	} {
		doms = append(doms, mustParseDomain(name))
	}
	count := map[string]int{}
	blocked := findBlockedDomains(context.Background(), doms, queryDNS)
	for _, b := range blocked {
		t.Log(b)
		for _, r := range b.Resolvers {
			count[r]++
		}
	}
	t.Logf("SUMMARY %d of %d blocked: %v", len(blocked), len(doms), count)
}
