package secrets

import (
	"fmt"
	"hash/crc32"
	"math/big"
	"strings"
	"testing"
)

// token builds a ShawSec token at run time; its checksum is worked out another way than shawsecToken's (math/big's
// base 62, whose letters come in the other order).
func token(prefix string, seed int) string {
	body := strings.Repeat(fmt.Sprintf("Q%dzR", seed), 10)[:40]
	sum := new(big.Int).SetUint64(uint64(crc32.ChecksumIEEE([]byte(prefix + body)))).Text(62)
	sum = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z':
			return r - 'a' + 'A'
		case r >= 'A' && r <= 'Z':
			return r - 'A' + 'a'
		}
		return r
	}, sum)
	return prefix + body + strings.Repeat("0", 6-len(sum)) + sum
}

func TestShawSecToken(t *testing.T) {
	found := func(line string) string {
		for _, h := range lineSecrets(line, "", true) {
			if h.rule == "shawsec-token" {
				return h.value
			}
		}
		return ""
	}
	for i, prefix := range []string{"shs_", "shsd_", "shsk_"} {
		tok := token(prefix, i)
		if found("token: "+tok) != tok || found(`"`+tok+`",`) != tok {
			t.Errorf("%s token not found", prefix)
		}
		bad := tok[:len(tok)-1] + map[bool]string{true: "1", false: "0"}[tok[len(tok)-1] == '0']
		if found("token: "+bad) != "" {
			t.Errorf("%s token with a wrong checksum is found", prefix)
		}
		if found("x"+tok) != "" || found(tok+"x") != "" {
			t.Errorf("%s token inside a longer word is found", prefix)
		}
		if strings.Contains(string(Redact([]byte("SHAWSEC_TOKEN: "+tok))), tok) {
			t.Errorf("%s token is not redacted", prefix)
		}
	}
	legacy := "shs_" + strings.Repeat("Ab3-", 10) + "x_Z"
	if found("SHAWSEC_TOKEN="+legacy) != legacy {
		t.Error("a token made before checksums is not found")
	}
}
