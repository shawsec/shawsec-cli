package secrets

import (
	"hash/crc32"
	"strings"
)

// shawsecToken says whether a value is one of ShawSec's own tokens (an API key shs_, a CLI sign-in shsd_, a
// Kubernetes agent token shsk_): the prefix, 40 base62 characters and a checksum of 6, the CRC32 of everything before
// it in base62; or a token made before checksums (the prefix and 43 base64url characters). The same shape as the
// server's (shawsec-backend internal/tokenfmt), so text that only looks like a token is not reported.
func shawsecToken(v string) bool {
	const base62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	_, body, ok := strings.Cut(v, "_")
	if !ok {
		return false
	}
	switch len(body) {
	case 46:
		if strings.Trim(body, base62) != "" {
			return false
		}
		n := crc32.ChecksumIEEE([]byte(v[:len(v)-6]))
		sum := make([]byte, 6)
		for i := 5; i >= 0; i-- {
			sum[i] = base62[n%62]
			n /= 62
		}
		return string(sum) == v[len(v)-6:]
	case 43:
		return strings.Trim(body, base62+"-_") == ""
	}
	return false
}
