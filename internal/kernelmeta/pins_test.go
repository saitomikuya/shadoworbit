package kernelmeta

import (
	"strings"
	"testing"
)

func TestPinnedSourcesAndManualDigest(t *testing.T) {
	if len(pins) < 7 {
		t.Fatal("missing source or architecture pins")
	}
	for raw, pin := range pins {
		if VerifySource(raw, pin) != nil || VerifySource(raw, strings.Repeat("0", 64)) == nil {
			t.Fatal("pin not enforced")
		}
	}
	for _, raw := range []string{"http://example.test", "https://name@example.test/file", "ftp://example.test", "https://example.test#fragment"} {
		if ValidURL(raw) {
			t.Fatalf("accepted %s", raw)
		}
	}
	if VerifySource("https://example.test/custom", "") == nil {
		t.Fatal("missing custom digest")
	}
}
