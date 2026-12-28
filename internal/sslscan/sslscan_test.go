package sslscan

import (
	"testing"

	"sweep/internal/finding"
)

// sslscan 2.x output (trimmed): <ssltest> with <protocol> elements.
const xml2x = `<?xml version="1.0" encoding="UTF-8"?>
<document title="SSLScan Results" version="2.2.2" web="http://github.com/rbsec/sslscan">
 <ssltest host="app.example.com" sniname="app.example.com" port="443">
  <protocol type="ssl" version="2" enabled="0" />
  <protocol type="ssl" version="3" enabled="0" />
  <protocol type="tls" version="1.0" enabled="1" />
  <protocol type="tls" version="1.1" enabled="1" />
  <protocol type="tls" version="1.2" enabled="1" />
  <protocol type="tls" version="1.3" enabled="1" />
  <heartbleed sslversion="TLSv1.3" vulnerable="0" />
  <heartbleed sslversion="TLSv1.2" vulnerable="0" />
  <cipher status="preferred" sslversion="TLSv1.3" bits="128" cipher="TLS_AES_128_GCM_SHA256" id="0x1301" strength="strong" />
  <cipher status="accepted" sslversion="TLSv1.3" bits="256" cipher="TLS_AES_256_GCM_SHA384" id="0x1302" strength="strong" />
  <cipher status="accepted" sslversion="TLSv1.0" bits="256" cipher="TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA" id="0xC014" strength="medium" />
 </ssltest>
</document>`

// Older schema: <sslscan> with <sslversion> elements.
const xmlLegacy = `<document>
 <sslscan>
  <sslversion type="SSLv3" enabled="true" />
  <sslversion type="TLSv1.2" enabled="true" />
  <heartbleed vulnerable="true" />
  <cipher status="accepted" sslversion="SSLv3" cipher="RC4-SHA" />
 </sslscan>
</document>`

func ids(fs []finding.Finding) map[string]int {
	m := map[string]int{}
	for _, f := range fs {
		m[f.ID]++
	}
	return m
}

func TestParse2x(t *testing.T) {
	fs, err := parse([]byte(xml2x), "raw/x.xml", "ssl-p443", "run1", "acme", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	got := ids(fs)
	if got["legacy-protocol"] != 2 {
		t.Errorf("legacy-protocol findings = %d, want 2 (TLSv1.0, TLSv1.1): %+v", got["legacy-protocol"], fs)
	}
	if got["heartbleed"] != 0 {
		t.Errorf("unexpected heartbleed finding")
	}
	if got["accepted-ciphers"] != 1 {
		t.Errorf("accepted-ciphers findings = %d, want 1", got["accepted-ciphers"])
	}
	titles := map[string]bool{}
	for _, f := range fs {
		titles[f.Title] = true
		if f.Tool != "sslscan" || f.Scan != "ssl-p443" || f.RunID != "run1" || f.Customer != "acme" || f.Target != "127.0.0.1" || f.SourceFile != "raw/x.xml" {
			t.Errorf("metadata not set on %+v", f)
		}
	}
	for _, want := range []string{"TLSv1.0 enabled", "TLSv1.1 enabled", "2 accepted ciphers"} {
		if !titles[want] {
			t.Errorf("missing finding title %q in %v", want, titles)
		}
	}
}

func TestParseLegacySchema(t *testing.T) {
	fs, err := parse([]byte(xmlLegacy), "raw/x.xml", "ssl-p443", "run1", "acme", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	got := ids(fs)
	if got["legacy-protocol"] != 1 || got["heartbleed"] != 1 || got["accepted-ciphers"] != 1 {
		t.Errorf("unexpected findings: %v", got)
	}
}

func TestParseHeartbleed2x(t *testing.T) {
	x := `<document><ssltest><heartbleed sslversion="TLSv1.2" vulnerable="1" /></ssltest></document>`
	fs, err := parse([]byte(x), "x", "ssl-p443", "r", "c", "t")
	if err != nil {
		t.Fatal(err)
	}
	if ids(fs)["heartbleed"] != 1 {
		t.Errorf("heartbleed not detected: %+v", fs)
	}
}

func TestParseInvalidXML(t *testing.T) {
	if _, err := parse([]byte("not xml"), "x", "s", "r", "c", "t"); err == nil {
		t.Error("expected an error for invalid XML")
	}
}
