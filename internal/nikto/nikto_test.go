package nikto

import "testing"

func TestParseObjectAndArray(t *testing.T) {
	obj := `{"host":"h","port":"80","vulnerabilities":[{"id":"999957","method":"GET","url":"/","msg":"missing X-Frame-Options\nmore"}]}`
	for name, in := range map[string]string{"object": obj, "array": "[" + obj + "]"} {
		fs, err := parse([]byte(in), "f.json", 80, "r", "c", "10.0.0.1")
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(fs) != 1 || fs[0].ID != "nikto-999957" || fs[0].Scan != "web-p80" || fs[0].Title != "missing X-Frame-Options" {
			t.Fatalf("%s: unexpected findings %+v", name, fs)
		}
	}
}

func TestParseInvalid(t *testing.T) {
	if _, err := parse([]byte("not json"), "f.json", 80, "r", "c", "t"); err == nil {
		t.Fatal("want error for invalid json")
	}
}
