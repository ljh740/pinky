package policy

import "testing"

func TestTrustedADBHost(t *testing.T) {
	f, err := ParseFile([]byte("trusted_adb_hosts:\n  - 10.0.0.29\n  - \" myt.local \"\n"))
	if err != nil {
		t.Fatalf("ParseFile: %v", err)
	}
	e := New(f, nil)
	for _, want := range []string{"10.0.0.29", "10.0.0.29:5001", "MYT.LOCAL", "myt.local:5555"} {
		if !e.TrustedADBHost(want) {
			t.Errorf("TrustedADBHost(%q) = false, want true", want)
		}
	}
	for _, reject := range []string{"", "10.0.0.30", "10.0.0.290", "other.local"} {
		if e.TrustedADBHost(reject) {
			t.Errorf("TrustedADBHost(%q) = true, want false", reject)
		}
	}
}
