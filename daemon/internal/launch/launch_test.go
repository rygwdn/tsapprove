package launch

import "testing"

func TestVerify(t *testing.T) {
	cases := []struct {
		name    string
		goos    string
		env     map[string]string
		ppid    int
		wantErr bool
	}{
		{"darwin launchd child passes", "darwin", nil, 1, false},
		{"darwin shell child refused", "darwin", nil, 501, true},
		{"linux systemd service (INVOCATION_ID) passes", "linux", map[string]string{"INVOCATION_ID": "abc"}, 4711, false},
		{"linux systemd child (ppid 1) passes", "linux", nil, 1, false},
		{"linux shell child refused", "linux", nil, 501, true},
		{"unsupported platform refused even with signatures", "plan9", map[string]string{"INVOCATION_ID": "abc"}, 1, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			getenv := func(k string) string { return tc.env[k] }
			err := Verify(tc.goos, getenv, tc.ppid)
			if (err != nil) != tc.wantErr {
				t.Fatalf("Verify(%s, ppid %d) err = %v, wantErr %v", tc.goos, tc.ppid, err, tc.wantErr)
			}
		})
	}
}

func TestVerifySelfFailsClosedOnUnsupportedPlatform(t *testing.T) {
	// Verify must reject every platform it has no signature for, including
	// through the live wrapper.
	old := SelfGOOS
	SelfGOOS = "windows"
	t.Cleanup(func() { SelfGOOS = old })
	if err := VerifySelf(); err == nil {
		t.Fatal("VerifySelf on an unsupported platform must fail closed")
	}
}
