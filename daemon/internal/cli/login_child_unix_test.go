//go:build darwin || linux

package cli

import (
	"testing"

	"tsapprove/internal/setup"
)

func TestLoginChildDropsToUIAccount(t *testing.T) {
	p := setup.Plan{UIUID: 321, UIGID: 654, UIGroupGID: 789}
	attr := loginChildSysProcAttr(p)
	if attr.Credential == nil {
		t.Fatal("login helper must set child credentials")
	}
	if attr.Credential.Uid != p.UIUID || attr.Credential.Gid != p.UIGID {
		t.Fatalf("child credentials = uid %d gid %d, want uid %d gid %d", attr.Credential.Uid, attr.Credential.Gid, p.UIUID, p.UIGID)
	}
	if len(attr.Credential.Groups) != 2 || attr.Credential.Groups[0] != p.UIGID || attr.Credential.Groups[1] != p.UIGroupGID {
		t.Fatalf("child supplementary groups = %v, want UI primary group and socket group", attr.Credential.Groups)
	}
}
