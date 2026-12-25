package events

import "testing"

func TestAttackIDs(t *testing.T) {
	for id, want := range map[string]bool{"T1190": true, "T1595.003": true, "t1190": false, "T119": false, "T1190.1": false, "": false, "xT1190": false} {
		if ValidAttackID(id) != want {
			t.Errorf("ValidAttackID(%q) != %v", id, want)
		}
	}
	for id := range attackNames {
		if !ValidAttackID(id) || AttackName(id) == "" {
			t.Errorf("bad entry %q", id)
		}
	}
	if AttackName("T9999") != "" {
		t.Error("unknown technique has no name")
	}
}
