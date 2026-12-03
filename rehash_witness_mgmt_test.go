package main

// The witness counts the interfaces the way the panel asks them (QA F2): the count and the answers of mgmtGetSessionList come from
// the same map, here proven against real management connections.

import "testing"

func TestWitnessF2_TheCountIsWhatThePanelAsks(t *testing.T) {
	a, b, c := startFakeMgmt(t), startFakeMgmt(t), startFakeMgmt(t)
	cases := map[string][]string{
		"one value":                 {"main=" + a.addr},
		"two values, one alias":     {"main=" + a.addr, "main=" + b.addr},
		"two aliases":               {"main=" + a.addr, "second=" + b.addr},
		"three values, two aliases": {"main=" + a.addr, "second=" + b.addr, "main=" + c.addr},
	}
	for name, values := range cases {
		t.Run(name, func(t *testing.T) {
			setFlag(t, mgmtAddress, values)
			admin := &OvpnAdmin{mgmtInterfaces: mgmtInterfacesFromFlag(*mgmtAddress)}
			list := admin.mgmtGetSessionList()
			w := newRehashWitness()
			if got, want := w.mgmtCount(), len(list.answers); got != want {
				t.Fatalf("the witness expects %d answers, the panel gives %d", got, want)
			}
			for _, ans := range list.answers {
				if !ans.complete {
					t.Fatalf("the fake interface did not answer completely: %+v", ans)
				}
			}
		})
	}
	if got := mgmtInterfacesFromFlag([]string{"main=" + a.addr, "main=" + b.addr})["main"]; got != b.addr {
		t.Fatalf("the last value of an alias no longer wins: %q", got)
	}
}
