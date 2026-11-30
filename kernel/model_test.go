package kernel

import "testing"

func mustAtom(t *testing.T, w *World, name string) int {
	t.Helper()
	a := w.Atom(name)
	if a < 0 {
		t.Fatalf("unknown atom %q", name)
	}
	return a
}

func TestStepNewRespectsFourSlotLimit(t *testing.T) {
	w := NewWorld([]string{"a", "b", "c", "d", "e"}, true)
	s := EmptyState
	for _, name := range []string{"a", "b", "c", "d"} {
		var o Out
		s, o = w.Step(New, s, Op{OpNew, mustAtom(t, w, name)})
		if o.Vis[0] != ChAccept {
			t.Fatalf("new(%s) refused; want accept", name)
		}
	}
	// Fifth distinct handle must be refused: only four slots.
	_, o := w.Step(New, s, Op{OpNew, mustAtom(t, w, "e")})
	if o.Vis[0] != ChDeny {
		t.Fatalf("fifth new should be denied; got %v", o.Vis[0])
	}
}

func TestReuseIsTheOnlyVersionDifference(t *testing.T) {
	w := NewWorld([]string{"a"}, true)
	a := mustAtom(t, w, "a")

	oldS, _ := w.Step(Old, EmptyState, Op{OpNew, a})
	newS, _ := w.Step(New, EmptyState, Op{OpNew, a})
	oldS, _ = w.Step(Old, oldS, Op{OpRevoke, a})
	newS, _ = w.Step(New, newS, Op{OpRevoke, a})

	oldAfter, oldOut := w.Step(Old, oldS, Op{OpReuse, a})
	newAfter, newOut := w.Step(New, newS, Op{OpReuse, a})
	if oldOut.Vis[0] != ChDeny {
		t.Fatalf("old kernel accepted reuse; want deny")
	}
	if newOut.Vis[0] != ChAccept {
		t.Fatalf("new kernel refused reuse; want accept")
	}
	if oldAfter.Slots[0].Dead != true {
		t.Fatalf("old kernel revived a retained handle; want still dead")
	}
	if newAfter.Slots[0].Dead != false {
		t.Fatalf("new kernel did not revive the retained handle")
	}
}

func TestRetentionExpiresAtSharedLimit(t *testing.T) {
	w := NewWorld([]string{"a"}, true)
	a := mustAtom(t, w, "a")
	s := EmptyState
	s, _ = w.Step(New, s, Op{OpNew, a})
	s, _ = w.Step(New, s, Op{OpRevoke, a})
	// Each non-mutating step ages the dead slot by one. Retention limit is 3,
	// so after 3 observes the slot survives, and after the 4th it is dropped.
	for i := 1; i <= DefaultRetainLimit; i++ {
		s, _ = w.Step(New, s, Op{OpObserve, a})
		if s.Slots[0].Atom != a {
			t.Fatalf("slot dropped after only %d steps; retention is %d", i, DefaultRetainLimit)
		}
	}
	s, o := w.Step(New, s, Op{OpObserve, a})
	if s.Slots[0].Atom != 0 {
		t.Fatalf("slot not force-dropped after retention period")
	}
	found := false
	for i := 0; i < int(o.NH); i++ {
		if o.Hid[i] == HForceDrop {
			found = true
		}
	}
	if !found {
		t.Fatalf("force-drop hidden action not reported")
	}
}

func TestCanonMergesRenamingsButNotLiveness(t *testing.T) {
	// {slot0 a live, slot1 b dead} and {slot0 b live, slot1 a dead}: same
	// per-slot liveness with atoms renamed, so they must merge.
	a, b := 1, 2
	x := State{Slots: [SlotCount]Slot{{Atom: a}, {Atom: b, Dead: true}}}
	y := State{Slots: [SlotCount]Slot{{Atom: b}, {Atom: a, Dead: true}}}
	if CanonKeyOf(x) != CanonKeyOf(y) {
		t.Fatalf("renaming-equivalent states were not merged")
	}
	// Same atoms, but which slot is live vs dead differs: must not merge.
	z := State{Slots: [SlotCount]Slot{{Atom: a, Dead: true}, {Atom: b}}}
	if CanonKeyOf(x) == CanonKeyOf(z) {
		t.Fatalf("live/dead layout collapsed by canonicalization")
	}
	// Pure renaming in the same slot layout: {a,b} vs {b,a} is a renaming.
	p := State{Slots: [SlotCount]Slot{{Atom: a}, {Atom: b}}}
	q := State{Slots: [SlotCount]Slot{{Atom: b}, {Atom: a}}}
	if CanonKeyOf(p) != CanonKeyOf(q) {
		t.Fatalf("equivalent renaming not merged")
	}
	// A revoked handle and a live handle must never merge.
	live := State{Slots: [SlotCount]Slot{{Atom: a}}}
	dead := State{Slots: [SlotCount]Slot{{Atom: a, Dead: true}}}
	if CanonKeyOf(live) == CanonKeyOf(dead) {
		t.Fatalf("revoked and active handle merged")
	}
}

func TestJointCanonAssignsOneLabelPerSharedAtom(t *testing.T) {
	a := State{Slots: [SlotCount]Slot{{Atom: 1}}}
	b := State{Slots: [SlotCount]Slot{{Atom: 1, Dead: true}}}
	k, r := JointCanon(a, b)
	if k.Old[0].Lab != 1 || k.New[0].Lab != 1 {
		t.Fatalf("shared atom got different labels: old=%d new=%d", k.Old[0].Lab, k.New[0].Lab)
	}
	if r.AtomOf(1) != 1 {
		t.Fatalf("renaming lost the shared atom: %v", r.LabToAtom)
	}
}
