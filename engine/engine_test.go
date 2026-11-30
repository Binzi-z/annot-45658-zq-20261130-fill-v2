package engine

import (
	"testing"

	"example.com/defensive/task45658/kernel"
)

func TestShortestWitnessIsNewRevokeReuse(t *testing.T) {
	w := kernel.NewWorld([]string{"a", "b"}, true)
	wit := FindShortestBFS(w, 6, kernel.Full)
	if wit == nil {
		t.Fatal("expected a witness")
	}
	if len(wit.Ops) != 3 {
		t.Fatalf("shortest witness has length %d; want 3", len(wit.Ops))
	}
	want := []kernel.OpKind{kernel.OpNew, kernel.OpRevoke, kernel.OpReuse}
	for i, op := range wit.Ops {
		if op.Kind != want[i] {
			t.Fatalf("step %d is %v; want %v", i, op.Kind, want[i])
		}
	}
	if wit.DivergeAt != 2 {
		t.Fatalf("first divergence at %d; want 2", wit.DivergeAt)
	}
}

func TestNoWitnessWhenNotRetaining(t *testing.T) {
	// With keepOld=false a revoked handle is freed, reuse can never fire, and the
	// versions must be indistinguishable.
	w := kernel.NewWorld([]string{"a", "b"}, false)
	if wit := FindShortestBFS(w, 6, kernel.Full); wit != nil {
		t.Fatalf("found witness with retention off: %v", w.SequenceString(wit.Ops))
	}
}

func TestResultSetsDivergeBeyondWitnessLength(t *testing.T) {
	// At depth 2 (shorter than the 3-step witness) the result sets agree; at
	// depth 4 they must differ.
	w := kernel.NewWorld([]string{"a", "b"}, true)
	if e := Result(w, 2, kernel.Visible); !e.OutputsEqual() {
		t.Fatal("result sets differ at depth 2, shorter than the witness")
	}
	e := Result(w, 4, kernel.Visible)
	if e.OutputsEqual() {
		t.Fatal("result sets still equal at depth 4 despite a 3-step witness")
	}
	if len(e.DivergentInputs) == 0 {
		t.Fatal("no divergent inputs recorded")
	}
}

func TestEvidenceMapsBackToOriginalNames(t *testing.T) {
	w := kernel.NewWorld([]string{"x", "y"}, true)
	wit := FindShortestBFS(w, 6, kernel.Full)
	ev := BuildEvidence(w, wit, kernel.Full)

	if ev.DivergentOp.Kind != kernel.OpReuse {
		t.Fatalf("divergent op is %v; want reuse", ev.DivergentOp.Kind)
	}
	if ev.DivergentOp.Atom != w.Atom("x") {
		t.Fatalf("divergent op names atom %d; want %q", ev.DivergentOp.Atom, "x")
	}
	// The renaming must resolve label 1 back to the original atom x.
	if got := ev.InRename.AtomOf(1); got != w.Atom("x") {
		t.Fatalf("label 1 maps to atom %d; want %d (x)", got, w.Atom("x"))
	}
	if ev.OldOutSign == ev.NewOutSign {
		t.Fatalf("evidence outputs are identical: %q", ev.OldOutSign)
	}
}

func TestReachMergesEquivalentStates(t *testing.T) {
	w := kernel.NewWorld([]string{"a", "b", "c", "d"}, true)
	r := Reachable(w, kernel.New, 0)
	if r.Canonical == 0 {
		t.Fatal("no canonical states reached")
	}
	if r.Raw <= r.Canonical {
		t.Fatalf("expected raw > canonical; raw=%d canonical=%d", r.Raw, r.Canonical)
	}
	if r.Capped {
		t.Fatal("unbounded search should not be capped")
	}
}

func TestReachRespectsCap(t *testing.T) {
	w := kernel.NewWorld([]string{"a", "b", "c", "d"}, true)
	r := Reachable(w, kernel.New, 10)
	if !r.Capped {
		t.Fatalf("cap of 10 not enforced; reached %d states", r.Raw)
	}
	if r.Raw > 10 {
		t.Fatalf("reached %d concrete states beyond the cap of 10", r.Raw)
	}
}
