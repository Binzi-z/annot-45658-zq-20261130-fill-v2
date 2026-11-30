package verify

import (
	"testing"

	"example.com/defensive/task45658/kernel"
)

func TestFreshMatchesModelOnAllShortSequences(t *testing.T) {
	// The independent evaluator must agree with the model on every concrete
	// state reached by every short sequence. Any disagreement means the model
	// and the oracle diverge, invalidating the exclusion check.
	for _, keep := range []bool{false, true} {
		w := kernel.NewWorld([]string{"a", "b"}, keep)
		pair := NewPair(w)
		alpha := w.Alphabet()
		for d := 0; d <= 3; d++ {
			for _, seq := range Enumerate(alpha, d) {
				oldS, newS := kernel.EmptyState, kernel.EmptyState
				fOld, fNew := kernel.EmptyState, kernel.EmptyState
				for _, op := range seq {
					var mo, mn kernel.Out
					var fo, fn kernel.Out
					oldS, mo = w.Step(kernel.Old, oldS, op)
					newS, mn = w.Step(kernel.New, newS, op)
					fOld, fo = pair.Old.Step(fOld, op)
					fNew, fn = pair.New.Step(fNew, op)
					if oldS != fOld {
						t.Fatalf("keep=%v state drift (old) after %v", keep, seq)
					}
					if newS != fNew {
						t.Fatalf("keep=%v state drift (new) after %v", keep, seq)
					}
					if mo != fo {
						t.Fatalf("keep=%v output drift (old) after %v: %v vs %v", keep, seq, mo, fo)
					}
					if mn != fn {
						t.Fatalf("keep=%v output drift (new) after %v: %v vs %v", keep, seq, mn, fn)
					}
				}
			}
		}
	}
}

func TestSmallDomainCrossMatches(t *testing.T) {
	w := kernel.NewWorld([]string{"a", "b"}, true)
	for _, mode := range []kernel.Mode{kernel.Visible, kernel.Full} {
		sm := SmallDomainCross(w, 3, mode)
		if !sm.KeysEqual {
			t.Fatalf("mode %v: concrete %d keys != canonical %d keys", mode, sm.ConcreteKeys, sm.CanonicalKeys)
		}
		// The acceptance verdict is per-input divergence, not aggregate set
		// equality: the two versions can realize the same pool of observable
		// traces while attaching them to different inputs. At depth 3 a 3-step
		// witness exists, so some input must diverge under both modes.
		if sm.DivergentInputs == 0 {
			t.Fatalf("mode %v: no divergent inputs despite a 3-step witness", mode)
		}
		if sm.MinDivergentLen != 3 {
			t.Fatalf("mode %v: shortest divergence %d; want 3", mode, sm.MinDivergentLen)
		}
	}
}

func TestAggregateSetsCanMatchWhileInputsDiverge(t *testing.T) {
	// Under the visible layer at depth 3 the aggregate output sets happen to be
	// equal (50 vs 50) yet inputs still diverge. This guards against treating
	// aggregate set equality as a safety verdict.
	w := kernel.NewWorld([]string{"a", "b"}, true)
	sm := SmallDomainCross(w, 3, kernel.Visible)
	if !sm.SetsEqual {
		t.Skip("aggregate sets no longer coincide at depth 3; the distinction still holds conceptually")
	}
	if sm.DivergentInputs == 0 {
		t.Fatal("aggregate sets equal and no divergent inputs: nothing left to distinguish")
	}
}

func TestExcludeOtherReproducesWitness(t *testing.T) {
	w := kernel.NewWorld([]string{"a", "b"}, true)
	witness := []kernel.Op{
		{Kind: kernel.OpNew, Atom: w.Atom("a")},
		{Kind: kernel.OpRevoke, Atom: w.Atom("a")},
		{Kind: kernel.OpReuse, Atom: w.Atom("a")},
	}
	res := ExcludeOther(w, witness, 3, kernel.Full)
	if !res.Confirmed {
		t.Fatal("fresh pair did not reproduce the witness divergence")
	}
	if res.ShortestLen != 3 {
		t.Fatalf("fresh shortest length %d; want 3", res.ShortestLen)
	}
	if res.WitnessDivergeAt != 2 {
		t.Fatalf("witness diverges at %d; want 2", res.WitnessDivergeAt)
	}
}

func TestExcludeOtherRejectsNonWitness(t *testing.T) {
	w := kernel.NewWorld([]string{"a", "b"}, true)
	// new; reuse is not distinguishing (nothing is retained yet).
	nonWitness := []kernel.Op{
		{Kind: kernel.OpNew, Atom: w.Atom("a")},
		{Kind: kernel.OpReuse, Atom: w.Atom("a")},
	}
	res := ExcludeOther(w, nonWitness, 2, kernel.Full)
	if res.Confirmed {
		t.Fatal("fresh pair wrongly confirmed a non-witness")
	}
	if res.ShortestLen != -1 {
		t.Fatalf("fresh pair found a divergence of length %d within depth 2", res.ShortestLen)
	}
}

func TestNoReuseEquivalenceHolds(t *testing.T) {
	w := kernel.NewWorld([]string{"a", "b"}, true)
	if r := NoReuseEquivalence(w, 4, kernel.Full); !r.Equal {
		t.Fatalf("versions differ without reuse: %v", r.Divergence)
	}
}
