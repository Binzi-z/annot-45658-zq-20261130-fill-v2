// Package verify contains independent checks that confirm a claimed
// distinguishing sequence really separates the two kernels, without reusing the
// engine's canonicalization or witness search. It contains a second, separately
// written transition function, a brute-force cross-check of the canonical
// quotient over the small domain, and an "other side does not match" check.
package verify

import (
	"sort"
	"strings"

	"example.com/defensive/task45658/kernel"
)

// Fresh is a second implementation of a version's transition, written
// differently from kernel.World.Step: slots are scanned in reverse, observe is
// table driven, and the reuse rule branches on version first. It exists so the
// differential has an oracle independent of the model under test.
type Fresh struct {
	version kernel.Version
	keepOld bool
	retain  int
}

// NewFresh builds an independent evaluator for version.
func NewFresh(v kernel.Version, keepOld bool, retain int) *Fresh {
	if retain <= 0 {
		retain = kernel.DefaultRetainLimit
	}
	return &Fresh{version: v, keepOld: keepOld, retain: retain}
}

// Step applies op and returns the next state and output.
func (k *Fresh) Step(s kernel.State, op kernel.Op) (kernel.State, kernel.Out) {
	var o kernel.Out
	t := s
	for i := kernel.SlotCount - 1; i >= 0; i-- {
		if t.Slots[i].Dead {
			t.Slots[i].Age++
			if int(t.Slots[i].Age) > k.retain {
				t.Slots[i] = kernel.Slot{}
				o.AddHidden(kernel.HForceDrop)
			}
		}
	}

	if op.Kind == kernel.OpObserve {
		for i := 0; i < kernel.SlotCount; i++ {
			o.AddVisible(port(t.Slots[i], op.Atom))
		}
		return t, o
	}

	if op.Atom <= 0 {
		o.AddVisible(kernel.ChDeny)
		return t, o
	}

	switch op.Kind {
	case kernel.OpNew:
		if indexOfLive(t, op.Atom) >= 0 || indexOfDead(t, op.Atom) >= 0 {
			o.AddVisible(kernel.ChDeny)
			return t, o
		}
		idx := firstEmpty(t)
		if idx < 0 {
			o.AddVisible(kernel.ChDeny)
			return t, o
		}
		t.Slots[idx] = kernel.Slot{Atom: op.Atom}
		o.AddVisible(kernel.ChAccept)
		o.AddHidden(kernel.HNew)

	case kernel.OpRevoke:
		idx := indexOfLive(t, op.Atom)
		if idx < 0 {
			o.AddVisible(kernel.ChDeny)
			return t, o
		}
		if k.keepOld {
			t.Slots[idx] = kernel.Slot{Atom: op.Atom, Dead: true}
		} else {
			t.Slots[idx] = kernel.Slot{}
		}
		o.AddVisible(kernel.ChAccept)
		o.AddHidden(kernel.HRevoke)

	case kernel.OpReuse:
		idx := indexOfDead(t, op.Atom)
		if idx < 0 {
			o.AddVisible(kernel.ChDeny)
			return t, o
		}
		if k.version == kernel.New {
			t.Slots[idx] = kernel.Slot{Atom: op.Atom}
			o.AddVisible(kernel.ChAccept)
			o.AddHidden(kernel.HReuse)
		} else {
			o.AddVisible(kernel.ChDeny)
		}

	default:
		o.AddVisible(kernel.ChDeny)
	}
	return t, o
}

func port(sl kernel.Slot, queried int) kernel.OutPort {
	if sl.Atom == 0 {
		return kernel.ChEmpty
	}
	if sl.Dead {
		return kernel.ChDead
	}
	if sl.Atom == queried {
		return kernel.ChEqual
	}
	return kernel.ChOther
}

func firstEmpty(s kernel.State) int {
	for i := 0; i < kernel.SlotCount; i++ {
		if s.Slots[i].Atom == 0 {
			return i
		}
	}
	return -1
}

func indexOfLive(s kernel.State, atom int) int {
	for i := 0; i < kernel.SlotCount; i++ {
		if s.Slots[i].Atom == atom && !s.Slots[i].Dead {
			return i
		}
	}
	return -1
}

func indexOfDead(s kernel.State, atom int) int {
	for i := 0; i < kernel.SlotCount; i++ {
		if s.Slots[i].Atom == atom && s.Slots[i].Dead {
			return i
		}
	}
	return -1
}

// Pair runs both independently written evaluators from the empty state.
type Pair struct {
	Old *Fresh
	New *Fresh
}

// NewPair builds an independent old/new pair honoring the world's retention.
func NewPair(w *kernel.World) Pair {
	return Pair{
		Old: NewFresh(kernel.Old, w.KeepOld, w.RetainLimit()),
		New: NewFresh(kernel.New, w.KeepOld, w.RetainLimit()),
	}
}

// Run replays seq through the independent pair.
func (p Pair) Run(seq []kernel.Op) ([]kernel.Out, []kernel.Out) {
	oldS, newS := kernel.EmptyState, kernel.EmptyState
	oldOut := make([]kernel.Out, len(seq))
	newOut := make([]kernel.Out, len(seq))
	for i, op := range seq {
		oldS, oldOut[i] = p.Old.Step(oldS, op)
		newS, newOut[i] = p.New.Step(newS, op)
	}
	return oldOut, newOut
}

// Enumerate yields every sequence of exactly depth operations in alphabet order
// (odometer with the last position varying fastest).
func Enumerate(alpha []kernel.Op, depth int) [][]kernel.Op {
	if depth == 0 {
		return [][]kernel.Op{{}}
	}
	total := 1
	for i := 0; i < depth; i++ {
		total *= len(alpha)
	}
	out := make([][]kernel.Op, 0, total)
	idx := make([]int, depth)
	for {
		seq := make([]kernel.Op, depth)
		for i, p := range idx {
			seq[i] = alpha[p]
		}
		out = append(out, seq)
		pos := depth - 1
		for pos >= 0 {
			idx[pos]++
			if idx[pos] < len(alpha) {
				break
			}
			idx[pos] = 0
			pos--
		}
		if pos < 0 {
			break
		}
	}
	return out
}

// ExcludeResult is the outcome of the independent "exclude the other side"
// check.
type ExcludeResult struct {
	// ShortestLen is the shortest length at which the fresh pair separates old
	// from new under the mode, or -1 if none within the bound.
	ShortestLen int
	// Sample is one independently found distinguishing sequence.
	Sample []kernel.Op
	// Confirmed reproduces the claimed witness through the fresh pair: at some
	// step its old and new outputs differ. This is the explicit exclusion of
	// "the other version also matches".
	Confirmed bool
	// WitnessLen is the claimed witness length.
	WitnessLen int
	// WitnessDivergeAt is the first divergent step of the witness under the
	// fresh pair, or -1.
	WitnessDivergeAt int
}

// ExcludeOther re-derives a divergence with the fresh evaluators by brute-force
// enumeration of every sequence up to maxDepth, then confirms the claimed
// witness through the same fresh pair. Agreement with the engine is therefore
// not circular: the two implementations were written independently.
func ExcludeOther(w *kernel.World, witness []kernel.Op, maxDepth int, mode kernel.Mode) ExcludeResult {
	pair := NewPair(w)
	alpha := w.Alphabet()

	res := ExcludeResult{ShortestLen: -1, WitnessLen: len(witness), WitnessDivergeAt: -1}

	wOld, wNew := pair.Run(witness)
	for i := range witness {
		if !mode.Equals(wOld[i], wNew[i]) {
			res.Confirmed = true
			res.WitnessDivergeAt = i
			break
		}
	}

	for depth := 0; depth <= maxDepth; depth++ {
		for _, seq := range Enumerate(alpha, depth) {
			oldOut, newOut := pair.Run(seq)
			diverged := false
			for i := range seq {
				if !mode.Equals(oldOut[i], newOut[i]) {
					diverged = true
					break
				}
			}
			if diverged {
				res.ShortestLen = depth
				res.Sample = seq
				return res
			}
		}
	}
	return res
}

// NoReuseResult reports the "reuse is the only difference" check.
type NoReuseResult struct {
	// Equal is true when, over the alphabet without reuse, old and new realize
	// identical output traces on every sequence up to the bound.
	Equal bool
	// Divergence is one witness over the reduced alphabet (nil when Equal).
	Divergence []kernel.Op
	Depth      int
}

// NoReuseEquivalence enumerates every sequence over {new,revoke,observe} up to
// depth and confirms the two versions never diverge. Because the transition
// function only branches on the version for reuse, this holds structurally; the
// check guards against an accidental version dependence creeping in.
func NoReuseEquivalence(w *kernel.World, depth int, mode kernel.Mode) NoReuseResult {
	reduced := &kernel.World{
		Names:   w.Names,
		KeepOld: w.KeepOld,
		Retain:  w.Retain,
		Kinds:   []kernel.OpKind{kernel.OpNew, kernel.OpRevoke, kernel.OpObserve},
	}
	pair := NewPair(reduced)
	alpha := reduced.Alphabet()
	for d := 0; d <= depth; d++ {
		for _, seq := range Enumerate(alpha, d) {
			oldOut, newOut := pair.Run(seq)
			for i := range seq {
				if !mode.Equals(oldOut[i], newOut[i]) {
					return NoReuseResult{Equal: false, Divergence: seq, Depth: depth}
				}
			}
		}
	}
	return NoReuseResult{Equal: true, Depth: depth}
}

// SmallDomain cross-checks the canonical quotient against a fully concrete
// brute force over every atom name. The name-invariant object compared is the
// set of joint canonical states reached: it must be identical whether the space
// is enumerated concretely or explored through the quotient. It also reports the
// bounded result sets and the divergent inputs, computed concretely.
type SmallDomain struct {
	Depth int

	// SequenceCount is the number of input sequences of length <= Depth.
	SequenceCount int

	// OldSetSize and NewSetSize are the sizes of the two versions' output-trace
	// result sets; SetsEqual is the acceptance verdict.
	OldSetSize int
	NewSetSize int
	SetsEqual  bool

	// ConcreteKeys and CanonicalKeys are the joint canonical state sets found
	// by brute force and by quotient BFS. KeysEqual is the cross-check.
	ConcreteKeys  int
	CanonicalKeys int
	KeysEqual     bool

	// DivergentInputs counts input sequences whose versions disagree, and
	// MinDivergentLen is the shortest length at which any does (-1 if none).
	DivergentInputs int
	MinDivergentLen int
	ConcreteDivSig  string
}

// SmallDomainCross performs the concrete-vs-canonical cross-check.
func SmallDomainCross(w *kernel.World, depth int, mode kernel.Mode) SmallDomain {
	alpha := w.Alphabet()

	oldSet := make(map[string]struct{})
	newSet := make(map[string]struct{})
	concreteKeys := make(map[kernel.JointKey]struct{})
	divergent := 0
	minLen := -1
	var divSig []string
	count := 0

	oldS, newS := kernel.EmptyState, kernel.EmptyState
	_ = oldS
	_ = newS
	for d := 0; d <= depth; d++ {
		for _, seq := range Enumerate(alpha, d) {
			count++
			oldOut, newOut := runConcrete(w, seq)
			oldSeq := make([]string, len(oldOut))
			newSeq := make([]string, len(newOut))
			diverges := false
			for i := range oldOut {
				oldSeq[i] = mode.Sign(oldOut[i])
				newSeq[i] = mode.Sign(newOut[i])
				if !mode.Equals(oldOut[i], newOut[i]) {
					diverges = true
				}
			}
			oldSet[strings.Join(oldSeq, "/")] = struct{}{}
			newSet[strings.Join(newSeq, "/")] = struct{}{}
			os, ns := endStates(w, seq)
			concreteKeys[jointKeyOf(os, ns)] = struct{}{}
			if diverges {
				divergent++
				if minLen < 0 {
					minLen = d
				}
				divSig = append(divSig, inputKey(w, seq))
			}
		}
	}

	canonicalKeys := quotientKeys(w, depth)
	sort.Strings(divSig)

	return SmallDomain{
		Depth:           depth,
		SequenceCount:   count,
		OldSetSize:      len(oldSet),
		NewSetSize:      len(newSet),
		SetsEqual:       equalSets(oldSet, newSet),
		ConcreteKeys:    len(concreteKeys),
		CanonicalKeys:   len(canonicalKeys),
		KeysEqual:       len(concreteKeys) == len(canonicalKeys) && everyKeyIn(concreteKeys, canonicalKeys),
		DivergentInputs: divergent,
		MinDivergentLen: minLen,
		ConcreteDivSig:  strings.Join(divSig, " | "),
	}
}

// quotientKeys explores the joint canonical state space to depth by merging
// alpha-equivalent pairs. The returned set is the reachable quotient, and must
// equal the concrete joint-key set for a sound canonicalization.
func quotientKeys(w *kernel.World, depth int) map[kernel.JointKey]struct{} {
	type item struct {
		oldS kernel.State
		newS kernel.State
	}
	alpha := w.Alphabet()
	startKey, _ := kernel.JointCanon(kernel.EmptyState, kernel.EmptyState)
	seen := map[kernel.JointKey]struct{}{startKey: {}}
	frontier := []item{{oldS: kernel.EmptyState, newS: kernel.EmptyState}}
	for d := 0; d < depth; d++ {
		next := make([]item, 0, len(frontier))
		merged := make(map[kernel.JointKey]struct{}, len(frontier))
		for _, it := range frontier {
			for _, op := range alpha {
				oldS, _ := w.Step(kernel.Old, it.oldS, op)
				newS, _ := w.Step(kernel.New, it.newS, op)
				k, _ := kernel.JointCanon(oldS, newS)
				if _, ok := seen[k]; ok {
					continue
				}
				seen[k] = struct{}{}
				if _, ok := merged[k]; ok {
					continue
				}
				merged[k] = struct{}{}
				next = append(next, item{oldS: oldS, newS: newS})
			}
		}
		frontier = next
	}
	return seen
}

func runConcrete(w *kernel.World, seq []kernel.Op) ([]kernel.Out, []kernel.Out) {
	oldS, newS := kernel.EmptyState, kernel.EmptyState
	oldOut := make([]kernel.Out, len(seq))
	newOut := make([]kernel.Out, len(seq))
	for i, op := range seq {
		oldS, oldOut[i] = w.Step(kernel.Old, oldS, op)
		newS, newOut[i] = w.Step(kernel.New, newS, op)
	}
	return oldOut, newOut
}

func endStates(w *kernel.World, seq []kernel.Op) (kernel.State, kernel.State) {
	oldS, newS := kernel.EmptyState, kernel.EmptyState
	for _, op := range seq {
		oldS, _ = w.Step(kernel.Old, oldS, op)
		newS, _ = w.Step(kernel.New, newS, op)
	}
	return oldS, newS
}

func jointKeyOf(a, b kernel.State) kernel.JointKey {
	k, _ := kernel.JointCanon(a, b)
	return k
}

func inputKey(w *kernel.World, ops []kernel.Op) string {
	parts := make([]string, len(ops))
	for i, op := range ops {
		parts[i] = w.OpString(op)
	}
	return strings.Join(parts, ";")
}

func equalSets(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

func everyKeyIn(sub, super map[kernel.JointKey]struct{}) bool {
	for k := range sub {
		if _, ok := super[k]; !ok {
			return false
		}
	}
	return true
}
