// Package engine drives the two kernel versions in lock-step and searches for
// behaviour differences. It explores the bounded product, collects the result
// sets each version realizes, finds shortest distinguishing sequences, and
// records evidence mapping a canonical difference back to original atom names.
package engine

import (
	"strings"

	"example.com/defensive/task45658/kernel"
)

// TraceStep is one step of a replay with full per-version detail.
type TraceStep struct {
	Op     kernel.Op
	OldIn  kernel.State
	NewIn  kernel.State
	Old    kernel.State
	New    kernel.State
	OldOut kernel.Out
	NewOut kernel.Out
}

// Run applies ops identically to both versions from the empty state. Both
// versions share one atom universe, so a named operation denotes the same atom
// on both sides. Run is the direct, un-canonicalized oracle.
func Run(w *kernel.World, ops []kernel.Op) []TraceStep {
	oldS, newS := kernel.EmptyState, kernel.EmptyState
	steps := make([]TraceStep, 0, len(ops))
	for _, op := range ops {
		st := TraceStep{Op: op, OldIn: oldS, NewIn: newS}
		oldS, st.OldOut = w.Step(kernel.Old, oldS, op)
		newS, st.NewOut = w.Step(kernel.New, newS, op)
		st.Old, st.New = oldS, newS
		steps = append(steps, st)
	}
	return steps
}

// FirstDivergence replays ops and returns the first step index at which the two
// versions' outputs differ under mode, or -1 when they agree everywhere.
func FirstDivergence(w *kernel.World, ops []kernel.Op, mode kernel.Mode) int {
	for i, st := range Run(w, ops) {
		if !mode.Equals(st.OldOut, st.NewOut) {
			return i
		}
	}
	return -1
}

// Node is one state of the exploration.
type Node struct {
	Ops       []kernel.Op
	OldS      kernel.State
	NewS      kernel.State
	OldSeq    []string
	NewSeq    []string
	DivergeAt int // -1 while the two versions still agree
}

func (n Node) clone() Node {
	c := n
	c.Ops = append([]kernel.Op(nil), n.Ops...)
	c.OldSeq = append([]string(nil), n.OldSeq...)
	c.NewSeq = append([]string(nil), n.NewSeq...)
	return c
}

// StepNode advances both versions by op and records the first divergence.
func StepNode(w *kernel.World, n Node, op kernel.Op, mode kernel.Mode) Node {
	next := n.clone()
	next.Ops = append(next.Ops, op)
	var oldOut, newOut kernel.Out
	next.OldS, oldOut = w.Step(kernel.Old, n.OldS, op)
	next.NewS, newOut = w.Step(kernel.New, n.NewS, op)
	next.OldSeq = append(next.OldSeq, mode.Sign(oldOut))
	next.NewSeq = append(next.NewSeq, mode.Sign(newOut))
	if n.DivergeAt >= 0 {
		next.DivergeAt = n.DivergeAt
	} else if !mode.Equals(oldOut, newOut) {
		next.DivergeAt = len(next.Ops) - 1
	}
	return next
}

// OutputSeq renders one version's visible output sequence.
func (n Node) OutputSeq(old bool) string {
	seq := n.NewSeq
	if old {
		seq = n.OldSeq
	}
	return strings.Join(seq, "/")
}

// StateCounts reports distinct states before and after canonicalization.
type StateCounts struct {
	Raw       int // distinct concrete states
	Canonical int // distinct alpha-equivalence classes
}

// Ratio is the space compression from canonicalization.
func (c StateCounts) Ratio() float64 {
	if c.Canonical == 0 {
		return 0
	}
	return float64(c.Raw) / float64(c.Canonical)
}

// InputKey renders a concrete input sequence with original atom names.
func InputKey(w *kernel.World, ops []kernel.Op) string {
	parts := make([]string, len(ops))
	for i, op := range ops {
		parts[i] = w.OpString(op)
	}
	return strings.Join(parts, ";")
}

// Explore is the result of a bounded breadth-first product exploration.
type Explore struct {
	Depth int
	Mode  kernel.Mode

	// OldOutputs and NewOutputs are the result sets over all inputs of length
	// <= Depth: the distinct visible output sequences each version realizes.
	OldOutputs map[string]struct{}
	NewOutputs map[string]struct{}

	// DivergentInputs maps an input-sequence key to that input's
	// (old sequence, new sequence) output pair.
	DivergentInputs map[string][2]string

	// States are the aggregate concrete vs canonical state-space sizes.
	States StateCounts
	// PerDepth[d] is the state count observed at depth d.
	PerDepth []StateCounts

	rawSeen   map[kernel.State]struct{}
	canonSeen map[kernel.CanonKey]struct{}
}

// OutputsEqual reports whether the two versions realize the same visible
// output sequence set over the bounded exploration.
func (e *Explore) OutputsEqual() bool {
	if len(e.OldOutputs) != len(e.NewOutputs) {
		return false
	}
	for k := range e.OldOutputs {
		if _, ok := e.NewOutputs[k]; !ok {
			return false
		}
	}
	return true
}

func (e *Explore) note(s kernel.State) {
	e.rawSeen[s] = struct{}{}
	e.canonSeen[kernel.CanonKeyOf(s)] = struct{}{}
}

// Result runs a bounded breadth-first exploration to the requested depth.
func Result(w *kernel.World, depth int, mode kernel.Mode) *Explore {
	e := &Explore{
		Depth:           depth,
		Mode:            mode,
		OldOutputs:      make(map[string]struct{}),
		NewOutputs:      make(map[string]struct{}),
		DivergentInputs: make(map[string][2]string),
		PerDepth:        make([]StateCounts, depth+1),
		rawSeen:         make(map[kernel.State]struct{}),
		canonSeen:       make(map[kernel.CanonKey]struct{}),
	}
	alpha := w.Alphabet()
	frontier := []Node{{OldS: kernel.EmptyState, NewS: kernel.EmptyState, DivergeAt: -1}}
	e.note(kernel.EmptyState)
	e.snapshot(0)
	for d := 0; d < depth; d++ {
		next := make([]Node, 0, len(frontier)*len(alpha))
		for _, n := range frontier {
			for _, op := range alpha {
				child := StepNode(w, n, op, mode)
				e.OldOutputs[child.OutputSeq(true)] = struct{}{}
				e.NewOutputs[child.OutputSeq(false)] = struct{}{}
				e.note(child.OldS)
				e.note(child.NewS)
				// Record an input as divergent the first time its divergence
				// appears at the just-appended step.
				if child.DivergeAt == d {
					key := InputKey(w, child.Ops)
					if _, ok := e.DivergentInputs[key]; !ok {
						e.DivergentInputs[key] = [2]string{
							child.OutputSeq(true), child.OutputSeq(false),
						}
					}
				}
				next = append(next, child)
			}
		}
		frontier = next
		e.snapshot(d + 1)
	}
	return e
}

func (e *Explore) snapshot(d int) {
	c := StateCounts{Raw: len(e.rawSeen), Canonical: len(e.canonSeen)}
	e.States = c
	if d < len(e.PerDepth) {
		e.PerDepth[d] = c
	}
}

// Witness is the shortest sequence that distinguishes the two versions.
type Witness struct {
	Ops       []kernel.Op
	DivergeAt int
	Steps     []TraceStep
	// Prefix is the longest agreeing prefix (Ops[:DivergeAt]).
	Prefix []kernel.Op
}

// FindShortestBFS returns the shortest distinguishing sequence up to maxDepth.
// Breadth-first ordering plus a fixed alphabet yield a deterministic witness;
// the sequence returned is minimal in length.
func FindShortestBFS(w *kernel.World, maxDepth int, mode kernel.Mode) *Witness {
	alpha := w.Alphabet()
	frontier := []Node{{OldS: kernel.EmptyState, NewS: kernel.EmptyState, DivergeAt: -1}}
	for d := 0; d < maxDepth; d++ {
		next := make([]Node, 0, len(frontier)*len(alpha))
		for _, n := range frontier {
			for _, op := range alpha {
				child := StepNode(w, n, op, mode)
				if child.DivergeAt >= 0 {
					return &Witness{
						Ops:       child.Ops,
						DivergeAt: child.DivergeAt,
						Steps:     Run(w, child.Ops),
						Prefix:    append([]kernel.Op(nil), child.Ops[:child.DivergeAt]...),
					}
				}
				next = append(next, child)
			}
		}
		frontier = next
	}
	return nil
}

// Evidence maps a divergence back to original atom names by replaying the
// witness directly and recording the joint renaming at the divergent step.
type Evidence struct {
	Prefix      []kernel.Op
	DivergentOp kernel.Op

	OldIn  kernel.State
	NewIn  kernel.State
	OldOut kernel.Out
	NewOut kernel.Out

	OldInCanon  kernel.JointKey
	InRename    kernel.JointRenaming
	OldOutCanon kernel.JointKey
	OutRename   kernel.JointRenaming

	OldOutSign string
	NewOutSign string
}

// BuildEvidence replays wit directly and records the joint renaming at the
// divergence, so a canonical difference reads back in the original names.
func BuildEvidence(w *kernel.World, wit *Witness, mode kernel.Mode) Evidence {
	steps := Run(w, wit.Ops)
	div := steps[wit.DivergeAt]
	ev := Evidence{
		Prefix:      append([]kernel.Op(nil), wit.Ops[:wit.DivergeAt]...),
		DivergentOp: div.Op,
		OldIn:       div.OldIn,
		NewIn:       div.NewIn,
		OldOut:      div.OldOut,
		NewOut:      div.NewOut,
		OldOutSign:  mode.Sign(div.OldOut),
		NewOutSign:  mode.Sign(div.NewOut),
	}
	ev.OldInCanon, ev.InRename = kernel.JointCanon(div.OldIn, div.NewIn)
	ev.OldOutCanon, ev.OutRename = kernel.JointCanon(div.Old, div.New)
	return ev
}

// AlphaEquivalent reports whether two states differ only by a renaming.
func AlphaEquivalent(a, b kernel.State) bool {
	return kernel.CanonKeyOf(a) == kernel.CanonKeyOf(b)
}

// Reach is the result of a reachability search over one version's concrete
// state graph.
type Reach struct {
	// Raw is the number of distinct concrete states reached (all names).
	Raw int
	// Canonical is the number of distinct alpha-equivalence classes reached.
	Canonical int
	// Edges is the number of transitions explored.
	Edges int
	// Capped reports that the state cap stopped the search early.
	Capped bool
	// Cap is the concrete-state ceiling that was enforced (<=0 means none).
	Cap int
}

// Ratio is raw/canonical compression.
func (r Reach) Ratio() float64 {
	if r.Canonical == 0 {
		return 0
	}
	return float64(r.Raw) / float64(r.Canonical)
}

// Reachable explores one version's concrete reachable state graph to closure,
// merging nothing concrete but counting alpha-equivalence classes in parallel.
// It stops early if the number of concrete states would exceed cap (cap <= 0
// means unbounded); cap is the memory ceiling, since each state is retained
// once. Because the atom universe is finite, the graph is finite and the search
// terminates without a depth bound.
func Reachable(w *kernel.World, v kernel.Version, cap int) Reach {
	alpha := w.Alphabet()
	seen := map[kernel.State]struct{}{kernel.EmptyState: {}}
	canon := map[kernel.CanonKey]struct{}{kernel.CanonKeyOf(kernel.EmptyState): {}}
	frontier := []kernel.State{kernel.EmptyState}
	res := Reach{Cap: cap}
	for len(frontier) > 0 {
		next := make([]kernel.State, 0, len(frontier))
		for _, s := range frontier {
			for _, op := range alpha {
				t, _ := w.Step(v, s, op)
				res.Edges++
				if _, ok := seen[t]; ok {
					continue
				}
				if cap > 0 && len(seen) >= cap {
					res.Capped = true
					continue
				}
				seen[t] = struct{}{}
				canon[kernel.CanonKeyOf(t)] = struct{}{}
				next = append(next, t)
			}
		}
		frontier = next
	}
	res.Raw = len(seen)
	res.Canonical = len(canon)
	return res
}
