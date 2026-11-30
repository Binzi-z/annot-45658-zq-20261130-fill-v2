// Package kernel models two versions of a virtual-isolation kernel as small
// register automata over a fixed pool of four handle slots.
//
// A handle identity is an atom drawn from a finite universe. A slot is either
// empty, live, or dead-but-retained. Both versions keep a revoked handle for
// the same retention period; the only behavioural difference is that the new
// version permits a retained handle to be reused, while the reference version
// refuses.
//
// Every transition yields a visible output (what an auditor can observe) and a
// hidden action list (internal bookkeeping the auditor cannot see). Atoms are
// interchangeable: renaming every atom consistently changes no visible output,
// so states that differ only by such a renaming are canonically equal.
package kernel

import (
	"fmt"
	"strings"
)

// SlotCount is the architectural limit on stored handles: at most four.
const SlotCount = 4

// DefaultRetainLimit is the number of steps a revoked handle stays retained
// before it is force-dropped. Both versions share this period.
const DefaultRetainLimit = 3

// Output capacities. Observe emits one port per slot; a step force-drops at
// most SlotCount handles and adds at most one of its own hidden actions.
const (
	maxVisiblePorts = SlotCount
	maxHiddenActs   = SlotCount + 1
)

// Version selects the kernel behaviour under test.
type Version int

const (
	// Old is the reference kernel: a retained handle is never reusable.
	Old Version = iota
	// New is the shipped kernel: a retained handle may be reused.
	New
)

// String names a version.
func (v Version) String() string {
	if v == New {
		return "new"
	}
	return "old"
}

// OpKind is one leg of a synthesized event sequence.
type OpKind int

const (
	OpNew OpKind = iota
	OpRevoke
	OpReuse
	OpObserve
)

// String names an operation kind.
func (k OpKind) String() string {
	switch k {
	case OpNew:
		return "new"
	case OpRevoke:
		return "revoke"
	case OpReuse:
		return "reuse"
	case OpObserve:
		return "observe"
	}
	return "?"
}

// Op is a concrete operation naming one atom.
type Op struct {
	Kind OpKind
	Atom int
}

// OutPort is one visible observation channel value.
type OutPort uint8

const (
	// ChAccept means the transition succeeded.
	ChAccept OutPort = iota
	// ChDeny means the transition was refused.
	ChDeny
	// ChEmpty means an observe probe found an unused slot.
	ChEmpty
	// ChEqual means an observe probe found the queried live handle.
	ChEqual
	// ChOther means an observe probe found a different live handle.
	ChOther
	// ChDead means an observe probe found a retained-dead handle.
	ChDead
)

// String names a visible channel value.
func (p OutPort) String() string {
	switch p {
	case ChAccept:
		return "accept"
	case ChDeny:
		return "deny"
	case ChEmpty:
		return "empty"
	case ChEqual:
		return "equal"
	case ChOther:
		return "other"
	case ChDead:
		return "dead"
	}
	return "?"
}

// HiddenAction names internal bookkeeping that an auditor cannot see.
type HiddenAction uint8

const (
	// HNew bumps a generation when a handle is minted.
	HNew HiddenAction = iota + 1
	// HRevoke clears a handle's liveness.
	HRevoke
	// HReuse revives a retained handle and refreshes its generation.
	HReuse
	// HForceDrop frees a retained handle whose retention period expired.
	HForceDrop
)

// String names a hidden action.
func (h HiddenAction) String() string {
	switch h {
	case HNew:
		return "bump"
	case HRevoke:
		return "clearLive"
	case HReuse:
		return "revive"
	case HForceDrop:
		return "forceDrop"
	}
	return "?"
}

// Out is one step's output. It is a comparable value type.
type Out struct {
	Vis [maxVisiblePorts]OutPort
	NV  uint8
	Hid [maxHiddenActs]HiddenAction
	NH  uint8
}

// AddVisible appends a visible port.
func (o *Out) AddVisible(p OutPort) { o.Vis[o.NV] = p; o.NV++ }

// AddHidden appends a hidden action.
func (o *Out) AddHidden(h HiddenAction) { o.Hid[o.NH] = h; o.NH++ }

// VisibleSign renders only the visible layer.
func (o Out) VisibleSign() string {
	var b strings.Builder
	for i := 0; i < int(o.NV); i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(o.Vis[i].String())
	}
	return b.String()
}

// Sign renders both visible and hidden layers.
func (o Out) Sign() string {
	var b strings.Builder
	b.WriteString(o.VisibleSign())
	if o.NH > 0 {
		b.WriteByte('|')
		for i := 0; i < int(o.NH); i++ {
			if i > 0 {
				b.WriteByte(',')
			}
			b.WriteString(o.Hid[i].String())
		}
	}
	return b.String()
}

// String renders the output for reports.
func (o Out) String() string { return "out(" + o.Sign() + ")" }

// Slot is one register cell. Atom 0 means empty. Age is meaningful only for a
// dead slot and counts steps since the revoke.
type Slot struct {
	Atom int
	Dead bool
	Age  uint8
}

// State is a comparable register file.
type State struct {
	Slots [SlotCount]Slot
}

// EmptyState is the initial register file.
var EmptyState = State{}

// World bundles the atom universe, the shared retention configuration and the
// enabled operation kinds. Both kernel versions share one World.
type World struct {
	// Names[0] is unused; Names[i] is the display name of atom i (i >= 1).
	Names []string
	// KeepOld keeps revoked handles retained for the retention period. When
	// false, revoke frees the slot immediately and reuse can never succeed, so
	// the two versions are then indistinguishable.
	KeepOld bool
	// Retain is the shared retention limit in steps; <=0 means the default.
	Retain int
	// Kinds is the enabled operation alphabet; empty means all four.
	Kinds []OpKind
}

// NewWorld builds a world over the given atom names.
func NewWorld(atoms []string, keepOld bool) *World {
	w := &World{
		Names:   make([]string, len(atoms)+1),
		KeepOld: keepOld,
		Retain:  DefaultRetainLimit,
	}
	copy(w.Names[1:], atoms)
	return w
}

// Atoms returns the universe size.
func (w *World) Atoms() int { return len(w.Names) - 1 }

// Atom resolves a name to its atom index, or -1.
func (w *World) Atom(name string) int {
	for i := 1; i < len(w.Names); i++ {
		if w.Names[i] == name {
			return i
		}
	}
	return -1
}

// Name renders an atom using the original problem names.
func (w *World) Name(atom int) string {
	if atom == 0 {
		return "∅"
	}
	if atom > 0 && atom < len(w.Names) {
		return w.Names[atom]
	}
	return fmt.Sprintf("#%d", atom)
}

// Alphabet is the fixed concrete operation alphabet, ordered by kind then atom
// so every search is lexicographically deterministic.
func (w *World) Alphabet() []Op {
	kinds := w.Kinds
	if len(kinds) == 0 {
		kinds = []OpKind{OpNew, OpRevoke, OpReuse, OpObserve}
	}
	ops := make([]Op, 0, len(kinds)*w.Atoms())
	for _, k := range kinds {
		for a := 1; a <= w.Atoms(); a++ {
			ops = append(ops, Op{Kind: k, Atom: a})
		}
	}
	return ops
}

// OpString renders an operation with original atom names.
func (w *World) OpString(op Op) string {
	return op.Kind.String() + "(" + w.Name(op.Atom) + ")"
}

// SequenceString renders a whole event sequence.
func (w *World) SequenceString(ops []Op) string {
	parts := make([]string, len(ops))
	for i, op := range ops {
		parts[i] = w.OpString(op)
	}
	return "[" + strings.Join(parts, "; ") + "]"
}

// StateString renders a register file using original atom names.
func (w *World) StateString(s State) string {
	parts := make([]string, SlotCount)
	for i, sl := range s.Slots {
		switch {
		case sl.Atom == 0:
			parts[i] = "∅"
		case sl.Dead:
			parts[i] = fmt.Sprintf("%s†%d", w.Name(sl.Atom), sl.Age)
		default:
			parts[i] = w.Name(sl.Atom)
		}
	}
	return "[" + strings.Join(parts, " ") + "]"
}

func (w *World) retainLimit() int {
	if w.Retain <= 0 {
		return DefaultRetainLimit
	}
	return w.Retain
}

// RetainLimit reports the effective retention period. Both versions share it.
func (w *World) RetainLimit() int { return w.retainLimit() }

// Step applies one operation and returns the successor state plus the output.
// Aging runs first on every step, so time advances even when the operation is
// later refused.
func (w *World) Step(v Version, s State, op Op) (State, Out) {
	t := s
	var o Out

	limit := w.retainLimit()
	for i := 0; i < SlotCount; i++ {
		if !t.Slots[i].Dead {
			continue
		}
		t.Slots[i].Age++
		if int(t.Slots[i].Age) > limit {
			t.Slots[i] = Slot{}
			o.AddHidden(HForceDrop)
		}
	}

	switch op.Kind {
	case OpNew:
		if findAtom(t, op.Atom, true) >= 0 {
			o.AddVisible(ChDeny)
			return t, o
		}
		idx := firstEmpty(t)
		if idx < 0 {
			o.AddVisible(ChDeny)
			return t, o
		}
		t.Slots[idx] = Slot{Atom: op.Atom}
		o.AddVisible(ChAccept)
		o.AddHidden(HNew)

	case OpRevoke:
		idx := findAtom(t, op.Atom, false)
		if idx < 0 {
			o.AddVisible(ChDeny)
			return t, o
		}
		if w.KeepOld {
			t.Slots[idx] = Slot{Atom: op.Atom, Dead: true}
		} else {
			t.Slots[idx] = Slot{}
		}
		o.AddVisible(ChAccept)
		o.AddHidden(HRevoke)

	case OpReuse:
		idx := findDead(t, op.Atom)
		if idx < 0 {
			o.AddVisible(ChDeny)
			return t, o
		}
		// The only version difference: the new kernel revives a retained
		// handle; the reference kernel still refuses even though the handle
		// stays retained for the same period.
		if v != New {
			o.AddVisible(ChDeny)
			return t, o
		}
		t.Slots[idx] = Slot{Atom: op.Atom}
		o.AddVisible(ChAccept)
		o.AddHidden(HReuse)

	case OpObserve:
		for i := 0; i < SlotCount; i++ {
			o.AddVisible(portOf(t.Slots[i], op.Atom))
		}

	default:
		o.AddVisible(ChDeny)
	}
	return t, o
}

func portOf(sl Slot, queried int) OutPort {
	switch {
	case sl.Atom == 0:
		return ChEmpty
	case sl.Dead:
		return ChDead
	case sl.Atom == queried:
		return ChEqual
	default:
		return ChOther
	}
}

func firstEmpty(s State) int {
	for i := 0; i < SlotCount; i++ {
		if s.Slots[i].Atom == 0 {
			return i
		}
	}
	return -1
}

func findAtom(s State, atom int, includeDead bool) int {
	for i := 0; i < SlotCount; i++ {
		if s.Slots[i].Atom == atom && (includeDead || !s.Slots[i].Dead) {
			return i
		}
	}
	return -1
}

func findDead(s State, atom int) int {
	for i := 0; i < SlotCount; i++ {
		if s.Slots[i].Atom == atom && s.Slots[i].Dead {
			return i
		}
	}
	return -1
}

// Mode selects which output layer the differential compares.
type Mode int

const (
	// Visible compares only the visible layer.
	Visible Mode = iota
	// Full compares visible and hidden layers.
	Full
)

// String names a comparison mode.
func (m Mode) String() string {
	if m == Full {
		return "full"
	}
	return "visible"
}

// ParseMode parses "visible" or "full".
func ParseMode(s string) (Mode, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "visible", "vis":
		return Visible, true
	case "full", "all":
		return Full, true
	}
	return Visible, false
}

// Sign renders an output under the mode.
func (m Mode) Sign(o Out) string {
	if m == Full {
		return o.Sign()
	}
	return o.VisibleSign()
}

// Equals compares two outputs under the mode.
func (m Mode) Equals(a, b Out) bool {
	if a.NV != b.NV {
		return false
	}
	for i := 0; i < int(a.NV); i++ {
		if a.Vis[i] != b.Vis[i] {
			return false
		}
	}
	if m != Full {
		return true
	}
	if a.NH != b.NH {
		return false
	}
	for i := 0; i < int(a.NH); i++ {
		if a.Hid[i] != b.Hid[i] {
			return false
		}
	}
	return true
}

// CSlot is a canonical slot: the atom is replaced by its first-occurrence
// label, but liveness and age are preserved exactly, so a live handle and a
// retained-dead handle never collapse together.
type CSlot struct {
	Lab  uint8
	Dead bool
	Age  uint8
}

// CanonKey is a comparable canonical state. Two states with equal keys are
// alpha-equivalent: they differ only by a consistent renaming of atoms.
type CanonKey struct {
	Slots [SlotCount]CSlot
}

// Renaming records the canonical label <-> atom correspondence for evidence.
type Renaming struct {
	LabToAtom [SlotCount + 1]int
	AtomToLab [SlotCount + 1]int
}

// LabelOf maps an atom to its canonical label, or 0 if absent.
func (r Renaming) LabelOf(atom int) uint8 {
	if atom > 0 && atom <= SlotCount {
		return uint8(r.AtomToLab[atom])
	}
	return 0
}

// AtomOf maps a canonical label to the atom it stands for, or 0 if absent.
func (r Renaming) AtomOf(label uint8) int {
	if label >= 1 && int(label) <= SlotCount {
		return r.LabToAtom[label]
	}
	return 0
}

// Canon returns the canonical key of s and the renaming that proves which
// original atom each label denotes. Labels are assigned in slot order, so the
// canonicalization is deterministic.
func Canon(s State) (CanonKey, Renaming) {
	var seen [SlotCount]int
	n := 0
	var r Renaming
	var ck CanonKey
	for i, sl := range s.Slots {
		if sl.Atom == 0 {
			continue
		}
		lab := 0
		for j := 0; j < n; j++ {
			if seen[j] == sl.Atom {
				lab = j + 1
				break
			}
		}
		if lab == 0 {
			seen[n] = sl.Atom
			n++
			lab = n
			r.LabToAtom[lab] = sl.Atom
			r.AtomToLab[sl.Atom] = lab
		}
		ck.Slots[i] = CSlot{Lab: uint8(lab), Dead: sl.Dead, Age: sl.Age}
	}
	return ck, r
}

// CanonKeyOf returns only the canonical key.
func CanonKeyOf(s State) CanonKey {
	ck, _ := Canon(s)
	return ck
}

// String renders a canonical key symbolically.
func (c CanonKey) String() string {
	parts := make([]string, SlotCount)
	for i, sl := range c.Slots {
		switch {
		case sl.Lab == 0:
			parts[i] = "∅"
		case sl.Dead:
			parts[i] = fmt.Sprintf("%d†%d", sl.Lab, sl.Age)
		default:
			parts[i] = fmt.Sprint(sl.Lab)
		}
	}
	return "[" + strings.Join(parts, " ") + "]"
}

// JointCSlot is a canonical slot in a joint pair of states.
type JointCSlot struct {
	Lab  uint8
	Dead bool
	Age  uint8
}

// JointKey is the canonical form of a pair of states, where the two states are
// renamed together. This is the right quotient for the differential: both
// versions see one shared atom universe, so a renaming must act on both sides
// at once. Two pairs with equal keys are indistinguishable up to renaming.
type JointKey struct {
	Old [SlotCount]JointCSlot
	New [SlotCount]JointCSlot
}

// JointRenaming records the joint label <-> atom correspondence.
type JointRenaming struct {
	LabToAtom map[uint8]int
	AtomToLab map[int]uint8
	NextLab   uint8
}

// AtomOf resolves a label to its atom, or 0.
func (r JointRenaming) AtomOf(label uint8) int { return r.LabToAtom[label] }

// LabelOf resolves an atom to its label, or 0.
func (r JointRenaming) LabelOf(atom int) uint8 { return r.AtomToLab[atom] }

// JointCanon canonicalizes a pair of states together, assigning labels in
// scan order over the old state then the new state. A single atom shared by
// both states always receives one label.
func JointCanon(a, b State) (JointKey, JointRenaming) {
	seen := make(map[int]uint8, SlotCount)
	r := JointRenaming{
		LabToAtom: make(map[uint8]int, SlotCount),
		AtomToLab: make(map[int]uint8, SlotCount),
	}
	next := func(atom int) uint8 {
		if atom == 0 {
			return 0
		}
		if lab, ok := seen[atom]; ok {
			return lab
		}
		r.NextLab++
		lab := r.NextLab
		seen[atom] = lab
		r.LabToAtom[lab] = atom
		r.AtomToLab[atom] = lab
		return lab
	}
	var k JointKey
	for i, sl := range a.Slots {
		k.Old[i] = JointCSlot{Lab: next(sl.Atom), Dead: sl.Dead, Age: sl.Age}
	}
	for i, sl := range b.Slots {
		k.New[i] = JointCSlot{Lab: next(sl.Atom), Dead: sl.Dead, Age: sl.Age}
	}
	return k, r
}

// String renders a joint key symbolically.
func (k JointKey) String() string {
	render := func(s [SlotCount]JointCSlot) string {
		parts := make([]string, SlotCount)
		for i, sl := range s {
			switch {
			case sl.Lab == 0:
				parts[i] = "∅"
			case sl.Dead:
				parts[i] = fmt.Sprintf("%d†%d", sl.Lab, sl.Age)
			default:
				parts[i] = fmt.Sprint(sl.Lab)
			}
		}
		return "[" + strings.Join(parts, " ") + "]"
	}
	return "old" + render(k.Old) + "/new" + render(k.New)
}
