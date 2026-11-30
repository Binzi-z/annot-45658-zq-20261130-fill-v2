// Command audit differentiates the two virtual-isolation kernel versions on a
// synthesized event sequence and reports the shortest distinguishing sequence,
// name-mapped evidence, and independent cross-checks.
//
// Usage:
//
//	go run . -handles a,b -keep-old=true -depth 4
//	go run . -fixture fixture.json
//	go run . -handles a,b,c,d -keep-old=true -larger -cap 200000
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"example.com/defensive/task45658/engine"
	"example.com/defensive/task45658/kernel"
	"example.com/defensive/task45658/stats"
	"example.com/defensive/task45658/verify"
)

func main() {
	var (
		handlesCSV = flag.String("handles", "a,b", "comma-separated handle names")
		keepOld    = flag.Bool("keep-old", true, "keep revoked handles retained (needed for the versions to differ)")
		depth      = flag.Int("depth", 5, "bounded exploration depth")
		modeStr    = flag.String("mode", "full", "comparison mode: visible or full")
		fixture    = flag.String("fixture", "", "path to fixture.json; runs each case")
		larger     = flag.Bool("larger", false, "run the larger fixed compression/memory test")
		cap        = flag.Int("cap", 200000, "concrete-state cap (memory ceiling) for the larger test")
	)
	flag.Parse()

	mode, ok := kernel.ParseMode(*modeStr)
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown mode %q (want visible or full)\n", *modeStr)
		os.Exit(2)
	}

	if *fixture != "" {
		if err := runFixture(*fixture, *depth, mode, *larger, *cap); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}

	handles := splitCSV(*handlesCSV)
	w := kernel.NewWorld(handles, *keepOld)
	runOne(w, *depth, mode, *larger, *cap)
}

func splitCSV(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

type fixtureFile struct {
	Cases []struct {
		ID    string `json:"id"`
		Input struct {
			Handles []string `json:"handles"`
			Ops     []string `json:"ops"`
			KeepOld bool     `json:"keepOld"`
		} `json:"input"`
	} `json:"cases"`
}

func runFixture(path string, depth int, mode kernel.Mode, larger bool, cap int) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var f fixtureFile
	if err := json.Unmarshal(data, &f); err != nil {
		return err
	}
	for _, c := range f.Cases {
		fmt.Printf("=== case %q ===\n", c.ID)
		w := kernel.NewWorld(c.Input.Handles, c.Input.KeepOld)
		runOne(w, depth, mode, larger, cap)
	}
	return nil
}

func runOne(w *kernel.World, depth int, mode kernel.Mode, larger bool, cap int) {
	fmt.Printf("handles=%v keepOld=%v retention=%d mode=%s depth=%d\n",
		w.Names[1:], w.KeepOld, w.RetainLimit(), mode, depth)
	if !w.KeepOld {
		fmt.Println("note: with keepOld=false a revoked handle is freed immediately, so reuse can never succeed and the two versions cannot differ.")
		fmt.Println()
	}

	// 1. Shortest differential.
	wit := engine.FindShortestBFS(w, depth, mode)
	if wit == nil {
		fmt.Printf("No distinguishing sequence found up to depth %d.\n", depth)
	} else {
		fmt.Printf("Shortest distinguishing sequence (%d steps, first difference at step %d):\n", len(wit.Ops), wit.DivergeAt+1)
		fmt.Printf("  %s\n", w.SequenceString(wit.Ops))

		// 2. Name-mapped evidence.
		ev := engine.BuildEvidence(w, wit, mode)
		fmt.Println("Evidence (mapped back to original names):")
		if len(ev.Prefix) == 0 {
			fmt.Println("  prefix: (empty)")
		} else {
			fmt.Printf("  prefix: %s\n", w.SequenceString(ev.Prefix))
		}
		fmt.Printf("  divergent op: %s\n", w.OpString(ev.DivergentOp))
		fmt.Printf("  old before: %s\n", w.StateString(ev.OldIn))
		fmt.Printf("  new before: %s\n", w.StateString(ev.NewIn))
		fmt.Printf("  old output: %s\n", ev.OldOutSign)
		fmt.Printf("  new output: %s\n", ev.NewOutSign)
		fmt.Printf("  canonical (joint) before: %s\n", ev.OldInCanon)
		fmt.Printf("  canonical (joint) after:  %s\n", ev.OldOutCanon)
		// Show the label -> atom renaming so the canonical form is traceable.
		for lab := uint8(1); lab <= 4; lab++ {
			if atom := ev.InRename.AtomOf(lab); atom != 0 {
				fmt.Printf("    label %d = %q\n", lab, w.Name(atom))
			}
		}

		// 3. Independent exclusion checks.
		ex := verify.ExcludeOther(w, wit.Ops, wit.DivergeAt+1, mode)
		fmt.Println("Independent checks (second implementation):")
		fmt.Printf("  witness replay diverges: %v (at step %d)\n", ex.Confirmed, ex.WitnessDivergeAt+1)
		fmt.Printf("  independent shortest length: %d (engine: %d)\n", ex.ShortestLen, len(wit.Ops))
		if ex.Sample != nil {
			fmt.Printf("  independent shortest sample: %s\n", w.SequenceString(ex.Sample))
		}
		fmt.Printf("  lengths agree: %v\n", ex.ShortestLen == len(wit.Ops))
	}
	fmt.Println()

	// 4. Small-domain brute force vs canonical quotient.
	smallDepth := depth
	if smallDepth > 4 {
		smallDepth = 4
	}
	sm := verify.SmallDomainCross(w, smallDepth, mode)
	fmt.Printf("Small-domain brute force (all names, depth <= %d):\n", smallDepth)
	fmt.Printf("  sequences enumerated: %d\n", sm.SequenceCount)
	// The acceptance verdict is per-input: two versions can realize the same
	// pool of observable traces while binding them to different inputs, so
	// aggregate set equality alone would miss a real safety difference.
	fmt.Printf("  aggregate old result set: %d, new result set: %d, sets equal: %v\n", sm.OldSetSize, sm.NewSetSize, sm.SetsEqual)
	fmt.Printf("  per-input divergent sequences: %d (shortest length %d) <- acceptance verdict\n", sm.DivergentInputs, sm.MinDivergentLen)
	fmt.Printf("  concrete joint states: %d, canonical quotient states: %d, agree: %v\n", sm.ConcreteKeys, sm.CanonicalKeys, sm.KeysEqual)

	// 5. Structural check: without reuse, the versions are equivalent.
	nr := verify.NoReuseEquivalence(w, smallDepth, mode)
	fmt.Printf("  without reuse (new/revoke/observe only): equivalent=%v\n", nr.Equal)
	fmt.Println()

	// 6. Larger fixed test: state-space compression and memory ceiling.
	if larger {
		runLarger(cap)
	}
}

// runLarger runs the fixed larger test on a four-handle universe, which is the
// architectural maximum. It is independent of the per-case handle set so the
// compression and memory figures are reproducible across inputs.
func runLarger(cap int) {
	large := kernel.NewWorld([]string{"h1", "h2", "h3", "h4"}, true)
	fmt.Printf("Larger fixed test (4 handles, reachability closure, cap=%d concrete states):\n", cap)
	for _, v := range []kernel.Version{kernel.Old, kernel.New} {
		rep := stats.Measure(large, v, cap)
		c := rep.Compression
		perState := uint64(0)
		if c.Raw > 0 {
			perState = rep.Memory.TotalAllocBytes / uint64(c.Raw)
		}
		fmt.Printf("  %-3s: concrete=%d canonical=%d compression=%.2fx edges=%d capped=%v elapsed=%s\n",
			v, c.Raw, c.Canonical, c.Ratio, c.Edges, c.Capped, c.Elapsed.Round(1000))
		fmt.Printf("       memory: totalAlloc=%dB mallocs=%d ~%dB/concrete-state heapSys=%dB heapInuse=%dB\n",
			rep.Memory.TotalAllocBytes, rep.Memory.Mallocs, perState, rep.Memory.HeapSysBytes, rep.Memory.HeapInuseBytes)
	}
	fmt.Println()
}
