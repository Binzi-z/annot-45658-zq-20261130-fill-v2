// Package stats measures the canonical state space against the raw concrete
// space, the compression achieved, and bounded-memory figures for the fixed
// larger test. It uses the closure-based reachability search, which visits each
// concrete state once, so the fixed larger test stays feasible.
package stats

import (
	"runtime"
	"time"

	"example.com/defensive/task45658/engine"
	"example.com/defensive/task45658/kernel"
)

// Compression is the reachability-based state-space measurement.
type Compression struct {
	Version   kernel.Version
	Raw       int // distinct concrete states reached
	Canonical int // distinct alpha-equivalence classes reached
	Ratio     float64
	Edges     int
	Capped    bool
	Cap       int
	Elapsed   time.Duration
}

// Memory describes the allocation cost of the search.
type Memory struct {
	TotalAllocBytes uint64
	Mallocs         uint64
	HeapSysBytes    uint64
	HeapInuseBytes  uint64
}

// Report bundles a compression and memory run for one version.
type Report struct {
	Compression Compression
	Memory      Memory
}

// Measure runs a single-version reachability search under a concrete-state cap
// (cap <= 0 means no cap) and reports compression plus runtime memory. The cap
// is the memory ceiling: one retained node per concrete state.
func Measure(w *kernel.World, v kernel.Version, cap int) Report {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)

	start := time.Now()
	reach := engine.Reachable(w, v, cap)
	elapsed := time.Since(start)

	runtime.GC()
	runtime.ReadMemStats(&after)

	return Report{
		Compression: Compression{
			Version:   v,
			Raw:       reach.Raw,
			Canonical: reach.Canonical,
			Ratio:     reach.Ratio(),
			Edges:     reach.Edges,
			Capped:    reach.Capped,
			Cap:       cap,
			Elapsed:   elapsed,
		},
		Memory: Memory{
			TotalAllocBytes: after.TotalAlloc - before.TotalAlloc,
			Mallocs:         after.Mallocs - before.Mallocs,
			HeapSysBytes:    after.HeapSys,
			HeapInuseBytes:  after.HeapInuse,
		},
	}
}

// DepthCompression reports the cumulative concrete vs canonical state counts
// reached by the bounded product exploration at each depth. It uses the
// exponential exploration, so keep depth small.
type DepthCount struct {
	Depth     int
	Raw       int
	Canonical int
	Ratio     float64
}

// PerDepth runs the bounded exploration to depth and returns counts at each
// depth.
func PerDepth(w *kernel.World, depth int, mode kernel.Mode) []DepthCount {
	exp := engine.Result(w, depth, mode)
	out := make([]DepthCount, 0, len(exp.PerDepth))
	for d, c := range exp.PerDepth {
		out = append(out, DepthCount{Depth: d, Raw: c.Raw, Canonical: c.Canonical, Ratio: c.Ratio()})
	}
	return out
}
