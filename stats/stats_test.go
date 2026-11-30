package stats

import (
	"testing"

	"example.com/defensive/task45658/kernel"
)

func TestMeasureCompressesFourHandleUniverse(t *testing.T) {
	w := kernel.NewWorld([]string{"h1", "h2", "h3", "h4"}, true)
	rep := Measure(w, kernel.New, 0)
	c := rep.Compression
	if c.Raw <= c.Canonical {
		t.Fatalf("expected compression; raw=%d canonical=%d", c.Raw, c.Canonical)
	}
	if c.Ratio < 2 {
		t.Fatalf("compression %.2fx is unexpectedly weak", c.Ratio)
	}
	if c.Capped {
		t.Fatal("unbounded measurement was capped")
	}
	if rep.Memory.TotalAllocBytes == 0 {
		t.Fatal("no allocation recorded")
	}
}

func TestMeasureHonorsCap(t *testing.T) {
	w := kernel.NewWorld([]string{"h1", "h2", "h3", "h4"}, true)
	rep := Measure(w, kernel.New, 50)
	if !rep.Compression.Capped {
		t.Fatal("cap not enforced")
	}
	if rep.Compression.Raw > 50 {
		t.Fatalf("raw %d exceeds cap 50", rep.Compression.Raw)
	}
}

func TestPerDepthMonotone(t *testing.T) {
	w := kernel.NewWorld([]string{"a", "b"}, true)
	prev := -1
	for _, c := range PerDepth(w, 3, kernel.Visible) {
		if c.Canonical < prev {
			t.Fatalf("canonical count decreased at depth %d", c.Depth)
		}
		prev = c.Canonical
	}
}
