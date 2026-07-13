package main

import (
	"strings"
	"testing"
)

func TestParseAndCompareBenchmarks(t *testing.T) {
	baseline := makeSamples(100, 0)
	current := makeSamples(110, 0)
	if err := compareBenchmarks(baseline, current); err != nil {
		t.Fatalf("compareBenchmarks(boundary) error = %v", err)
	}
	for index := range current["BenchmarkHMACVerify"] {
		current["BenchmarkHMACVerify"][index].nanoseconds = 111
	}
	if err := compareBenchmarks(baseline, current); err == nil {
		t.Fatal("regression above ten percent accepted")
	}
	current = makeSamples(100, 0)
	current["BenchmarkDecodeFrame"][0].allocations = 1
	if err := compareBenchmarks(baseline, current); err == nil {
		t.Fatal("hot-path allocation accepted")
	}
	delete(current, "BenchmarkEncodeFrame")
	if err := compareBenchmarks(baseline, current); err == nil {
		t.Fatal("missing mandatory benchmark accepted")
	}
}

func TestBenchmarkParsingHelpers(t *testing.T) {
	if got := benchmarkName("BenchmarkDecodeFrame-16"); got != "BenchmarkDecodeFrame" {
		t.Fatalf("benchmarkName() = %q", got)
	}
	if got := benchmarkName("BenchmarkDecodeFrame/size-16"); got != "BenchmarkDecodeFrame/size" {
		t.Fatalf("sub-benchmark name = %q", got)
	}
	sample, err := parseSample(strings.Fields("BenchmarkDecodeFrame-16 1000 42.5 ns/op 0 B/op 0 allocs/op"))
	if err != nil || sample.nanoseconds != 42.5 || sample.allocations != 0 || !sample.hasAllocs {
		t.Fatalf("parseSample() = %+v, %v", sample, err)
	}
	for _, invalid := range []string{
		"BenchmarkDecodeFrame-16 1000 0 ns/op",
		"BenchmarkDecodeFrame-16 1000 invalid ns/op",
		"BenchmarkDecodeFrame-16 1000 1 ns/op invalid allocs/op",
	} {
		if _, err := parseSample(strings.Fields(invalid)); err == nil {
			t.Fatalf("parseSample(%q) accepted", invalid)
		}
	}
}

func makeSamples(nanoseconds float64, allocations uint64) map[string][]benchmarkSample {
	result := make(map[string][]benchmarkSample, len(mandatoryBenchmarks))
	for _, name := range mandatoryBenchmarks {
		for range 5 {
			result[name] = append(result[name], benchmarkSample{
				nanoseconds: nanoseconds,
				allocations: allocations,
				hasAllocs:   true,
			})
		}
	}
	return result
}
