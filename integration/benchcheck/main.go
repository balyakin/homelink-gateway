// Command benchcheck rejects mandatory benchmark regressions relative to a same-run baseline.
package main

import (
	"bufio"
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
)

const maximumRegression = 1.10

var mandatoryBenchmarks = []string{
	"BenchmarkEncodeFrame",
	"BenchmarkDecodeFrame",
	"BenchmarkInspectIPv4",
	"BenchmarkPolicyAllow",
	"BenchmarkHMACSign",
	"BenchmarkHMACVerify",
	"BenchmarkRegistryRouteFourSessions",
	"BenchmarkTUNWriterContention",
}

var zeroAllocationBenchmarks = []string{
	"BenchmarkDecodeFrame",
	"BenchmarkInspectIPv4",
	"BenchmarkPolicyAllow",
}

type benchmarkSample struct {
	nanoseconds float64
	allocations uint64
	hasAllocs   bool
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: benchcheck <baseline.txt> <current.txt>")
		os.Exit(2)
	}
	baseline, err := parseFile(os.Args[1])
	if err == nil {
		var current map[string][]benchmarkSample
		current, err = parseFile(os.Args[2])
		if err == nil {
			err = compareBenchmarks(baseline, current)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "benchcheck: benchmark set is incomplete or regressed")
		os.Exit(1)
	}
	fmt.Println("benchmark comparison passed")
}

func parseFile(path string) (result map[string][]benchmarkSample, returnErr error) {
	// The nightly job supplies these two read-only artifact paths.
	//nolint:gosec // G304: explicit command arguments are the intended boundary
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("open benchmark output")
	}
	defer func() { returnErr = errors.Join(returnErr, file.Close()) }()
	result = make(map[string][]benchmarkSample)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 || !strings.HasPrefix(fields[0], "Benchmark") {
			continue
		}
		name := benchmarkName(fields[0])
		sample, parseErr := parseSample(fields)
		if parseErr != nil {
			return nil, parseErr
		}
		result[name] = append(result[name], sample)
	}
	if scanner.Err() != nil {
		return nil, errors.New("scan benchmark output")
	}
	return result, nil
}

func benchmarkName(value string) string {
	separator := strings.LastIndexByte(value, '-')
	if separator < 0 || separator == len(value)-1 {
		return value
	}
	for _, character := range value[separator+1:] {
		if character < '0' || character > '9' {
			return value
		}
	}
	return value[:separator]
}

func parseSample(fields []string) (benchmarkSample, error) {
	var result benchmarkSample
	for index, field := range fields {
		switch field {
		case "ns/op":
			if index == 0 {
				return benchmarkSample{}, errors.New("missing benchmark duration")
			}
			value, err := strconv.ParseFloat(fields[index-1], 64)
			if err != nil || value < 0 || math.IsNaN(value) || math.IsInf(value, 0) {
				return benchmarkSample{}, errors.New("invalid benchmark duration")
			}
			result.nanoseconds = value
		case "allocs/op":
			if index == 0 {
				return benchmarkSample{}, errors.New("missing allocation count")
			}
			value, err := strconv.ParseUint(fields[index-1], 10, 64)
			if err != nil {
				return benchmarkSample{}, errors.New("invalid allocation count")
			}
			result.allocations, result.hasAllocs = value, true
		}
	}
	if result.nanoseconds == 0 {
		return benchmarkSample{}, errors.New("missing benchmark duration")
	}
	return result, nil
}

func compareBenchmarks(baseline, current map[string][]benchmarkSample) error {
	for _, name := range mandatoryBenchmarks {
		baselineSamples, baselineOK := baseline[name]
		currentSamples, currentOK := current[name]
		if !baselineOK || !currentOK || len(baselineSamples) != 5 || len(currentSamples) != 5 {
			return errors.New("missing mandatory benchmark samples")
		}
		if median(currentSamples) > median(baselineSamples)*maximumRegression {
			return errors.New("benchmark regression exceeds limit")
		}
	}
	for _, name := range zeroAllocationBenchmarks {
		for _, sample := range current[name] {
			if !sample.hasAllocs || sample.allocations != 0 {
				return errors.New("hot-path allocation regression")
			}
		}
	}
	return nil
}

func median(samples []benchmarkSample) float64 {
	values := make([]float64, len(samples))
	for index, sample := range samples {
		values[index] = sample.nanoseconds
	}
	slices.Sort(values)
	return values[len(values)/2]
}
