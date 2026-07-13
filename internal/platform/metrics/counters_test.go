package metrics

import (
	"encoding/json"
	"reflect"
	"sync"
	"testing"
)

func TestCountersFixedSchemaAndConcurrency(t *testing.T) {
	counters := &Counters{}
	var group sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for index := 0; index < 100; index++ {
				counters.SessionStarted()
				counters.SessionClosed()
				counters.PacketToTUN()
				counters.PacketToClient()
			}
		}()
	}
	group.Wait()
	counters.SetSessionCounts(2, 3)
	counters.SetSessionCounts(-1, -1)
	counters.SetClockUnsynchronized(true)
	snapshot := counters.Snapshot()
	if snapshot.SessionsStartedTotal != 800 || snapshot.SessionsClosedTotal != 800 ||
		snapshot.SessionsReservedCurrent != 2 || snapshot.SessionsActiveCurrent != 3 ||
		snapshot.ClockUnsynchronized != 1 {
		t.Fatalf("unexpected snapshot: %+v", snapshot)
	}
	encoded, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	if len(fields) != 25 || reflect.TypeOf(snapshot).NumField() != 25 {
		t.Fatalf("metrics schema changed: JSON=%d struct=%d", len(fields), reflect.TypeOf(snapshot).NumField())
	}
}

func TestEveryCounterMethod(t *testing.T) {
	counters := &Counters{}
	counters.SessionStarted()
	counters.SessionClosed()
	counters.SignalingAuthFailure()
	counters.SignalingRateLimited()
	counters.SignalingProtocolError()
	counters.ICECandidateHost()
	counters.ICECandidateSrflx()
	counters.ICECandidateRelay()
	counters.PacketToTUN()
	counters.PacketToClient()
	counters.DropToTUNQueue()
	counters.DropToClientQueue()
	counters.DropBadFrame()
	counters.DropPolicy()
	counters.DropIPv6Block()
	counters.DropBackpressure()
	counters.DropNoRoute()
	counters.TUNReadError()
	counters.TUNWriteError()
	counters.ReloadFailure()
	counters.WorkerPanic()
	counters.RateLimitTableFull()
	snapshot := counters.Snapshot()
	value := reflect.ValueOf(snapshot)
	for index := 2; index < value.NumField()-1; index++ {
		if value.Field(index).Uint() != 1 {
			t.Fatalf("counter %s was not incremented", value.Type().Field(index).Name)
		}
	}
}
