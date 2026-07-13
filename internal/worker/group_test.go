package worker

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestGroupSuccessFailureAndPanic(t *testing.T) {
	testCases := []struct {
		name    string
		run     func() error
		wantErr error
	}{
		{name: "success", run: func() error { return nil }},
		{name: "failure", run: func() error { return errors.New("worker sentinel") }, wantErr: errors.New("worker sentinel")},
		{name: "panic", run: func() error { panic("secret panic value") }, wantErr: ErrWorkerPanic},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			// ARRANGE
			ctx, cancel := context.WithCancelCause(context.Background())
			group, err := NewGroup(ctx, cancel)
			if err != nil {
				t.Fatalf("NewGroup() error = %v", err)
			}
			if testCase.name == "failure" {
				sentinel := testCase.wantErr
				testCase.run = func() error { return sentinel }
			}

			// ACT
			if err := group.Go("test", testCase.run); err != nil {
				t.Fatalf("Go() error = %v", err)
			}
			waitCtx, waitCancel := context.WithTimeout(context.Background(), time.Second)
			defer waitCancel()
			waitErr := group.Wait(waitCtx)

			// ASSERT
			if testCase.wantErr == nil && waitErr != nil {
				t.Fatalf("Wait() error = %v", waitErr)
			}
			if testCase.wantErr != nil && !errors.Is(waitErr, testCase.wantErr) {
				t.Fatalf("Wait() error = %v, want %v", waitErr, testCase.wantErr)
			}
			if testCase.name == "panic" && waitErr != nil && errors.Is(waitErr, errors.New("secret panic value")) {
				t.Fatal("Wait() exposed panic value")
			}
		})
	}
}

func TestGroupGuardsAndCancellation(t *testing.T) {
	//nolint:staticcheck // the test intentionally verifies the nil-context constructor guard
	if _, err := NewGroup(nil, func(error) {}); err == nil {
		t.Fatal("NewGroup(nil) error = nil")
	}
	if _, err := NewGroup(context.Background(), nil); err == nil {
		t.Fatal("NewGroup(nil cancel) error = nil")
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	group, _ := NewGroup(ctx, cancel)
	if err := group.Go("nil", nil); err == nil {
		t.Fatal("Go(nil) error = nil")
	}
	group.Seal()
	if err := group.Go("late", func() error { return nil }); !errors.Is(err, ErrWorkerGroupSealed) {
		t.Fatalf("Go(late) error = %v", err)
	}
	if err := group.Wait(context.Background()); err != nil {
		t.Fatalf("Wait() error = %v", err)
	}

	waitCtx, waitCancel := context.WithCancelCause(context.Background())
	waitGroup, _ := NewGroup(waitCtx, waitCancel)
	block := make(chan struct{})
	_ = waitGroup.Go("block", func() error { <-block; return nil })
	timeoutCtx, timeoutCancel := context.WithCancelCause(context.Background())
	timeoutCause := errors.New("wait timeout")
	timeoutCancel(timeoutCause)
	if err := waitGroup.Wait(timeoutCtx); !errors.Is(err, timeoutCause) {
		t.Fatalf("Wait(canceled) error = %v", err)
	}
	close(block)
}
