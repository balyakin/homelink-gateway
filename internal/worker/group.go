package worker

import (
	"context"
	"errors"
	"fmt"
	"sync"
)

var (
	// ErrWorkerGroupSealed reports an attempt to add work after Wait or Seal.
	ErrWorkerGroupSealed = errors.New("worker group is sealed")
	// ErrWorkerPanic is the fixed panic classification; panic values are discarded.
	ErrWorkerPanic = errors.New("worker panic")
)

// Group owns goroutines under one context and cancellation function.
type Group struct {
	ctx      context.Context
	cancel   context.CancelCauseFunc
	mutex    sync.Mutex
	running  int
	sealed   bool
	done     chan struct{}
	doneOnce sync.Once
	failOnce sync.Once
	failure  error
}

// NewGroup constructs an empty lifecycle group.
func NewGroup(ctx context.Context, cancel context.CancelCauseFunc) (*Group, error) {
	if ctx == nil {
		return nil, errors.New("worker group context is required")
	}
	if cancel == nil {
		return nil, errors.New("worker group cancel function is required")
	}
	return &Group{ctx: ctx, cancel: cancel, done: make(chan struct{})}, nil
}

// Go registers and starts one owned goroutine.
func (group *Group) Go(name string, run func() error) error {
	if run == nil {
		return errors.New("worker function is required")
	}
	group.mutex.Lock()
	if group.sealed {
		group.mutex.Unlock()
		return ErrWorkerGroupSealed
	}
	group.running++
	group.mutex.Unlock()
	go group.run(name, run)
	return nil
}

func (group *Group) run(name string, run func() error) {
	defer group.finish()
	defer func() {
		if recover() != nil {
			group.fail(fmt.Errorf("%w: %s", ErrWorkerPanic, name))
		}
	}()
	err := run()
	if err == nil {
		return
	}
	if group.ctx.Err() != nil {
		cause := context.Cause(group.ctx)
		isCancellation := errors.Is(err, context.Canceled)
		isDeadline := errors.Is(err, context.DeadlineExceeded)
		isOwnerCause := cause != nil && errors.Is(err, cause)
		if isCancellation || isDeadline || isOwnerCause {
			return
		}
	}
	group.fail(fmt.Errorf("worker %s: %w", name, err))
}

func (group *Group) finish() {
	group.mutex.Lock()
	group.running--
	shouldClose := group.sealed && group.running == 0
	group.mutex.Unlock()
	if shouldClose {
		group.doneOnce.Do(func() { close(group.done) })
	}
}

// Seal prevents additional work.
func (group *Group) Seal() {
	group.mutex.Lock()
	group.sealed = true
	shouldClose := group.running == 0
	group.mutex.Unlock()
	if shouldClose {
		group.doneOnce.Do(func() { close(group.done) })
	}
}

// Wait seals the group and returns its first failure or the caller context cause.
func (group *Group) Wait(ctx context.Context) error {
	group.Seal()
	select {
	case <-group.done:
		group.mutex.Lock()
		failure := group.failure
		group.mutex.Unlock()
		return failure
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

func (group *Group) fail(err error) {
	group.failOnce.Do(func() {
		group.mutex.Lock()
		group.failure = err
		group.mutex.Unlock()
		group.cancel(err)
	})
}
