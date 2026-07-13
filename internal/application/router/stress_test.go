package router

import (
	"context"
	"errors"
	"os"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/balyakin/homelink-gateway/internal/application/session"
)

func TestRegistryHundredFourSessionCyclesStress(t *testing.T) {
	registry, err := NewRegistry(4)
	if err != nil {
		t.Fatal(err)
	}
	deviceIDs := stressDeviceIDs()
	for cycle := 0; cycle < 100; cycle++ {
		reservations := make([]sessionReservationRequest, 4)
		tokens := make([]uint64, 4)
		for index := range reservations {
			_, cancel := context.WithCancelCause(context.Background())
			request := reservationRequest(byte(index+2), cancel)
			request.deviceID = deviceIDs[index]
			reservation, reserveErr := registry.Reserve(context.Background(), request.port())
			if reserveErr != nil {
				t.Fatalf("cycle %d Reserve(%d) error = %v", cycle, index, reserveErr)
			}
			if promoteErr := registry.Promote(context.Background(), reservation, NewToClientQueue(1)); promoteErr != nil {
				t.Fatalf("cycle %d Promote(%d) error = %v", cycle, index, promoteErr)
			}
			reservations[index], tokens[index] = request, reservation.Token
		}
		for index, request := range reservations {
			if detachErr := registry.Detach(context.Background(), sessionReservation(request, tokens[index])); detachErr != nil {
				t.Fatalf("cycle %d Detach(%d) error = %v", cycle, index, detachErr)
			}
		}
	}
	if reserved, active := registry.Counts(); reserved != 0 || active != 0 {
		t.Fatalf("final Counts() = %d, %d", reserved, active)
	}
}

func TestRegistryConcurrentLifecycleStress(t *testing.T) {
	duration := 250 * time.Millisecond
	if os.Getenv("HOMELINK_LONG_STRESS") == "1" {
		duration = 30 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()
	registry, err := NewRegistry(4)
	if err != nil {
		t.Fatal(err)
	}
	deviceIDs := stressDeviceIDs()
	errorsFound := make(chan error, 1)
	report := func(err error) {
		select {
		case errorsFound <- err:
		default:
		}
	}
	var wait sync.WaitGroup
	for index, deviceID := range deviceIDs {
		wait.Add(1)
		go func(host byte, id string) {
			defer wait.Done()
			for ctx.Err() == nil {
				sessionCtx, sessionCancel := context.WithCancelCause(ctx)
				request := reservationRequest(host, sessionCancel)
				request.deviceID = id
				reservation, reserveErr := registry.Reserve(sessionCtx, request.port())
				if reserveErr != nil {
					if context.Cause(ctx) == nil && context.Cause(sessionCtx) == nil &&
						!errors.Is(reserveErr, ErrDeviceAlreadyConnected) &&
						!errors.Is(reserveErr, ErrSessionCapacity) && !errors.Is(reserveErr, context.Canceled) {
						report(reserveErr)
					}
					sessionCancel(nil)
					runtime.Gosched()
					continue
				}
				queue := NewToClientQueue(1)
				promoteErr := registry.Promote(sessionCtx, reservation, queue)
				if promoteErr == nil {
					if registry.Route(request.ipv4, []byte{1}) {
						<-queue
					}
				} else if !errors.Is(promoteErr, ErrStaleReservation) && context.Cause(sessionCtx) == nil {
					report(promoteErr)
				}
				if detachErr := registry.Detach(context.WithoutCancel(ctx), reservation); detachErr != nil {
					report(detachErr)
				}
				sessionCancel(nil)
				runtime.Gosched()
			}
		}(byte(index+2), deviceID)
	}
	wait.Add(1)
	go func() {
		defer wait.Done()
		for ctx.Err() == nil {
			complete := registry.CancelDevicesDeferred(deviceIDs[:2], errors.New("stress reload"))
			complete()
			runtime.Gosched()
		}
	}()
	wait.Wait()
	if err := registry.CancelAll(context.Background(), errors.New("stress complete")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-errorsFound:
		t.Fatalf("stress error = %v", err)
	default:
	}
	if reserved, active := registry.Counts(); reserved != 0 || active != 0 {
		t.Fatalf("final Counts() = %d, %d", reserved, active)
	}
}

func stressDeviceIDs() []string {
	return []string{
		"11111111-1111-4111-8111-111111111111",
		"22222222-2222-4222-8222-222222222222",
		"33333333-3333-4333-8333-333333333333",
		"44444444-4444-4444-8444-444444444444",
	}
}

func sessionReservation(request sessionReservationRequest, token uint64) session.Reservation {
	return session.Reservation{
		Token: token, DeviceID: request.deviceID, ClientIPv4: request.ipv4, ClientIPv6: request.ipv6,
	}
}
