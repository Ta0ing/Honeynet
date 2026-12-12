//go:build windows

package platformservice

import (
	"context"
	"errors"
	"testing"

	"golang.org/x/sys/windows/svc"
)

// Drive the production handler with channels only. Never register with SCM.
func TestWindowsServiceLifecycle(t *testing.T) {
	for _, cmd := range []svc.Cmd{svc.Stop, svc.Shutdown} {
		requests := make(chan svc.ChangeRequest, 2)
		requests <- svc.ChangeRequest{Cmd: svc.Interrogate}
		requests <- svc.ChangeRequest{Cmd: cmd}
		changes := make(chan svc.Status, 4)
		h := handler{component: func(ctx context.Context) error {
			<-ctx.Done()
			return nil
		}}
		if specific, code := h.Execute(nil, requests, changes); specific || code != 0 {
			t.Fatalf("stop command %d returned (%v, %d)", cmd, specific, code)
		}
		running := svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
		want := []svc.Status{{State: svc.StartPending}, running, running, {State: svc.StopPending}}
		if len(changes) != len(want) {
			t.Fatalf("expected %d transitions, received %d", len(want), len(changes))
		}
		for i, expected := range want {
			if got := <-changes; got != expected {
				t.Fatalf("transition %d: got %+v want %+v", i, got, expected)
			}
		}
	}
	h := handler{component: func(context.Context) error { return errors.New("test startup failure") }}
	if specific, code := h.Execute(nil, nil, make(chan svc.Status, 2)); !specific || code != 1 {
		t.Fatalf("failure returned (%v, %d)", specific, code)
	}
}
