//go:build !linux

package response

import (
	"context"
	"io"
	"net/netip"
)

func pcapCaptureSupported() bool { return false }

func captureAttackerPCAP(_ context.Context, _ netip.Addr, _ uint16, _ int64, _ io.Writer) error {
	return ErrUnsupported
}
