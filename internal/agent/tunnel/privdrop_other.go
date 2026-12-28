//go:build !linux

package tunnel

// DropEdgeLiteCaps is a no-op on non-Linux platforms where Linux capabilities
// do not apply.
func DropEdgeLiteCaps(fileDecoysEnabled bool) error {
	return nil
}
