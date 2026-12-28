package tunnel

// CapData mirrors Linux struct __user_cap_data_struct for portable bitmask tests.
type CapData struct {
	Effective   uint32
	Permitted   uint32
	Inheritable uint32
}

// Linux capability numbers dropped by edge_lite when host file decoys are disabled.
const (
	capChown         uint = 0
	capDACOverride   uint = 1
	capDACReadSearch uint = 2
	capFOwner        uint = 3
	capSysPtrace     uint = 19
)

var edgeLiteDroppedCapNums = []uint{
	capDACOverride,
	capDACReadSearch,
	capChown,
	capFOwner,
	capSysPtrace,
}

// DroppedEdgeLiteCapabilities returns the symbolic names of Linux capabilities
// dropped process-wide by edge_lite when host file decoys are disabled.
func DroppedEdgeLiteCapabilities() []string {
	return []string{
		"CAP_DAC_OVERRIDE",
		"CAP_DAC_READ_SEARCH",
		"CAP_CHOWN",
		"CAP_FOWNER",
		"CAP_SYS_PTRACE",
	}
}

// ApplyCapMaskDrop clears the requested capability bits across Effective,
// Permitted, and Inheritable masks without altering unrelated network caps.
func ApplyCapMaskDrop(data [2]CapData, caps []uint) [2]CapData {
	for _, capNum := range caps {
		idx := capNum / 32
		if idx >= 2 {
			continue
		}
		bit := ^uint32(1 << (capNum % 32))
		data[idx].Effective &= bit
		data[idx].Permitted &= bit
		data[idx].Inheritable &= bit
	}
	return data
}
