package protocol

// Event batches must fit all three limits, including JSON array framing and
// the complete gzip stream. Uncompressed requests also obey the wire limit.
const (
	MaxBatchEvents    = 100
	MaxBatchWireBytes = 1 << 20
	MaxBatchJSONBytes = 2 << 20
)
