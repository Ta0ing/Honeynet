package protocol

// PotReceiptCapability advertises a single receipt for the complete node snapshot.
const PotReceiptCapability = "control.pot_receipt"

type PotApply struct {
	NodeID   string      `json:"node_id"`
	Revision int64       `json:"revision"`
	Pots     []PotTarget `json:"pots"`
}

type PotReceipt struct {
	Operation string      `json:"operation"`
	RefID     string      `json:"ref_id"`
	NodeID    string      `json:"node_id"`
	Revision  int64       `json:"revision"`
	Success   bool        `json:"success"`
	Error     string      `json:"error,omitempty"`
	Results   []PotResult `json:"results"`
}
