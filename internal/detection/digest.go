package detection

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
)

// Digest identifies the complete applicable ruleset, including changes that
// leave the largest revision unchanged. The caller's matching order is kept.
func Digest(rules []Rule) string {
	ordered := append([]Rule{}, rules...)
	slices.SortFunc(ordered, func(a, b Rule) int {
		return cmp.Or(cmp.Compare(a.Key, b.Key), cmp.Compare(a.ID, b.ID))
	})
	data, _ := json.Marshal(ordered)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
