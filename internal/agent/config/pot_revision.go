package config

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type potRevision struct {
	NodeID   string `json:"node_id"`
	Revision int64  `json:"revision"`
	Digest   string `json:"sha256"`
}

// AcceptPotRevision records the highest accepted snapshot before changing any
// listeners. Replaying that exact snapshot is safe, including after a crash or
// failed bind. An accepted revision says nothing about successful application.
// Calls are serialized by the client. Revision zero denotes a legacy server.
func (c *Config) AcceptPotRevision(revision int64, digest [sha256.Size]byte) error {
	if c.NodeID == "" || revision < 0 {
		return errors.New("invalid pot node or revision")
	}
	path := filepath.Join(c.StateDir, "pot-revision.json")
	next := potRevision{NodeID: c.NodeID, Revision: revision, Digest: hex.EncodeToString(digest[:])}
	data, err := os.ReadFile(path)
	if err == nil {
		var current potRevision
		if json.Unmarshal(data, &current) != nil || current.NodeID == "" || current.Revision <= 0 || len(current.Digest) != sha256.Size*2 {
			return errors.New("invalid local pot revision")
		}
		if current.NodeID == c.NodeID {
			switch {
			case revision < current.Revision:
				return errors.New("stale pot revision")
			case revision == current.Revision && next.Digest != current.Digest:
				return errors.New("pot snapshot changed without a new revision")
			case revision == current.Revision:
				return nil
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return errors.New("cannot read local pot revision")
	}
	if revision == 0 {
		return nil
	}
	data, err = json.Marshal(next)
	if err != nil || writeAtomic(path, data, 0600) != nil {
		return errors.New("cannot persist local pot revision")
	}
	return nil
}
