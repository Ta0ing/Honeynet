package correlation

import "container/list"

type episodeKey struct {
	domainID string
	sourceIP string
}

type episodeLRUEntry struct {
	key episodeKey
	ep  *episodeRecord
}

// episodeLRU is a bounded, non-thread-safe O(1) LRU cache designed for
// single-shard event processing without global locks.
type episodeLRU struct {
	cap   int
	ll    *list.List
	items map[episodeKey]*list.Element
}

func newEpisodeLRU(capacity int) *episodeLRU {
	if capacity <= 0 {
		capacity = DefaultMaxCacheEntries
	}
	return &episodeLRU{
		cap:   capacity,
		ll:    list.New(),
		items: make(map[episodeKey]*list.Element, min(capacity, 1024)),
	}
}

func (c *episodeLRU) get(k episodeKey) (*episodeRecord, bool) {
	el, ok := c.items[k]
	if !ok {
		return nil, false
	}
	c.ll.MoveToFront(el)
	return el.Value.(*episodeLRUEntry).ep, true
}

func (c *episodeLRU) peek(k episodeKey) (*episodeRecord, bool) {
	el, ok := c.items[k]
	if !ok {
		return nil, false
	}
	return el.Value.(*episodeLRUEntry).ep, true
}

func (c *episodeLRU) put(k episodeKey, ep *episodeRecord) (evicted *episodeRecord, didEvict bool) {
	if el, ok := c.items[k]; ok {
		el.Value.(*episodeLRUEntry).ep = ep
		c.ll.MoveToFront(el)
		return nil, false
	}
	el := c.ll.PushFront(&episodeLRUEntry{key: k, ep: ep})
	c.items[k] = el
	if c.ll.Len() > c.cap {
		tail := c.ll.Back()
		if tail != nil {
			c.ll.Remove(tail)
			entry := tail.Value.(*episodeLRUEntry)
			delete(c.items, entry.key)
			return entry.ep, true
		}
	}
	return nil, false
}

func (c *episodeLRU) remove(k episodeKey) (*episodeRecord, bool) {
	el, ok := c.items[k]
	if !ok {
		return nil, false
	}
	c.ll.Remove(el)
	delete(c.items, k)
	return el.Value.(*episodeLRUEntry).ep, true
}

func (c *episodeLRU) len() int {
	return c.ll.Len()
}

func (c *episodeLRU) snapshotKeys() []episodeKey {
	keys := make([]episodeKey, 0, c.ll.Len())
	for el := c.ll.Front(); el != nil; el = el.Next() {
		keys = append(keys, el.Value.(*episodeLRUEntry).key)
	}
	return keys
}
