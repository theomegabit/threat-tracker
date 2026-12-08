package auth

import (
	"container/heap"
	"time"
)

// expiryIndex is an indexed min-heap. Updates and removals take O(log N),
// peeking takes O(1), and storage stays O(N) without stale queued entries.
// Its owner holds Service.mu for every operation.
type expiryIndex[K comparable] struct {
	items     []*expiryItem[K]
	positions map[K]*expiryItem[K]
}
type expiryItem[K comparable] struct {
	key   K
	when  time.Time
	index int
}

func (h expiryIndex[K]) Len() int           { return len(h.items) }
func (h expiryIndex[K]) Less(i, j int) bool { return h.items[i].when.Before(h.items[j].when) }
func (h expiryIndex[K]) Swap(i, j int) {
	h.items[i], h.items[j] = h.items[j], h.items[i]
	h.items[i].index = i
	h.items[j].index = j
}
func (h *expiryIndex[K]) Push(v any) {
	item := v.(*expiryItem[K])
	item.index = len(h.items)
	h.items = append(h.items, item)
	h.positions[item.key] = item
}
func (h *expiryIndex[K]) Pop() any {
	n := len(h.items) - 1
	item := h.items[n]
	h.items[n] = nil
	h.items = h.items[:n]
	delete(h.positions, item.key)
	return item
}
func (h *expiryIndex[K]) set(key K, when time.Time) {
	if h.positions == nil {
		h.positions = make(map[K]*expiryItem[K])
	}
	if item := h.positions[key]; item != nil {
		item.when = when
		heap.Fix(h, item.index)
		return
	}
	heap.Push(h, &expiryItem[K]{key: key, when: when})
}
func (h *expiryIndex[K]) remove(key K) {
	if item := h.positions[key]; item != nil {
		heap.Remove(h, item.index)
	}
}
func (h *expiryIndex[K]) pop() K { return heap.Pop(h).(*expiryItem[K]).key }
func (h *expiryIndex[K]) first() (time.Time, bool) {
	if len(h.items) == 0 {
		return time.Time{}, false
	}
	return h.items[0].when, true
}
