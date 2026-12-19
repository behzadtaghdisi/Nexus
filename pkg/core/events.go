package core

import (
	"sync"
	"time"
)

type EventType string

const (
	EventProtocolSwitched   EventType = "PROTOCOL_SWITCHED"
	EventLinkHealthChanged  EventType = "LINK_HEALTH_CHANGED"
	EventActiveProbeBlocked EventType = "ACTIVE_PROBE_REDIRECTED"
	EventForwardActive      EventType = "FORWARD_PORT_ACTIVE"
	EventPortHopped         EventType = "UDP_PORT_HOPPED"
	EventSystemReset        EventType = "SYSTEM_RESET"
)

type Event struct {
	Timestamp time.Time      `json:"timestamp"`
	Type      EventType      `json:"type"`
	Severity  string         `json:"severity"`
	Message   string         `json:"message"`
	Data      map[string]any `json:"data,omitempty"`
}

type EventBus struct {
	mu          sync.RWMutex
	subscribers map[int]chan Event
	nextID      int
	history     []Event
	maxHistory  int
}

func NewEventBus(maxHistory int) *EventBus {
	if maxHistory <= 0 {
		maxHistory = 200
	}
	return &EventBus{
		subscribers: make(map[int]chan Event),
		history:     make([]Event, 0, maxHistory),
		maxHistory:  maxHistory,
	}
}

func (b *EventBus) Publish(ev Event) {
	if ev.Timestamp.IsZero() {
		ev.Timestamp = time.Now().UTC()
	}
	b.mu.Lock()
	if len(b.history) >= b.maxHistory {
		b.history = b.history[1:]
	}
	b.history = append(b.history, ev)
	for _, ch := range b.subscribers {
		select {
		case ch <- ev:
		default:
		}
	}
	b.mu.Unlock()
}

func (b *EventBus) Subscribe() (int, <-chan Event) {
	b.mu.Lock()
	defer b.mu.Unlock()
	id := b.nextID
	b.nextID++
	ch := make(chan Event, 64)
	b.subscribers[id] = ch
	return id, ch
}

func (b *EventBus) Unsubscribe(id int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if ch, ok := b.subscribers[id]; ok {
		close(ch)
		delete(b.subscribers, id)
	}
}

func (b *EventBus) History() []Event {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]Event, len(b.history))
	copy(out, b.history)
	return out
}

func (b *EventBus) ClearHistory() {
	b.mu.Lock()
	b.history = b.history[:0]
	b.mu.Unlock()
}
