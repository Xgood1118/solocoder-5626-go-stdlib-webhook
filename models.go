package main

import (
	"encoding/json"
	"sync"
	"time"
)

type EventStatus string

const (
	StatusReceived   EventStatus = "received"
	StatusProcessing EventStatus = "processing"
	StatusDelivered  EventStatus = "delivered"
	StatusFailed     EventStatus = "failed"
	StatusDead       EventStatus = "dead"
)

type Event struct {
	ID            string          `json:"id"`
	Source        string          `json:"source"`
	EventType     string          `json:"event_type"`
	Payload       json.RawMessage `json:"payload"`
	RawBody       []byte          `json:"-"`
	Headers       map[string]string `json:"headers"`
	Status        EventStatus     `json:"status"`
	Durable       bool            `json:"durable"`
	CreatedAt     time.Time       `json:"created_at"`
	UpdatedAt     time.Time       `json:"updated_at"`
	DeliveredAt   *time.Time      `json:"delivered_at,omitempty"`
	FailedAt      *time.Time      `json:"failed_at,omitempty"`
	RetryCount    int             `json:"retry_count"`
	NextRetryAt   *time.Time      `json:"next_retry_at,omitempty"`
	LastError     string          `json:"last_error,omitempty"`
	DeliveryMode  DeliveryMode    `json:"delivery_mode"`
	DeliveryLog   []DeliveryEntry `json:"delivery_log"`
	ClientIP      string          `json:"client_ip"`
}

type DeliveryEntry struct {
	Timestamp   time.Time `json:"timestamp"`
	Subscriber  string    `json:"subscriber"`
	URL         string    `json:"url"`
	StatusCode  int       `json:"status_code"`
	Success     bool      `json:"success"`
	Error       string    `json:"error,omitempty"`
	DurationMs  int64     `json:"duration_ms"`
}

type DeliveryMode string

const (
	AtLeastOnce DeliveryMode = "at-least-once"
	AtMostOnce  DeliveryMode = "at-most-once"
)

type Subscriber struct {
	ID           string                 `json:"id"`
	Name         string                 `json:"name"`
	Source       string                 `json:"source"`
	EventType    string                 `json:"event_type"`
	JSONPath     string                 `json:"jsonpath,omitempty"`
	URL          string                 `json:"url"`
	Headers      map[string]string      `json:"headers,omitempty"`
	DeliveryMode DeliveryMode           `json:"delivery_mode"`
	Enabled      bool                   `json:"enabled"`
	TimeoutMs    int                    `json:"timeout_ms"`
	CreatedAt    time.Time              `json:"created_at"`
	UpdatedAt    time.Time              `json:"updated_at"`
}

type SourceConfig struct {
	Secret       string   `json:"secret"`
	SignHeader   string   `json:"sign_header"`
	IPWhitelist  []string `json:"ip_whitelist,omitempty"`
	Durable      bool     `json:"durable"`
	Enabled      bool     `json:"enabled"`
}

type AuditLog struct {
	ID        string      `json:"id"`
	Timestamp time.Time   `json:"timestamp"`
	User      string      `json:"user"`
	Action    string      `json:"action"`
	Resource  string      `json:"resource"`
	ResourceID string     `json:"resource_id"`
	Details   interface{} `json:"details,omitempty"`
	ClientIP  string      `json:"client_ip"`
}

type SSEBroker struct {
	mu        sync.RWMutex
	clients   map[chan []byte]struct{}
}

func NewSSEBroker() *SSEBroker {
	return &SSEBroker{
		clients: make(map[chan []byte]struct{}),
	}
}

func (b *SSEBroker) Subscribe() chan []byte {
	ch := make(chan []byte, 256)
	b.mu.Lock()
	b.clients[ch] = struct{}{}
	b.mu.Unlock()
	return ch
}

func (b *SSEBroker) Unsubscribe(ch chan []byte) {
	b.mu.Lock()
	delete(b.clients, ch)
	close(ch)
	b.mu.Unlock()
}

func (b *SSEBroker) Publish(data []byte) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for ch := range b.clients {
		select {
		case ch <- data:
		default:
		}
	}
}

type EventUpdate struct {
	Type  string `json:"type"`
	Event *Event `json:"event,omitempty"`
}
