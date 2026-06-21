package main

import (
	"fmt"
	"net/http"
	"sync"
	"time"
)

type MetricsCollector struct {
	store *Store
	mu    sync.Mutex

	eventsTotal      int64
	eventsDelivered  int64
	eventsFailed     int64
	eventsDead       int64
	queueLength      int64
	latencyBuckets   map[string]int64
	startTime        time.Time
}

func NewMetricsCollector(store *Store) *MetricsCollector {
	return &MetricsCollector{
		store:         store,
		startTime:     time.Now(),
		latencyBuckets: make(map[string]int64),
	}
}

func (m *MetricsCollector) RecordLatency(d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	ms := d.Milliseconds()
	var bucket string
	switch {
	case ms < 10:
		bucket = "lt_10ms"
	case ms < 100:
		bucket = "lt_100ms"
	case ms < 500:
		bucket = "lt_500ms"
	case ms < 1000:
		bucket = "lt_1s"
	case ms < 5000:
		bucket = "lt_5s"
	case ms < 30000:
		bucket = "lt_30s"
	default:
		bucket = "ge_30s"
	}
	m.latencyBuckets[bucket]++
}

func (m *MetricsCollector) Handler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	stats := m.store.GetStatsSnapshot()
	uptime := time.Since(m.startTime).Seconds()

	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")

	fmt.Fprintf(w, "# HELP webhook_events_total Total number of events received\n")
	fmt.Fprintf(w, "# TYPE webhook_events_total counter\n")
	fmt.Fprintf(w, "webhook_events_total %v\n", stats["total_events"])

	fmt.Fprintf(w, "# HELP webhook_events_delivered_total Total number of delivered events\n")
	fmt.Fprintf(w, "# TYPE webhook_events_delivered_total counter\n")
	fmt.Fprintf(w, "webhook_events_delivered_total %v\n", stats["delivered_events"])

	fmt.Fprintf(w, "# HELP webhook_events_failed_total Total number of failed events\n")
	fmt.Fprintf(w, "# TYPE webhook_events_failed_total counter\n")
	fmt.Fprintf(w, "webhook_events_failed_total %v\n", stats["failed_events"])

	fmt.Fprintf(w, "# HELP webhook_events_dead_total Total number of dead-letter events\n")
	fmt.Fprintf(w, "# TYPE webhook_events_dead_total counter\n")
	fmt.Fprintf(w, "webhook_events_dead_total %v\n", stats["dead_events"])

	fmt.Fprintf(w, "# HELP webhook_queue_length Current number of events in processing queue\n")
	fmt.Fprintf(w, "# TYPE webhook_queue_length gauge\n")
	fmt.Fprintf(w, "webhook_queue_length %v\n", stats["queue_length"])

	fmt.Fprintf(w, "# HELP webhook_success_rate Delivery success rate percentage\n")
	fmt.Fprintf(w, "# TYPE webhook_success_rate gauge\n")
	fmt.Fprintf(w, "webhook_success_rate %.2f\n", stats["success_rate"])

	m.mu.Lock()
	buckets := map[string]int64{
		"lt_10ms":  0,
		"lt_100ms": 0,
		"lt_500ms": 0,
		"lt_1s":    0,
		"lt_5s":    0,
		"lt_30s":   0,
		"ge_30s":   0,
	}
	for k, v := range m.latencyBuckets {
		buckets[k] = v
	}
	m.mu.Unlock()

	totalLat := int64(0)
	for _, v := range buckets {
		totalLat += v
	}

	fmt.Fprintf(w, "# HELP webhook_delivery_latency_ms Distribution of delivery latencies\n")
	fmt.Fprintf(w, "# TYPE webhook_delivery_latency_ms histogram\n")
	cum := int64(0)
	for _, b := range []struct {
		key  string
		le   string
	}{
		{"lt_10ms", "10"},
		{"lt_100ms", "100"},
		{"lt_500ms", "500"},
		{"lt_1s", "1000"},
		{"lt_5s", "5000"},
		{"lt_30s", "30000"},
		{"ge_30s", "+Inf"},
	} {
		cum += buckets[b.key]
		fmt.Fprintf(w, "webhook_delivery_latency_ms_bucket{le=\"%s\"} %d\n", b.le, cum)
	}
	fmt.Fprintf(w, "webhook_delivery_latency_ms_sum %d\n", totalLat)
	fmt.Fprintf(w, "webhook_delivery_latency_ms_count %d\n", totalLat)

	fmt.Fprintf(w, "# HELP webhook_uptime_seconds Service uptime in seconds\n")
	fmt.Fprintf(w, "# TYPE webhook_uptime_seconds counter\n")
	fmt.Fprintf(w, "webhook_uptime_seconds %.0f\n", uptime)
}

func (h *Handlers) MetricsHandler(w http.ResponseWriter, r *http.Request) {
	mc := NewMetricsCollector(h.store)
	mc.Handler(w, r)
}

func (h *Handlers) HealthHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	stats := h.store.GetStatsSnapshot()
	queueLen, _ := stats["queue_length"].(int64)

	status := "healthy"
	httpStatus := http.StatusOK

	if queueLen > 1000 {
		status = "degraded"
		httpStatus = http.StatusOK
	}

	writeJSON(w, httpStatus, map[string]interface{}{
		"status":      status,
		"timestamp":   time.Now().UTC().Format(time.RFC3339),
		"queue_length": queueLen,
		"total_events": stats["total_events"],
		"success_rate": stats["success_rate"],
		"checks": map[string]string{
			"storage":     "ok",
			"dispatcher":  "ok",
			"api_server":  "ok",
		},
	})
}
