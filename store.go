package main

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

type Config struct {
	Port            int                    `json:"port"`
	DataDir         string                 `json:"data_dir"`
	MaxRetries      int                    `json:"max_retries"`
	BaseBackoffSec  int                    `json:"base_backoff_sec"`
	MaxBackoffSec   int                    `json:"max_backoff_sec"`
	TimestampWindow int                    `json:"timestamp_window_sec"`
	JWTSecret       string                 `json:"jwt_secret"`
	AdminUser       string                 `json:"admin_user"`
	AdminPass       string                 `json:"admin_pass"`
	Sources         map[string]SourceConfig `json:"sources"`
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return defaultConfig(), nil
	}
	cfg := &Config{}
	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	applyDefaults(cfg)
	return cfg, nil
}

func defaultConfig() *Config {
	cfg := &Config{
		Port:            8080,
		DataDir:         "./data",
		MaxRetries:      6,
		BaseBackoffSec:  1,
		MaxBackoffSec:   3600,
		TimestampWindow: 300,
		JWTSecret:       "change-me-in-production-please-use-long-random-string",
		AdminUser:       "admin",
		AdminPass:       "admin123",
		Sources: map[string]SourceConfig{
			"github": {
				Secret:     "github-webhook-secret",
				SignHeader: "X-Hub-Signature-256",
				Durable:    true,
				Enabled:    true,
			},
			"stripe": {
				Secret:     "stripe-webhook-secret",
				SignHeader: "Stripe-Signature",
				Durable:    true,
				Enabled:    true,
			},
			"generic": {
				Secret:     "generic-secret",
				SignHeader: "X-Signature",
				Durable:    false,
				Enabled:    true,
			},
		},
	}
	return cfg
}

func applyDefaults(cfg *Config) {
	if cfg.Port == 0 {
		cfg.Port = 8080
	}
	if cfg.DataDir == "" {
		cfg.DataDir = "./data"
	}
	if cfg.MaxRetries == 0 {
		cfg.MaxRetries = 6
	}
	if cfg.BaseBackoffSec == 0 {
		cfg.BaseBackoffSec = 1
	}
	if cfg.MaxBackoffSec == 0 {
		cfg.MaxBackoffSec = 3600
	}
	if cfg.TimestampWindow == 0 {
		cfg.TimestampWindow = 300
	}
	if cfg.JWTSecret == "" {
		cfg.JWTSecret = "change-me-in-production-please-use-long-random-string"
	}
	if cfg.AdminUser == "" {
		cfg.AdminUser = "admin"
	}
	if cfg.AdminPass == "" {
		cfg.AdminPass = "admin123"
	}
}

type Store struct {
	mu          sync.RWMutex
	events      map[string]*Event
	eventsList  []*Event
	subscribers map[string]*Subscriber
	sources     map[string]SourceConfig
	auditLogs   []*AuditLog
	stats       *Stats
	dataDir     string
	sse         *SSEBroker

	dirty        bool
	dirtyMu      sync.Mutex
	saveQuit    chan struct{}
	saveWg      sync.WaitGroup
	saveRunning bool
}

type Stats struct {
	TotalEvents      int64
	DeliveredEvents  int64
	FailedEvents     int64
	DeadEvents       int64
	QueueLength      int64
	PerMinuteBuckets map[string]*MinuteBucket
	mu               sync.Mutex
}

type MinuteBucket struct {
	Total     int64
	Delivered int64
	Failed    int64
}

func NewStore(cfg *Config, sse *SSEBroker) *Store {
	_ = os.MkdirAll(cfg.DataDir, 0755)
	s := &Store{
		events:      make(map[string]*Event),
		eventsList:  make([]*Event, 0),
		subscribers: make(map[string]*Subscriber),
		sources:     cfg.Sources,
		auditLogs:   make([]*AuditLog, 0),
		stats: &Stats{
			PerMinuteBuckets: make(map[string]*MinuteBucket),
		},
		dataDir:  cfg.DataDir,
		sse:      sse,
		saveQuit: make(chan struct{}),
	}
	s.loadDurable()
	s.loadSubscribers()
	return s
}

func (s *Store) StartPersistence() {
	s.dirtyMu.Lock()
	if s.saveRunning {
		s.dirtyMu.Unlock()
		return
	}
	s.saveRunning = true
	s.dirtyMu.Unlock()
	s.saveWg.Add(1)
	go s.persistenceLoop()
}

func (s *Store) StopPersistence() {
	s.dirtyMu.Lock()
	if !s.saveRunning {
		s.dirtyMu.Unlock()
		return
	}
	s.saveRunning = false
	s.dirtyMu.Unlock()
	close(s.saveQuit)
	s.saveWg.Wait()
	s.Flush()
}

func (s *Store) persistenceLoop() {
	defer s.saveWg.Done()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-s.saveQuit:
			return
		case <-ticker.C:
			s.checkAndFlush()
		}
	}
}

func (s *Store) checkAndFlush() {
	s.dirtyMu.Lock()
	dirty := s.dirty
	s.dirty = false
	s.dirtyMu.Unlock()
	if dirty {
		s.doSaveDurable()
	}
}

func (s *Store) markDirty() {
	s.dirtyMu.Lock()
	s.dirty = true
	s.dirtyMu.Unlock()
}

func (s *Store) Flush() {
	s.doSaveDurable()
	s.saveSubscribers()
}

func (s *Store) loadDurable() {
	path := s.dataDir + "/events.json"
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var events []*Event
	if err := json.Unmarshal(data, &events); err != nil {
		return
	}
	for _, e := range events {
		s.events[e.ID] = e
		s.eventsList = append(s.eventsList, e)
		s.updateStats(e, false)
	}
}

func (s *Store) doSaveDurable() {
	s.mu.RLock()
	count := 0
	for _, e := range s.eventsList {
		if e.Durable {
			count++
		}
	}
	durable := make([]Event, 0, count)
	for _, e := range s.eventsList {
		if e.Durable {
			durable = append(durable, *e)
		}
	}
	s.mu.RUnlock()
	data, err := json.Marshal(durable)
	if err != nil {
		return
	}
	tmpPath := s.dataDir + "/events.json.tmp"
	if err := os.WriteFile(tmpPath, data, 0644); err != nil {
		return
	}
	_ = os.Rename(tmpPath, s.dataDir+"/events.json")
}

func (s *Store) loadSubscribers() {
	path := s.dataDir + "/subscribers.json"
	data, err := os.ReadFile(path)
	if err != nil {
		s.addDefaultSubscribers()
		return
	}
	var subscribers []*Subscriber
	if err := json.Unmarshal(data, &subscribers); err != nil {
		s.addDefaultSubscribers()
		return
	}
	for _, sub := range subscribers {
		s.subscribers[sub.ID] = sub
	}
	if len(s.subscribers) == 0 {
		s.addDefaultSubscribers()
	}
}

func (s *Store) addDefaultSubscribers() {
	now := time.Now()
	defaults := []*Subscriber{
		{
			ID:           "sub-logger-github",
			Name:         "GitHub Logger",
			Source:       "github",
			EventType:    "*",
			URL:          "http://localhost:8080/api/test/echo",
			DeliveryMode: AtLeastOnce,
			Enabled:      true,
			TimeoutMs:    5000,
			CreatedAt:    now,
			UpdatedAt:    now,
		},
		{
			ID:           "sub-logger-stripe",
			Name:         "Stripe Logger",
			Source:       "stripe",
			EventType:    "*",
			URL:          "http://localhost:8080/api/test/echo",
			DeliveryMode: AtLeastOnce,
			Enabled:      true,
			TimeoutMs:    5000,
			CreatedAt:    now,
			UpdatedAt:    now,
		},
	}
	for _, sub := range defaults {
		s.subscribers[sub.ID] = sub
	}
	s.saveSubscribers()
}

func (s *Store) saveSubscribers() {
	var list []*Subscriber
	for _, sub := range s.subscribers {
		list = append(list, sub)
	}
	data, _ := json.MarshalIndent(list, "", "  ")
	_ = os.WriteFile(s.dataDir+"/subscribers.json", data, 0644)
}

func (s *Store) AddEvent(e *Event) {
	s.mu.Lock()
	s.events[e.ID] = e
	s.eventsList = append(s.eventsList, e)
	s.mu.Unlock()
	s.updateStats(e, true)
	s.markDirty()
	s.publishEvent("event.created", e)
}

func (s *Store) UpdateEvent(e *Event) {
	s.mu.Lock()
	e.UpdatedAt = time.Now()
	s.mu.Unlock()
	s.updateStats(e, true)
	s.markDirty()
	s.publishEvent("event.updated", e)
}

func (s *Store) UpdateEventFn(id string, fn func(*Event)) (*Event, bool) {
	s.mu.Lock()
	e, ok := s.events[id]
	if !ok {
		s.mu.Unlock()
		return nil, false
	}
	fn(e)
	e.UpdatedAt = time.Now()
	s.mu.Unlock()
	s.updateStats(e, true)
	s.markDirty()
	s.publishEvent("event.updated", e)
	return e, true
}

func (s *Store) TryMarkProcessing(id string) (*Event, bool) {
	s.mu.Lock()
	e, ok := s.events[id]
	if !ok {
		s.mu.Unlock()
		return nil, false
	}
	if e.Status == StatusDead {
		s.mu.Unlock()
		return nil, false
	}
	if e.Status == StatusProcessing {
		s.mu.Unlock()
		return nil, false
	}
	if e.Status == StatusFailed && e.NextRetryAt != nil && time.Now().Before(*e.NextRetryAt) {
		s.mu.Unlock()
		return nil, false
	}
	e.Status = StatusProcessing
	e.UpdatedAt = time.Now()
	s.mu.Unlock()
	s.updateStats(e, true)
	s.markDirty()
	s.publishEvent("event.updated", e)
	return e, true
}

func (s *Store) GetEvent(id string) *Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.events[id]
}

func (s *Store) ListEvents(offset, limit int, source, status, eventType, search string) []*Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var result []*Event
	count := 0
	for i := len(s.eventsList) - 1; i >= 0; i-- {
		e := s.eventsList[i]
		if source != "" && e.Source != source {
			continue
		}
		if status != "" && string(e.Status) != status {
			continue
		}
		if eventType != "" && e.EventType != eventType && eventType != "*" {
			continue
		}
		if search != "" {
			body := string(e.RawBody)
			found := false
			for _, field := range []string{e.ID, e.Source, e.EventType, body, e.LastError} {
				if containsInsensitive(field, search) {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		if count < offset {
			count++
			continue
		}
		result = append(result, e)
		if len(result) >= limit {
			break
		}
	}
	return result
}

func (s *Store) GetEventsForRetry(now time.Time) []*Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var result []*Event
	for _, e := range s.eventsList {
		if e.Status == StatusFailed && e.NextRetryAt != nil && now.After(*e.NextRetryAt) {
			result = append(result, e)
		}
		if e.Status == StatusReceived {
			result = append(result, e)
		}
	}
	return result
}

func (s *Store) GetAllSubscribers() []*Subscriber {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var list []*Subscriber
	for _, sub := range s.subscribers {
		list = append(list, sub)
	}
	return list
}

func (s *Store) GetSubscribersForSource(source, eventType string) []*Subscriber {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var result []*Subscriber
	for _, sub := range s.subscribers {
		if !sub.Enabled {
			continue
		}
		if sub.Source != source && sub.Source != "*" {
			continue
		}
		if sub.EventType != "*" && sub.EventType != eventType {
			continue
		}
		result = append(result, sub)
	}
	return result
}

func (s *Store) GetSubscriber(id string) *Subscriber {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.subscribers[id]
}

func (s *Store) AddSubscriber(sub *Subscriber) {
	s.mu.Lock()
	sub.CreatedAt = time.Now()
	sub.UpdatedAt = time.Now()
	s.subscribers[sub.ID] = sub
	s.mu.Unlock()
	s.saveSubscribers()
}

func (s *Store) UpdateSubscriber(sub *Subscriber) {
	s.mu.Lock()
	sub.UpdatedAt = time.Now()
	s.subscribers[sub.ID] = sub
	s.mu.Unlock()
	s.saveSubscribers()
}

func (s *Store) DeleteSubscriber(id string) {
	s.mu.Lock()
	delete(s.subscribers, id)
	s.mu.Unlock()
	s.saveSubscribers()
}

func (s *Store) AddAuditLog(log *AuditLog) {
	s.mu.Lock()
	s.auditLogs = append(s.auditLogs, log)
	if len(s.auditLogs) > 10000 {
		s.auditLogs = s.auditLogs[len(s.auditLogs)-10000:]
	}
	s.mu.Unlock()
}

func (s *Store) ListAuditLogs(limit int) []*AuditLog {
	s.mu.RLock()
	defer s.mu.RUnlock()
	start := 0
	if len(s.auditLogs) > limit {
		start = len(s.auditLogs) - limit
	}
	return s.auditLogs[start:]
}

func (s *Store) updateStats(e *Event, publish bool) {
	s.stats.mu.Lock()
	s.stats.TotalEvents = int64(len(s.eventsList))
	s.stats.DeliveredEvents = 0
	s.stats.FailedEvents = 0
	s.stats.DeadEvents = 0
	s.stats.QueueLength = 0
	for _, ev := range s.eventsList {
		switch ev.Status {
		case StatusDelivered:
			s.stats.DeliveredEvents++
		case StatusFailed:
			s.stats.FailedEvents++
			s.stats.QueueLength++
		case StatusDead:
			s.stats.DeadEvents++
		case StatusReceived, StatusProcessing:
			s.stats.QueueLength++
		}
	}
	minute := e.CreatedAt.Format("2006-01-02 15:04")
	bucket, ok := s.stats.PerMinuteBuckets[minute]
	if !ok {
		bucket = &MinuteBucket{}
		s.stats.PerMinuteBuckets[minute] = bucket
	}
	switch e.Status {
	case StatusDelivered:
		bucket.Delivered++
	case StatusFailed, StatusDead:
		bucket.Failed++
	}
	bucket.Total++
	cutoff := time.Now().Add(-2 * time.Hour).Format("2006-01-02 15:04")
	for k := range s.stats.PerMinuteBuckets {
		if k < cutoff {
			delete(s.stats.PerMinuteBuckets, k)
		}
	}
	s.stats.mu.Unlock()
	if publish {
		statsData, _ := json.Marshal(map[string]interface{}{
			"type": "stats.updated",
			"data": s.GetStatsSnapshot(),
		})
		s.sse.Publish(statsData)
	}
}

func (s *Store) GetStatsSnapshot() map[string]interface{} {
	s.stats.mu.Lock()
	defer s.stats.mu.Unlock()
	successRate := 0.0
	total := s.stats.DeliveredEvents + s.stats.FailedEvents + s.stats.DeadEvents
	if total > 0 {
		successRate = float64(s.stats.DeliveredEvents) / float64(total) * 100
	}
	perMinute := make(map[string]*MinuteBucket)
	for k, v := range s.stats.PerMinuteBuckets {
		perMinute[k] = v
	}
	return map[string]interface{}{
		"total_events":     s.stats.TotalEvents,
		"delivered_events": s.stats.DeliveredEvents,
		"failed_events":    s.stats.FailedEvents,
		"dead_events":      s.stats.DeadEvents,
		"queue_length":     s.stats.QueueLength,
		"success_rate":     successRate,
		"per_minute":       perMinute,
	}
}

func (s *Store) publishEvent(typ string, e *Event) {
	update := EventUpdate{Type: typ, Event: e}
	data, _ := json.Marshal(update)
	s.sse.Publish(data)
}

func (s *Store) GetSources() map[string]SourceConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := make(map[string]SourceConfig, len(s.sources))
	for k, v := range s.sources {
		cp[k] = v
	}
	return cp
}
