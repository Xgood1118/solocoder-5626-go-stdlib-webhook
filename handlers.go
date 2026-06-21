package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type Handlers struct {
	store      *Store
	dispatcher *Dispatcher
	config     *Config
	jwt        *JWTManager
	sse        *SSEBroker
}

func NewHandlers(store *Store, dispatcher *Dispatcher, cfg *Config, jwt *JWTManager, sse *SSEBroker) *Handlers {
	return &Handlers{
		store:      store,
		dispatcher: dispatcher,
		config:     cfg,
		jwt:        jwt,
		sse:        sse,
	}
}

func (h *Handlers) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/login", h.jwt.LoginHandler(h.config, h.store))

	adminAuth := h.jwt.AuthMiddleware
	mux.HandleFunc("/api/events", adminAuth(h.ListEventsHandler))
	mux.HandleFunc("/api/events/", adminAuth(h.EventDetailHandler))
	mux.HandleFunc("/api/events/retry/", adminAuth(h.RetryEventHandler))
	mux.HandleFunc("/api/events/retry-dead-all", adminAuth(h.RetryAllDeadHandler))

	mux.HandleFunc("/api/subscribers", adminAuth(h.ListSubscribersHandler))
	mux.HandleFunc("/api/subscribers/", adminAuth(h.SubscriberDetailHandler))

	mux.HandleFunc("/api/audit-logs", adminAuth(h.ListAuditLogsHandler))
	mux.HandleFunc("/api/sources", adminAuth(h.ListSourcesHandler))
	mux.HandleFunc("/api/stats", adminAuth(h.StatsHandler))

	mux.HandleFunc("/api/events/stream", h.SSEHandler)

	mux.HandleFunc("/webhooks/inbound/", h.WebhookInboundHandler)

	mux.HandleFunc("/api/test/echo", h.TestEchoHandler)

	mux.HandleFunc("/metrics", h.MetricsHandler)
	mux.HandleFunc("/health", h.HealthHandler)
}

func (h *Handlers) WebhookInboundHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	path := strings.TrimPrefix(r.URL.Path, "/webhooks/inbound/")
	source := strings.Split(path, "/")[0]
	if source == "" {
		writeError(w, http.StatusBadRequest, "source required")
		return
	}

	sources := h.store.GetSources()
	srcCfg, ok := sources[source]
	if !ok {
		writeError(w, http.StatusNotFound, "unknown source: "+source)
		return
	}
	if !srcCfg.Enabled {
		writeError(w, http.StatusForbidden, "source disabled")
		return
	}

	clientIP := getClientIP(r)
	if len(srcCfg.IPWhitelist) > 0 && !isIPWhitelisted(clientIP, srcCfg.IPWhitelist) {
		writeError(w, http.StatusForbidden, "ip not whitelisted")
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "failed to read body")
		return
	}
	defer r.Body.Close()

	if ts, ok := getTimestampFromHeader(r); ok {
		window := time.Duration(h.config.TimestampWindow) * time.Second
		diff := time.Since(ts)
		if diff > window || diff < -window {
			writeError(w, http.StatusForbidden, "timestamp outside allowed window")
			return
		}
	}

	sigHeaderName := srcCfg.SignHeader
	if sigHeaderName == "" {
		sigHeaderName = "X-Signature"
	}
	signature := r.Header.Get(sigHeaderName)
	if signature == "" {
		signature = r.Header.Get("X-Hub-Signature-256")
	}
	if signature != "" && srcCfg.Secret != "" {
		valid := false
		if source == "stripe" {
			valid = verifyStripeSignature(signature, body, srcCfg.Secret)
		} else {
			valid = verifySignature(signature, body, srcCfg.Secret)
		}
		if !valid {
			h.store.AddAuditLog(&AuditLog{
				ID:         generateUUID(),
				Timestamp:  time.Now(),
				User:       "system",
				Action:     "signature_verification_failed",
				Resource:   "webhook",
				ResourceID: source,
				ClientIP:   clientIP,
				Details:    map[string]string{"reason": "invalid signature"},
			})
			writeError(w, http.StatusForbidden, "invalid signature")
			return
		}
	}

	headers := make(map[string]string)
	for k, v := range r.Header {
		if len(v) > 0 {
			headers[k] = v[0]
		}
	}

	var payload json.RawMessage = body
	if !json.Valid(body) {
		wrapped := map[string]interface{}{"raw": string(body)}
		payload, _ = json.Marshal(wrapped)
	}

	eventType := r.Header.Get("X-GitHub-Event")
	if eventType == "" {
		eventType = r.Header.Get("X-Stripe-Signature")
	}
	if eventType == "" {
		eventType = extractEventType(payload, source)
	}

	now := time.Now()
	event := &Event{
		ID:           generateUUID(),
		Source:       source,
		EventType:    eventType,
		Payload:      payload,
		RawBody:      body,
		Headers:      headers,
		Status:       StatusReceived,
		Durable:      srcCfg.Durable,
		CreatedAt:    now,
		UpdatedAt:    now,
		DeliveryMode: AtLeastOnce,
		DeliveryLog:  make([]DeliveryEntry, 0),
		ClientIP:     clientIP,
	}

	h.store.AddEvent(event)
	h.dispatcher.Enqueue(event)

	writeJSON(w, http.StatusAccepted, map[string]interface{}{
		"id":     event.ID,
		"status": event.Status,
	})
}

func (h *Handlers) ListEventsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit == 0 {
		limit = 50
	}
	if limit > 500 {
		limit = 500
	}

	source := r.URL.Query().Get("source")
	status := r.URL.Query().Get("status")
	eventType := r.URL.Query().Get("event_type")
	search := r.URL.Query().Get("search")

	events := h.store.ListEvents(offset, limit, source, status, eventType, search)
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"total":  len(events),
		"offset": offset,
		"limit":  limit,
		"items":  events,
	})
}

func (h *Handlers) EventDetailHandler(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/events/")
	id = strings.Split(id, "/")[0]

	e := h.store.GetEvent(id)
	if e == nil {
		writeError(w, http.StatusNotFound, "event not found")
		return
	}

	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, e)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *Handlers) RetryEventHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	id := strings.TrimPrefix(r.URL.Path, "/api/events/retry/")
	id = strings.Split(id, "/")[0]

	e := h.store.GetEvent(id)
	if e == nil {
		writeError(w, http.StatusNotFound, "event not found")
		return
	}

	user := r.Header.Get("X-User")
	h.store.AddAuditLog(&AuditLog{
		ID:         generateUUID(),
		Timestamp:  time.Now(),
		User:       user,
		Action:     "event_retry",
		Resource:   "event",
		ResourceID: id,
		ClientIP:   getClientIP(r),
	})

	h.dispatcher.RetryDeadEvent(id)
	writeJSON(w, http.StatusOK, map[string]string{"status": "retrying", "id": id})
}

func (h *Handlers) RetryAllDeadHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	events := h.store.ListEvents(0, 10000, "", "dead", "", "")
	count := 0
	for _, e := range events {
		if h.dispatcher.RetryDeadEvent(e.ID) {
			count++
		}
	}

	user := r.Header.Get("X-User")
	h.store.AddAuditLog(&AuditLog{
		ID:        generateUUID(),
		Timestamp: time.Now(),
		User:      user,
		Action:    "retry_all_dead",
		Resource:  "events",
		Details:   map[string]int{"count": count},
		ClientIP:  getClientIP(r),
	})

	writeJSON(w, http.StatusOK, map[string]int{"retried": count})
}

func (h *Handlers) ListSubscribersHandler(w http.ResponseWriter, r *http.Request) {
	user := r.Header.Get("X-User")
	switch r.Method {
	case http.MethodGet:
		subs := h.store.GetAllSubscribers()
		writeJSON(w, http.StatusOK, map[string]interface{}{"items": subs})
	case http.MethodPost:
		var sub Subscriber
		if err := json.NewDecoder(r.Body).Decode(&sub); err != nil {
			writeError(w, http.StatusBadRequest, "invalid body: "+err.Error())
			return
		}
		if sub.ID == "" {
			sub.ID = "sub-" + generateUUID()[:8]
		}
		if sub.DeliveryMode == "" {
			sub.DeliveryMode = AtLeastOnce
		}
		if sub.TimeoutMs == 0 {
			sub.TimeoutMs = 10000
		}
		h.store.AddSubscriber(&sub)
		h.store.AddAuditLog(&AuditLog{
			ID:         generateUUID(),
			Timestamp:  time.Now(),
			User:       user,
			Action:     "subscriber_create",
			Resource:   "subscriber",
			ResourceID: sub.ID,
			Details:    sub,
			ClientIP:   getClientIP(r),
		})
		writeJSON(w, http.StatusCreated, sub)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *Handlers) SubscriberDetailHandler(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/subscribers/")
	id = strings.Split(id, "/")[0]
	user := r.Header.Get("X-User")

	sub := h.store.GetSubscriber(id)
	if sub == nil {
		writeError(w, http.StatusNotFound, "subscriber not found")
		return
	}

	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, sub)
	case http.MethodPut, http.MethodPatch:
		var updates Subscriber
		if err := json.NewDecoder(r.Body).Decode(&updates); err != nil {
			writeError(w, http.StatusBadRequest, "invalid body")
			return
		}
		updates.ID = id
		if updates.Name == "" {
			updates.Name = sub.Name
		}
		if updates.Source == "" {
			updates.Source = sub.Source
		}
		if updates.EventType == "" {
			updates.EventType = sub.EventType
		}
		if updates.URL == "" {
			updates.URL = sub.URL
		}
		if updates.DeliveryMode == "" {
			updates.DeliveryMode = sub.DeliveryMode
		}
		if updates.TimeoutMs == 0 {
			updates.TimeoutMs = sub.TimeoutMs
		}
		updates.Headers = sub.Headers
		if updates.JSONPath == "" {
			updates.JSONPath = sub.JSONPath
		}
		h.store.UpdateSubscriber(&updates)
		h.store.AddAuditLog(&AuditLog{
			ID:         generateUUID(),
			Timestamp:  time.Now(),
			User:       user,
			Action:     "subscriber_update",
			Resource:   "subscriber",
			ResourceID: id,
			Details:    updates,
			ClientIP:   getClientIP(r),
		})
		writeJSON(w, http.StatusOK, updates)
	case http.MethodDelete:
		h.store.DeleteSubscriber(id)
		h.store.AddAuditLog(&AuditLog{
			ID:         generateUUID(),
			Timestamp:  time.Now(),
			User:       user,
			Action:     "subscriber_delete",
			Resource:   "subscriber",
			ResourceID: id,
			ClientIP:   getClientIP(r),
		})
		writeJSON(w, http.StatusOK, map[string]string{"status": "deleted"})
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (h *Handlers) ListAuditLogsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	logs := h.store.ListAuditLogs(1000)
	writeJSON(w, http.StatusOK, map[string]interface{}{"items": logs})
}

func (h *Handlers) ListSourcesHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	sources := h.store.GetSources()
	result := make([]map[string]interface{}, 0)
	for name, cfg := range sources {
		hasSecret := cfg.Secret != ""
		result = append(result, map[string]interface{}{
			"name":        name,
			"enabled":     cfg.Enabled,
			"durable":     cfg.Durable,
			"sign_header": cfg.SignHeader,
			"has_secret":  hasSecret,
			"ip_count":    len(cfg.IPWhitelist),
		})
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"items": result})
}

func (h *Handlers) StatsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, h.store.GetStatsSnapshot())
}

func (h *Handlers) SSEHandler(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("Access-Control-Allow-Origin", "*")

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}

	ch := h.sse.Subscribe()
	defer h.sse.Unsubscribe(ch)

	notify := r.Context().Done()
	go func() {
		<-notify
		h.sse.Unsubscribe(ch)
	}()

	initData, _ := json.Marshal(map[string]interface{}{
		"type": "stats.updated",
		"data": h.store.GetStatsSnapshot(),
	})
	w.Write([]byte("data: " + string(initData) + "\n\n"))
	flusher.Flush()

	for {
		select {
		case msg, ok := <-ch:
			if !ok {
				return
			}
			w.Write([]byte("data: " + string(msg) + "\n\n"))
			flusher.Flush()
		case <-notify:
			return
		}
	}
}

func (h *Handlers) TestEchoHandler(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	defer r.Body.Close()

	headers := make(map[string]string)
	for k, v := range r.Header {
		if len(v) > 0 {
			headers[k] = v[0]
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"method":  r.Method,
		"url":     r.URL.String(),
		"headers": headers,
		"body":    string(body),
	})
}
