package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"
)

type Dispatcher struct {
	store      *Store
	config     *Config
	httpClient *http.Client
	queue      chan *Event
	wg         sync.WaitGroup
	quit       chan struct{}
}

func NewDispatcher(store *Store, cfg *Config) *Dispatcher {
	return &Dispatcher{
		store:  store,
		config: cfg,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
				MaxIdleConns:    100,
				IdleConnTimeout: 90 * time.Second,
			},
		},
		queue: make(chan *Event, 10000),
		quit:  make(chan struct{}),
	}
}

func (d *Dispatcher) Start() {
	go d.processLoop()
	go d.retryScheduler()
}

func (d *Dispatcher) Stop() {
	close(d.quit)
	d.wg.Wait()
}

func (d *Dispatcher) processLoop() {
	for {
		select {
		case <-d.quit:
			return
		case e := <-d.queue:
			d.wg.Add(1)
			go d.deliverEvent(e)
		}
	}
}

func (d *Dispatcher) retryScheduler() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-d.quit:
			return
		case <-ticker.C:
			now := time.Now()
			events := d.store.GetEventsForRetry(now)
			for _, e := range events {
				d.Enqueue(e)
			}
		}
	}
}

func (d *Dispatcher) Enqueue(e *Event) bool {
	evt, ok := d.store.TryMarkProcessing(e.ID)
	if !ok {
		return false
	}

	select {
	case d.queue <- evt:
		return true
	default:
		d.store.UpdateEventFn(e.ID, func(ev *Event) {
			if ev.RetryCount > 0 {
				ev.Status = StatusFailed
			} else {
				ev.Status = StatusReceived
			}
		})
		return false
	}
}

func (d *Dispatcher) deliverEvent(e *Event) {
	defer d.wg.Done()

	subs := d.store.GetSubscribersForSource(e.Source, e.EventType)
	if len(subs) == 0 {
		d.store.UpdateEventFn(e.ID, func(ev *Event) {
			ev.Status = StatusDelivered
			now := time.Now()
			ev.DeliveredAt = &now
		})
		return
	}

	allSuccess := true
	var lastErr string
	deliveryLog := make([]DeliveryEntry, 0, len(subs))

	for _, sub := range subs {
		if !evaluateJSONPath(e.Payload, sub.JSONPath) {
			continue
		}

		success, errStr, statusCode, duration := d.deliverToSubscriber(e, sub)

		entry := DeliveryEntry{
			Timestamp:  time.Now(),
			Subscriber: sub.ID,
			URL:        sub.URL,
			StatusCode: statusCode,
			Success:    success,
			Error:      errStr,
			DurationMs: duration,
		}
		deliveryLog = append(deliveryLog, entry)

		if !success {
			allSuccess = false
			lastErr = errStr

			if sub.DeliveryMode == AtMostOnce {
				continue
			}
		}
	}

	_, _ = d.store.UpdateEventFn(e.ID, func(ev *Event) {
		ev.DeliveryLog = append(ev.DeliveryLog, deliveryLog...)
		now := time.Now()
		if allSuccess {
			ev.Status = StatusDelivered
			ev.DeliveredAt = &now
			ev.LastError = ""
			ev.NextRetryAt = nil
		} else {
			ev.RetryCount++
			ev.LastError = lastErr
			if ev.RetryCount >= d.config.MaxRetries {
				ev.Status = StatusDead
				ev.FailedAt = &now
				ev.NextRetryAt = nil
			} else {
				ev.Status = StatusFailed
				ev.FailedAt = &now
				backoff := exponentialBackoff(ev.RetryCount, d.config.BaseBackoffSec, d.config.MaxBackoffSec)
				next := now.Add(backoff)
				ev.NextRetryAt = &next
			}
		}
	})
}

func (d *Dispatcher) deliverToSubscriber(e *Event, sub *Subscriber) (bool, string, int, int64) {
	start := time.Now()
	timeoutMs := sub.TimeoutMs
	if timeoutMs == 0 {
		timeoutMs = 10000
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeoutMs)*time.Millisecond)
	defer cancel()

	headers := make(map[string]string)
	for k, v := range sub.Headers {
		headers[k] = v
	}
	if _, ok := headers["Content-Type"]; !ok {
		headers["Content-Type"] = "application/json"
	}
	headers["X-Webhook-Event-ID"] = e.ID
	headers["X-Webhook-Source"] = e.Source
	headers["X-Webhook-Event-Type"] = e.EventType
	headers["X-Webhook-Retry-Count"] = string(rune(e.RetryCount + '0'))

	body := e.RawBody
	if len(body) == 0 {
		body, _ = json.Marshal(e.Payload)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", sub.URL, bytes.NewReader(body))
	if err != nil {
		return false, "create_request: " + err.Error(), 0, time.Since(start).Milliseconds()
	}

	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := d.httpClient.Do(req)
	duration := time.Since(start).Milliseconds()
	if err != nil {
		return false, "do_request: " + err.Error(), 0, duration
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(resp.Body)

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return true, "", resp.StatusCode, duration
	}

	errMsg := "status: " + resp.Status
	if len(respBody) > 0 {
		errMsg += ", body: " + truncate(string(respBody), 500)
	}

	return false, errMsg, resp.StatusCode, duration
}

func (d *Dispatcher) RetryDeadEvent(id string) bool {
	evt, ok := d.store.UpdateEventFn(id, func(ev *Event) {
		ev.RetryCount = 0
		ev.Status = StatusReceived
		ev.FailedAt = nil
		ev.DeliveredAt = nil
		ev.LastError = ""
		ev.NextRetryAt = nil
		ev.DeliveryLog = nil
	})
	if !ok {
		return false
	}
	return d.Enqueue(evt)
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}
