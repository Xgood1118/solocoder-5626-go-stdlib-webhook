package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"net"
	"net/http"
	"strings"
	"time"
)

func containsInsensitive(s, substr string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(substr))
}

func generateUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x",
		b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

func getClientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		parts := strings.Split(xff, ",")
		if len(parts) > 0 {
			return strings.TrimSpace(parts[0])
		}
	}
	if xrip := r.Header.Get("X-Real-IP"); xrip != "" {
		return xrip
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func computeHMACSHA256(body []byte, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func verifySignature(signature string, body []byte, secret string) bool {
	expected := computeHMACSHA256(body, secret)
	sig := strings.ToLower(signature)
	if !strings.HasPrefix(sig, "sha256=") {
		sig = "sha256=" + sig
	}
	return subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) == 1
}

func verifyStripeSignature(signature string, body []byte, secret string) bool {
	parts := strings.Split(signature, ",")
	var timestamp string
	var sigs []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if strings.HasPrefix(p, "t=") {
			timestamp = strings.TrimPrefix(p, "t=")
		} else if strings.HasPrefix(p, "v1=") {
			sigs = append(sigs, strings.TrimPrefix(p, "v1="))
		}
	}
	if timestamp == "" || len(sigs) == 0 {
		return false
	}
	signedPayload := timestamp + "." + string(body)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signedPayload))
	expected := hex.EncodeToString(mac.Sum(nil))
	for _, sig := range sigs {
		if subtle.ConstantTimeCompare([]byte(sig), []byte(expected)) == 1 {
			return true
		}
	}
	return false
}

func getTimestampFromHeader(r *http.Request) (time.Time, bool) {
	ts := r.Header.Get("X-Timestamp")
	if ts == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		if unix, err := time.Parse("20060102150405", ts); err == nil {
			return unix, true
		}
		return time.Time{}, false
	}
	return t, true
}

func isIPWhitelisted(ip string, whitelist []string) bool {
	if len(whitelist) == 0 {
		return true
	}
	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		return false
	}
	for _, allowed := range whitelist {
		if strings.Contains(allowed, "/") {
			_, cidr, err := net.ParseCIDR(allowed)
			if err == nil && cidr.Contains(parsedIP) {
				return true
			}
			continue
		}
		if allowed == ip {
			return true
		}
		if parsed := net.ParseIP(allowed); parsed != nil && parsed.Equal(parsedIP) {
			return true
		}
	}
	return false
}

func exponentialBackoff(attempt, baseSec, maxSec int) time.Duration {
	sleepSec := baseSec
	for i := 0; i < attempt; i++ {
		sleepSec *= 2
		if sleepSec > maxSec {
			sleepSec = maxSec
			break
		}
	}
	jitter := time.Duration(rand.Intn(1000)) * time.Millisecond
	return time.Duration(sleepSec)*time.Second + jitter
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func extractEventType(payload json.RawMessage, source string) string {
	var obj map[string]interface{}
	if err := json.Unmarshal(payload, &obj); err != nil {
		return "unknown"
	}
	if ev, ok := obj["event_type"].(string); ok {
		return ev
	}
	if ev, ok := obj["type"].(string); ok {
		return ev
	}
	if ev, ok := obj["action"].(string); ok {
		return ev
	}
	if source == "github" {
		if ev, ok := obj["headers"].(map[string]interface{}); ok {
			if e, ok := ev["X-GitHub-Event"].(string); ok {
				return e
			}
		}
	}
	if ref, ok := obj["object_attributes"].(map[string]interface{}); ok {
		if s, ok := ref["action"].(string); ok {
			return s
		}
	}
	return "unknown"
}

func evaluateJSONPath(payload json.RawMessage, path string) bool {
	if path == "" {
		return true
	}
	var data interface{}
	if err := json.Unmarshal(payload, &data); err != nil {
		return false
	}
	return simpleJSONPathMatch(data, path)
}

func simpleJSONPathMatch(data interface{}, path string) bool {
	parts := strings.Split(strings.Trim(path, "$. "), ".")
	current := data
	for _, part := range parts {
		if part == "" {
			continue
		}
		if m, ok := current.(map[string]interface{}); ok {
			val, exists := m[part]
			if !exists {
				return false
			}
			current = val
		} else {
			return false
		}
	}
	switch v := current.(type) {
	case bool:
		return v
	case string:
		return v != "" && v != "false" && v != "0"
	case float64:
		return v != 0
	case nil:
		return false
	default:
		return true
	}
}
