package main

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

//go:embed dashboard.html
var dashboardFS embed.FS

func main() {
	cfgPath := "config.json"
	if len(os.Args) > 1 {
		cfgPath = os.Args[1]
	}

	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	if err := os.MkdirAll(cfg.DataDir, 0755); err != nil {
		log.Fatalf("Failed to create data dir: %v", err)
	}

	sse := NewSSEBroker()
	store := NewStore(cfg, sse)
	dispatcher := NewDispatcher(store, cfg)
	jwt := NewJWTManager(cfg.JWTSecret)
	handlers := NewHandlers(store, dispatcher, cfg, jwt, sse)

	mux := http.NewServeMux()
	handlers.RegisterRoutes(mux)

	registerDashboardRoute(mux)

	addr := fmt.Sprintf(":%d", cfg.Port)
	server := &http.Server{
		Addr:         addr,
		Handler:      mux,
		ReadTimeout:  60 * time.Second,
		WriteTimeout: 60 * time.Second,
		IdleTimeout:  120 * time.Second,
	}

	dispatcher.Start()
	store.StartPersistence()

	go func() {
		log.Printf("Webhook service starting on %s", addr)
		log.Printf("  Dashboard:      http://localhost:%d/dashboard", cfg.Port)
		log.Printf("  Webhook entry:  http://localhost:%d/webhooks/inbound/{source}", cfg.Port)
		log.Printf("  Metrics:        http://localhost:%d/metrics", cfg.Port)
		log.Printf("  Health:         http://localhost:%d/health", cfg.Port)
		log.Printf("  Admin user:     %s / %s", cfg.AdminUser, cfg.AdminPass)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Server failed: %v", err)
		}
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	<-quit

	log.Println("Shutting down gracefully...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	log.Println("Stopping HTTP server...")
	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("HTTP server shutdown error: %v", err)
	}

	log.Println("Waiting for dispatcher queue to drain...")
	dispatcher.Stop()

	log.Println("Persisting durable data...")
	store.StopPersistence()

	log.Println("Shutdown complete.")
}

func registerDashboardRoute(mux *http.ServeMux) {
	dashboardHTML, err := fs.ReadFile(dashboardFS, "dashboard.html")
	if err != nil {
		log.Fatalf("Failed to read dashboard.html: %v", err)
	}

	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Write(dashboardHTML)
	})
}
