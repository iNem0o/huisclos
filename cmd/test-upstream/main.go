// Command test-upstream is a deliberately small, non-production test fixture.
// Its second listener exposes counters ONLY to the isolated test harness.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// stream serves the long-lived fixtures used by the streaming qualification:
// an echo tunnel after a WebSocket-style upgrade and an endless SSE response.
// The per-request write deadline of the server is lifted for these only.
func stream(w http.ResponseWriter, r *http.Request) bool {
	switch r.URL.Path {
	case "/stream/ws":
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "upgrade required", http.StatusUpgradeRequired)
			return true
		}
		conn, buffered, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return true
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Time{})
		_, _ = buffered.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = buffered.Flush()
		_, _ = io.Copy(conn, buffered)
		return true
	case "/stream/sse":
		controller := http.NewResponseController(w)
		_ = controller.SetWriteDeadline(time.Time{})
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		for i := 0; ; i++ {
			if _, err := fmt.Fprintf(w, "data: %d\n\n", i); err != nil || controller.Flush() != nil {
				return true
			}
			select {
			case <-r.Context().Done():
				return true
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
	return false
}

func main() {
	var requests atomic.Uint64
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if stream(w, r) {
			return
		}
		// The body digest lets tests prove the exact bytes reached the upstream.
		body, _ := io.ReadAll(io.LimitReader(r.Body, 16<<20))
		digest := sha256.Sum256(body)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"method": r.Method, "path": r.URL.Path, "headers": r.Header,
			"body_sha256": hex.EncodeToString(digest[:]), "body_length": len(body),
		})
	})
	control := http.NewServeMux()
	control.HandleFunc("GET /__test/count", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]uint64{"requests": requests.Load()})
	})
	go func() {
		server := &http.Server{Addr: ":8081", Handler: control, ReadHeaderTimeout: 5 * time.Second}
		log.Fatal(server.ListenAndServe())
	}()
	server := &http.Server{Addr: ":8080", Handler: app, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second}
	log.Fatal(server.ListenAndServe())
}
