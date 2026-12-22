package dashboard

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"nexus-tunnel/pkg/core"
	"nexus-tunnel/pkg/failover"
)

//go:embed ui/*
var uiFS embed.FS

type StatusProvider func() failover.TelemetrySnapshot

type Server struct {
	listenAddr string
	authToken  string
	bus        *core.EventBus
	resetMgr   *core.ResetManager
	getStatus  StatusProvider
	upgrader   websocket.Upgrader
}

func NewServer(listenAddr, authToken string, bus *core.EventBus, resetMgr *core.ResetManager, getStatus StatusProvider) *Server {
	return &Server{
		listenAddr: listenAddr,
		authToken:  authToken,
		bus:        bus,
		resetMgr:   resetMgr,
		getStatus:  getStatus,
		upgrader: websocket.Upgrader{
			CheckOrigin: func(r *http.Request) bool {
				origin := r.Header.Get("Origin")
				if origin == "" {
					return true
				}
				u, err := url.Parse(origin)
				if err != nil {
					return false
				}
				return strings.EqualFold(u.Host, r.Host)
			},
		},
	}
}

func (s *Server) Start(ctx context.Context) error {
	mux := http.NewServeMux()
	subUI, _ := fs.Sub(uiFS, "ui")
	mux.Handle("/", http.FileServer(http.FS(subUI)))
	mux.HandleFunc("/api/status", s.withAuth(s.handleStatus))
	mux.HandleFunc("/api/events", s.withAuth(s.handleEvents))
	mux.HandleFunc("/api/reset", s.withAuth(s.handleReset))
	mux.HandleFunc("/ws", s.withAuth(s.handleWS))

	srv := &http.Server{
		Addr:              s.listenAddr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()

	err := srv.ListenAndServe()
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func (s *Server) withAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.authToken != "" {
			want := []byte(s.authToken)
			bearer := []byte(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
			qToken := []byte(r.URL.Query().Get("token"))
			okBearer := subtle.ConstantTimeCompare(bearer, want) == 1
			okQuery := subtle.ConstantTimeCompare(qToken, want) == 1
			if !okBearer && !okQuery {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		next(w, r)
	}
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.getStatus())
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(s.bus.History())
}

func (s *Server) handleReset(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	restoreOS := r.URL.Query().Get("restore_os") == "true"
	errs := s.resetMgr.ExecuteFullReset(restoreOS)
	msgs := make([]string, 0, len(errs))
	for _, e := range errs {
		msgs = append(msgs, e.Error())
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok", "os_restored": restoreOS, "errors": msgs})
}

func (s *Server) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := s.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	subID, evCh := s.bus.Subscribe()
	defer s.bus.Unsubscribe(subID)

	tk := time.NewTicker(2 * time.Second)
	defer tk.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case ev, ok := <-evCh:
			if !ok {
				return
			}
			if err := conn.WriteJSON(map[string]any{"kind": "event", "data": ev}); err != nil {
				return
			}
		case <-tk.C:
			if err := conn.WriteJSON(map[string]any{"kind": "snapshot", "data": s.getStatus()}); err != nil {
				return
			}
		}
	}
}
