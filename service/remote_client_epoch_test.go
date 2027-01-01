package service

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNodeTaskIDFromPath(t *testing.T) {
	cases := []struct{ path, want string }{
		{"/api/node/tasks/64b7a1f0c2d3e4f5a6b7c8d9", "64b7a1f0c2d3e4f5a6b7c8d9"},
		{"/api/node/tasks/task-1/results?x=1", "task-1"},
		{"/api/node/tasks/task-1/claim", "task-1"},
		{"/api/node/tools", ""},
		{"/api/node/tasks/", ""},
	}
	for _, c := range cases {
		if got := nodeTaskIDFromPath(c.path); got != c.want {
			t.Errorf("nodeTaskIDFromPath(%q)=%q want %q", c.path, got, c.want)
		}
	}
}

func TestRemoteClientSendsTaskEpochHeader(t *testing.T) {
	var gotEpoch, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEpoch = r.Header.Get("X-ZRE-Task-Epoch")
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"message":"ok","data":{}}`))
	}))
	defer srv.Close()

	client := NewRemoteClient(srv.URL, "node-token", "", "")
	ctx := context.Background()
	if err := client.call(ctx, http.MethodGet, "/api/node/tasks/t1", nil, nil); err != nil {
		t.Fatalf("initial call: %v", err)
	}
	if gotEpoch != "" {
		t.Fatalf("epoch header should be absent before binding, got %q", gotEpoch)
	}
	client.SetTaskEpoch("t1", 7)
	if err := client.call(ctx, http.MethodPost, "/api/node/tasks/t1/results", map[string]any{"results": []any{}}, nil); err != nil {
		t.Fatalf("bound call: %v", err)
	}
	if gotEpoch != "7" {
		t.Fatalf("t1 epoch header = %q, want 7 (path=%s)", gotEpoch, gotPath)
	}
	if err := client.call(ctx, http.MethodGet, "/api/node/tasks/t2", nil, nil); err != nil {
		t.Fatalf("other task call: %v", err)
	}
	if gotEpoch != "" {
		t.Fatalf("epoch header leaked to other task: %q", gotEpoch)
	}
	// 旧 scan_done 只允许清自己的代际。
	client.SetTaskEpoch("t1", 8)
	client.ClearTaskEpoch("t1", 7)
	if err := client.call(ctx, http.MethodGet, "/api/node/tasks/t1", nil, nil); err != nil {
		t.Fatalf("call after stale clear: %v", err)
	}
	if gotEpoch != "8" {
		t.Fatalf("stale clear removed newer epoch, got %q", gotEpoch)
	}
	client.ClearTaskEpoch("t1", 8)
	if err := client.call(ctx, http.MethodGet, "/api/node/tasks/t1", nil, nil); err != nil {
		t.Fatalf("call after clear: %v", err)
	}
	if gotEpoch != "" {
		t.Fatalf("epoch header not cleared: %q", gotEpoch)
	}
}

func TestRemoteClientConflictIsStaleEpoch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"code":409,"message":"stale epoch"}`))
	}))
	defer srv.Close()
	client := NewRemoteClient(srv.URL, "node-token", "", "")
	client.SetTaskEpoch("t1", 9)
	err := client.call(context.Background(), http.MethodPut, "/api/node/tasks/t1/touch", nil, nil)
	if !errors.Is(err, ErrTaskEpochStale) {
		t.Fatalf("409 should map to ErrTaskEpochStale, got %v", err)
	}
}
