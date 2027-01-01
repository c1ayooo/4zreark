package router

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestServeFrontendOnlyFallsBackForReadRequests(t *testing.T) {
	gin.SetMode(gin.TestMode)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>spa-shell</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "assets", "app.js"), []byte("console.log('ok')"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ZRE_FRONTEND_DIST", dir)
	r := gin.New()
	serveFrontend(r)

	cases := []struct {
		name       string
		method     string
		path       string
		wantStatus int
		wantBody   string
	}{
		{"SPA GET", http.MethodGet, "/assets", http.StatusOK, "spa-shell"},
		{"SPA HEAD", http.MethodHead, "/projects/1", http.StatusOK, ""},
		{"static file", http.MethodGet, "/static/assets/app.js", http.StatusOK, "console.log"},
		{"write to SPA path rejected", http.MethodPost, "/assets", http.StatusMethodNotAllowed, "method not allowed"},
		{"HEAD on unknown api rejected", http.MethodHead, "/api/tasks", http.StatusNotFound, ""},
		{"unknown api POST", http.MethodPost, "/api/unknown", http.StatusNotFound, "not found"},
		{"api root", http.MethodGet, "/api", http.StatusNotFound, "not found"},
		{"missing static asset not SPA", http.MethodGet, "/static/assets/missing.js", http.StatusNotFound, "not found"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(tc.method, tc.path, nil)
			r.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d, body=%q", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantBody != "" && !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Fatalf("body %q does not contain %q", rec.Body.String(), tc.wantBody)
			}
			if rec.Code == http.StatusMethodNotAllowed && rec.Header().Get("Allow") != "GET, HEAD" {
				t.Fatalf("Allow header = %q", rec.Header().Get("Allow"))
			}
		})
	}
}
