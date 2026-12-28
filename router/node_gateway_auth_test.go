package router

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/c1ayooo/4zreark/api"
)

// 节点网关的下载面必须在节点密钥鉴权之内：/api/node/binary（含 version）与
// /api/node/tools（瘦安装引导脚本自取 worker 与工具清单的通道）无 token 一律
// 401，不带 token 的请求不落库就拒绝。带合法 token 的放行走 NodeAuthMiddleware
// 的 GetNodeByToken（哈希比对，吊销/删除后 401），需要数据库，由带库门禁覆盖。
func TestNodeGatewayDownloadEndpointsRequireToken(t *testing.T) {
	dir := t.TempDir()
	gz := filepath.Join(dir, "worker-linux-amd64.gz")
	if err := os.WriteFile(gz, []byte("fake"), 0o644); err != nil {
		t.Fatal(err)
	}
	gw := SetupNodeGatewayRouter(nil, api.NewNodeBinaryHandler(gz))
	srv := httptest.NewServer(gw)
	defer srv.Close()

	paths := []string{
		"/api/node/binary",
		"/api/node/binary/version",
		"/api/node/tools",
		"/api/node/tools/gogo",
	}
	for _, p := range paths {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		body := make([]byte, 64)
		n, _ := resp.Body.Read(body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s 无 token 应 401，得到 %d（%s）", p, resp.StatusCode, body[:n])
		}
	}
}
