package wih

import (
	"strings"
	"testing"
)

func hintValues(hints []AuthHint, kind string) map[string]bool {
	out := map[string]bool{}
	for _, h := range hints {
		if h.Kind == kind {
			out[h.Value] = true
		}
	}
	return out
}

func TestExtractRoleFields(t *testing.T) {
	body := `const user={isAdmin:true,userType:2};
if (user.role==='admin' && user.permissions.includes('x')) { console.log("roles"); }
const routes=[{path:'/x',meta:{roles:['admin']}}];`
	got := ExtractRoleFields("https://app.example.com/static/app.js", body)
	vals := hintValues(got, AuthHintRoleField)
	for _, want := range []string{"isAdmin", "userType", "role", "permissions", "roles"} {
		if !vals[want] {
			t.Fatalf("missing role field %q in %+v", want, got)
		}
	}
	for _, h := range got {
		if h.Evidence == "" {
			t.Fatalf("role hint %+v missing evidence", h)
		}
	}
	// 没有权限/角色痕迹的普通 JS 不应产生线索。
	if plain := ExtractRoleFields("https://app.example.com/static/app.js", `fetch('/api/user/list').then(r=>r.json())`); len(plain) != 0 {
		t.Fatalf("plain JS produced role hints: %+v", plain)
	}
	// 数量上限。
	var big strings.Builder
	for i := 0; i < 50; i++ {
		big.WriteString("userType; isAdmin; permissions; ")
	}
	if over := ExtractRoleFields("https://app.example.com/a.js", big.String()); len(over) > maxRoleHintsPerInput {
		t.Fatalf("role hints exceed cap: %d", len(over))
	}
}

func TestExtractAdminPaths(t *testing.T) {
	body := `axios.get('/admin/user/list');
const a="/api/user/list";
const b='/console/login';
fetch('/api/v2/order');
const c='/admin/assets/app.js';
link('/manage-center/index');`
	got := ExtractAdminPaths("https://app.example.com/static/app.js", body)
	vals := hintValues(got, AuthHintAdminPath)
	for _, want := range []string{"/admin/user/list", "/console/login", "/manage-center/index"} {
		if !vals[want] {
			t.Fatalf("missing admin path %q in %+v", want, got)
		}
	}
	for _, bad := range []string{"/api/user/list", "/api/v2/order", "/admin/assets/app.js"} {
		if vals[bad] {
			t.Fatalf("non-admin/static path %q should be filtered: %+v", bad, got)
		}
	}
	if len(ExtractAdminPaths("https://app.example.com/a.js", `fetch('/api/user/list')`)) != 0 {
		t.Fatalf("plain API path should not be an admin path")
	}
}

func TestDeriveBEndHosts(t *testing.T) {
	hosts := DeriveBEndHosts("https://app.example.com/static/app.js")
	seen := map[string]bool{}
	for _, h := range hosts {
		seen[h] = true
	}
	for _, want := range []string{"admin.example.com", "manage.example.com", "console.example.com", "backend.example.com", "ops.example.com"} {
		if !seen[want] {
			t.Fatalf("expected derived host %q, got %v", want, hosts)
		}
	}
	// 目标本身是 admin 子域时不重复推导 admin.example.com。
	for _, h := range DeriveBEndHosts("https://admin.example.com/login") {
		if h == "admin.example.com" {
			t.Fatalf("current host must not be re-derived: %v", DeriveBEndHosts("https://admin.example.com/login"))
		}
	}
	// IP / localhost 不推导。
	for _, base := range []string{"http://10.0.0.5:8080/app.js", "http://localhost:3000/app.js", "https:///app.js"} {
		if got := DeriveBEndHosts(base); len(got) != 0 {
			t.Fatalf("base %q derived hosts %v, want none", base, got)
		}
	}
	// 多级公共后缀走 eTLD+1。
	if got := DeriveBEndHosts("https://app.example.co.uk/static/app.js"); len(got) == 0 || got[0] != "admin.example.co.uk" {
		t.Fatalf("expected admin.example.co.uk first, got %v", got)
	}
}

func TestExtractBEndHints(t *testing.T) {
	base := "https://app.example.com/static/app.js"
	// 仅普通 API 路径：不产生线索，也不凭空推导 B 端域名。
	if got := ExtractBEndHints(base, `fetch('/api/order/list')`); len(got) != 0 {
		t.Fatalf("plain JS must not produce B-end hints: %+v", got)
	}
	// 权限字段痕迹：role_field + admin_host，不应有 admin_path。
	got := ExtractBEndHints(base, `const user={isAdmin:true,userType:'boss'}; fetch('/api/me')`)
	role := hintValues(got, AuthHintRoleField)
	hosts := hintValues(got, AuthHintAdminHost)
	paths := hintValues(got, AuthHintAdminPath)
	if !role["isAdmin"] || !role["userType"] {
		t.Fatalf("missing role hints: %+v", got)
	}
	for _, want := range []string{"admin.example.com", "manage.example.com", "console.example.com"} {
		if !hosts[want] {
			t.Fatalf("missing derived B-end host %q: %+v", want, got)
		}
	}
	if len(paths) != 0 {
		t.Fatalf("unexpected admin path hints: %+v", paths)
	}
	// 管理端路径痕迹：admin_path + admin_host，不应有 role_field。
	got = ExtractBEndHints(base, `axios.get('/admin/user/list'); fetch('/api/list')`)
	role = hintValues(got, AuthHintRoleField)
	hosts = hintValues(got, AuthHintAdminHost)
	paths = hintValues(got, AuthHintAdminPath)
	if len(role) != 0 {
		t.Fatalf("unexpected role hints: %+v", got)
	}
	if !paths["/admin/user/list"] {
		t.Fatalf("missing admin path: %+v", got)
	}
	if !hosts["admin.example.com"] {
		t.Fatalf("missing derived admin host: %+v", got)
	}
	// 总上限。
	var big strings.Builder
	for i := 0; i < 30; i++ {
		big.WriteString("isAdmin; userType; permissions; userRole; accountType; userLevel; ")
		big.WriteString(`'/admin/p` + string(rune('a'+i)) + `'; `)
	}
	if over := ExtractBEndHints(base, big.String()); len(over) > maxAuthHintsPerInput {
		t.Fatalf("auth hints exceed cap: %d", len(over))
	}
}
