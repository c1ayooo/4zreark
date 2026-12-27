package vulnverify

import "github.com/c1ayooo/4zreark/internal/safehttp"

// 本包测试经 httptest 打 127.0.0.1，而 pocengine 统一注入了 safehttp 安全
// 拨号器（禁回环）：置位测试接缝，仅放行环回地址，其余 SSRF 校验照常生效。
func init() { safehttp.AllowLoopbackForTests = true }
