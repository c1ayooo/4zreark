package dnsres

// 泛解析判定：对根域的随机子域做多次解析，命中达到阈值即判泛解析。
// 为什么不引现成方案：subfinder / amass 等的 wildcard 判定都绑各自的枚举器与
// 解析池实现（AGENTS §2 规则 13 已核对过）；这里只需要「给定根域判一次」的
// 纯函数，直接挂在自带解析池上成本最低。

import (
	"context"
	"fmt"
)

// ResolveFound 判定一个名字是否解析出记录（A/AAAA/CNAME 任一即算有）。
// NXDOMAIN / 无记录返回 false；探测本身失败（超时、服务器故障）返回 error。
type ResolveFound func(ctx context.Context, name string) (bool, error)

// IsWildcardWith 用注入的解析函数做泛解析判定（纯函数，便于测试）。
// probes 次探测中至少 atLeast 次解析出记录才判泛解析；全部探测都失败时
// 返回 error，调用方应按「未知」处理（放行并短缓存），绝不能当非泛解析，
// 否则解析器抖动会把真泛解析放进枚举，垃圾数据就是这么回来的。
func IsWildcardWith(ctx context.Context, root string, probes, atLeast int, resolve ResolveFound) (bool, error) {
	if root == "" {
		return false, fmt.Errorf("空根域")
	}
	if probes < 1 || atLeast < 1 {
		return false, fmt.Errorf("探测次数与阈值必须 ≥1")
	}
	found, errored := 0, 0
	for i := 0; i < probes; i++ {
		ok, err := resolve(ctx, fmt.Sprintf("%s.%s", randomLabel(), root))
		if err != nil {
			errored++
			continue
		}
		if ok {
			found++
		}
	}
	if errored == probes {
		return false, fmt.Errorf("泛解析探测全部失败（%d/%d）", errored, probes)
	}
	return found >= atLeast, nil
}

// IsWildcard 用默认判定参数（3 次探测、至少 2 次命中）跑本包解析池。
// NXDOMAIN 是有效应答不是错误（Resolve 的口径），所以 found 只看非 NXDOMAIN。
func (p *Pool) IsWildcard(ctx context.Context, root string) (bool, error) {
	return IsWildcardWith(ctx, root, 3, 2, func(ctx context.Context, name string) (bool, error) {
		answer, err := p.Resolve(ctx, name)
		if err != nil {
			return false, err
		}
		return answer != nil && !answer.NXDomain && len(answer.IPs) > 0, nil
	})
}
