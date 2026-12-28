//go:build !linux

package api

import "testing"

// 非 Linux 平台没有 /proc，观察者空转：相关用例在 newEgressFixture 里已按
// 平台跳过，这里只为保住全平台可编译。
func startFakeRemKiller(t *testing.T, marker string) {}
