package kernel

// hunt_test.go：定向检索的离线单测——检索器 / 落库 / 等待全部注入，不打网络、
// 不连库，不靠 sleep（AGENTS §6.4）。

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/c1ayooo/4zrecon/intel"
)

// fakeSearcher 按调用顺序返回预设结果，并记录查过的 CVE。
type fakeSearcher struct {
	calls []string
	plan  map[string][]intel.PoC
	errs  map[string]error
	// seqErr 让第 i 次调用（1 起）返回错误，优先级高于 errs / plan。
	seqErr map[int]error
}

func (f *fakeSearcher) SearchPoCs(_ context.Context, cveID string) ([]intel.PoC, error) {
	f.calls = append(f.calls, cveID)
	if err, ok := f.seqErr[len(f.calls)]; ok {
		return nil, err
	}
	if err, ok := f.errs[cveID]; ok {
		return nil, err
	}
	return f.plan[cveID], nil
}

// fakeStore 记录写入的线索；storeErr 非空时写入失败。
type fakeStore struct {
	saved    []intel.PoC
	storeErr error
}

func (f *fakeStore) UpsertPoC(_ context.Context, p intel.PoC) error {
	if f.storeErr != nil {
		return f.storeErr
	}
	f.saved = append(f.saved, p)
	return nil
}

// recWait 记录等待时长并即时返回。
type recWait struct{ ds []time.Duration }

func (w *recWait) wait(_ context.Context, d time.Duration) error {
	w.ds = append(w.ds, d)
	return nil
}

func cveSeq(n int) []string {
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("CVE-2026-%04d", i))
	}
	return out
}

func TestHuntPoCsLooksUpEveryCVEAndPaces(t *testing.T) {
	fs := &fakeSearcher{plan: map[string][]intel.PoC{
		"CVE-2026-0001": {{CVEID: "CVE-2026-0001", URL: "https://github.com/a/b"}},
		"CVE-2026-0002": {}, // 没查到也算查过
	}}
	// 小写带空白 → 归一；重复编号跳过；非法编号与空串跳过。
	in := []string{" cve-2026-0001 ", "CVE-2026-0001", "not-a-cve", "", "CVE-2026-0002"}
	st := &fakeStore{}
	w := &recWait{}
	res, err := huntPoCs(context.Background(), st, fs, in, w.wait)
	if err != nil {
		t.Fatalf("huntPoCs: %v", err)
	}
	if res.Looked != 2 || res.Found != 1 || res.Failed != 0 || res.Stopped != "" {
		t.Fatalf("结果不符: %+v", res)
	}
	if want := []string{"CVE-2026-0001", "CVE-2026-0002"}; !reflect.DeepEqual(res.Done, want) {
		t.Fatalf("Done = %v, want %v", res.Done, want)
	}
	// 节流只发生在两次查询之间：2 次查询 1 次等待，每次 huntPace。
	if !reflect.DeepEqual(w.ds, []time.Duration{huntPace}) {
		t.Fatalf("等待序列 = %v, want [%v]", w.ds, huntPace)
	}
	if len(st.saved) != 1 {
		t.Fatalf("应写入 1 条线索: %+v", st.saved)
	}
}

func TestHuntPoCsStopsOnRateLimit(t *testing.T) {
	fs := &fakeSearcher{
		plan:   map[string][]intel.PoC{},
		seqErr: map[int]error{2: &intel.RateLimited{RetryAfter: 60 * time.Second}},
	}
	res, err := huntPoCs(context.Background(), &fakeStore{}, fs, cveSeq(5), (&recWait{}).wait)
	if err != nil {
		t.Fatalf("huntPoCs: %v", err)
	}
	// 被限速的那个不算失败、也不进 Done；后面的不再查。
	if res.Stopped != "rate_limited" || res.Failed != 0 || len(fs.calls) != 2 {
		t.Fatalf("限速应收工: %+v calls=%v", res, fs.calls)
	}
	if !reflect.DeepEqual(res.Done, []string{"CVE-2026-0000"}) {
		t.Fatalf("Done = %v", res.Done)
	}
}

func TestHuntPoCsGivesUpAfterMaxFailures(t *testing.T) {
	fs := &fakeSearcher{seqErr: map[int]error{}}
	for i := 1; i <= huntMaxFailures+3; i++ {
		fs.seqErr[i] = errors.New("github api status 403: forbidden")
	}
	res, err := huntPoCs(context.Background(), &fakeStore{}, fs, cveSeq(huntMaxFailures+3), (&recWait{}).wait)
	if err != nil {
		t.Fatalf("huntPoCs: %v", err)
	}
	// 累计失败超过上限的那一次之后收工：查了 huntMaxFailures+1 次，全部记为已处理。
	if res.Stopped != "failing" || res.Failed != huntMaxFailures+1 || len(fs.calls) != huntMaxFailures+1 {
		t.Fatalf("失败超限应收工: %+v calls=%d", res, len(fs.calls))
	}
	if len(res.Done) != huntMaxFailures+1 {
		t.Fatalf("失败过的 CVE 也应进 Done: %v", res.Done)
	}
}

func TestHuntPoCsStopsWhenWaitFails(t *testing.T) {
	fs := &fakeSearcher{plan: map[string][]intel.PoC{}}
	res, err := huntPoCs(context.Background(), &fakeStore{}, fs, cveSeq(5), func(context.Context, time.Duration) error {
		return context.DeadlineExceeded
	})
	if err != nil || res.Stopped != "budget" || res.Looked != 1 || len(fs.calls) != 1 {
		t.Fatalf("等待被取消应按预算收工: %+v err=%v calls=%d", res, err, len(fs.calls))
	}
}

func TestHuntPoCsStopsWhenContextDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := huntPoCs(ctx, &fakeStore{}, &fakeSearcher{}, []string{"CVE-2026-0001"}, (&recWait{}).wait)
	if err != nil || res.Stopped != "budget" || len(res.Done) != 0 {
		t.Fatalf("ctx 已取消应立即收工: %+v err=%v", res, err)
	}
}

func TestHuntPoCsStoreErrorIsHard(t *testing.T) {
	fs := &fakeSearcher{plan: map[string][]intel.PoC{"CVE-2026-0001": {{URL: "https://github.com/a/b"}}}}
	_, err := huntPoCs(context.Background(), &fakeStore{storeErr: errors.New("db down")}, fs,
		[]string{"CVE-2026-0001"}, (&recWait{}).wait)
	if err == nil || !strings.Contains(err.Error(), "写入 PoC 线索失败") {
		t.Fatalf("线索落库失败应返回带上下文的错误: %v", err)
	}
}
