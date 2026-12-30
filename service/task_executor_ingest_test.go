package service

import (
	"context"
	"reflect"
	"testing"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/scanner/scope"
	"github.com/c1ayooo/4zreark/service/pipeline"
)

// newIngestTestRun 构造一条只够 handleResult 用的 streamRun（纯内存，不连库）。
func newIngestTestRun(t *testing.T, targets ...string) *streamRun {
	t.Helper()
	task := &models.Task{
		ID: oid.NewObjectID(), ProjectID: 1, Type: models.TaskTypeCollection,
		Targets: targets, TargetType: "domain",
	}
	ctx := context.Background()
	return &streamRun{
		e:                NewTaskExecutor(0),
		ctx:              ctx,
		task:             task,
		taskScope:        scope.NewWithDeny(targets, nil),
		scanPipe:         pipeline.NewStreamingPipeline(ctx, task, &pipeline.PipelineConfig{}),
		cdnInfo:          map[string]string{},
		learningSubRoots: map[string]map[string]bool{},
		learningPaths:    map[string]struct{}{},
		prevStatus:       map[string]string{},
	}
}

// 回归：流水线指纹模块识别出的技术栈与规则名必须随资产记录进资产域。
//
// 此前 case AssetHttp / SubdomainResult 在并入前显式 rec.Tech = nil，注释声称由
// 「探活复核（VerifyService.ApplyToSite）」补写 fingerprint_hits 与 sites.tech。但探活侧
// 的规则加载器只取条件树规则，而库内规则全部是 expression-only，Match 恒 0 命中——
// 两条写入链各断一环，叠加成 fingerprint_hits 恒 0 行、sites.tech 恒空、
// tech_status 恒 pending（done 的唯一来源是与指纹无关的 Auth-Portal 打标）。
// scan_results 落了 technologies / fingerprints 两份，丢的只是资产域这一份。
func TestHandleResultKeepsFingerprintForIngest(t *testing.T) {
	t.Run("AssetHttp", func(t *testing.T) {
		run := newIngestTestRun(t, "example.com")
		res, skip := run.handleResult(pipeline.AssetHttp{
			Host: "www.example.com", IP: "1.2.3.4", Port: "443",
			URL: "https://www.example.com", StatusCode: 200, Title: "示例站",
			Technologies: []string{"openresty", "nginx"},
			Fingerprints: []string{"openresty", "nginx"},
		})
		if skip || res == nil {
			t.Fatalf("AssetHttp 应产出结果记录，skip=%v res=%v", skip, res)
		}
		if len(run.assetRecords) != 1 {
			t.Fatalf("资产域应并入 1 条记录，实际 %d", len(run.assetRecords))
		}
		rec := run.assetRecords[0]
		if !reflect.DeepEqual(rec.Tech, []string{"openresty", "nginx"}) {
			t.Fatalf("RawRecord.Tech 应保留流水线识别结果，实际 %v", rec.Tech)
		}
		if !reflect.DeepEqual(rec.Fingerprints, []string{"openresty", "nginx"}) {
			t.Fatalf("RawRecord.Fingerprints 应携带规则名（ImportRecords 按 name 映射 rule_id），实际 %v", rec.Fingerprints)
		}
		// 结果页那份不受影响（回灌路径靠它把存量补回资产域）
		if got := res.Data["technologies"]; !reflect.DeepEqual(got, []string{"openresty", "nginx"}) {
			t.Fatalf("scan_results.technologies = %v", got)
		}
		if got := res.Data["fingerprints"]; !reflect.DeepEqual(got, []string{"openresty", "nginx"}) {
			t.Fatalf("scan_results.fingerprints = %v", got)
		}
	})

	t.Run("SubdomainResult", func(t *testing.T) {
		run := newIngestTestRun(t, "example.com")
		if _, skip := run.handleResult(pipeline.SubdomainResult{
			Host: "sub.example.com", Domain: "example.com", RootDomain: "example.com",
			URL: "https://sub.example.com", StatusCode: 200, Title: "子域", IPs: []string{"1.2.3.5"},
			Technologies: []string{"Nginx"},
		}); skip {
			t.Fatal("SubdomainResult 不应被跳过")
		}
		if len(run.assetRecords) != 1 {
			t.Fatalf("资产域应并入 1 条记录，实际 %d", len(run.assetRecords))
		}
		rec := run.assetRecords[0]
		if !reflect.DeepEqual(rec.Tech, []string{"Nginx"}) {
			t.Fatalf("子域分支 RawRecord.Tech 应保留技术栈，实际 %v", rec.Tech)
		}
		if len(rec.Fingerprints) != 0 {
			t.Fatalf("子域结果没有规则名字段，Fingerprints 应为空（ImportRecords 回退用 Tech），实际 %v", rec.Fingerprints)
		}
		// 证据里的 tech 与 Tech 同源
		if got, _ := rec.Evidence["tech"].([]string); !reflect.DeepEqual(got, []string{"Nginx"}) {
			t.Fatalf("evidence.tech = %v", got)
		}
	})

	t.Run("AssetHttp 无指纹不造空项", func(t *testing.T) {
		run := newIngestTestRun(t, "example.com")
		run.handleResult(pipeline.AssetHttp{
			Host: "plain.example.com", URL: "https://plain.example.com", StatusCode: 200,
		})
		if len(run.assetRecords) != 1 {
			t.Fatalf("资产域应并入 1 条记录，实际 %d", len(run.assetRecords))
		}
		rec := run.assetRecords[0]
		if len(rec.Tech) != 0 || len(rec.Fingerprints) != 0 {
			t.Fatalf("无指纹的站点不应带空切片，tech=%v fp=%v", rec.Tech, rec.Fingerprints)
		}
	})

	t.Run("越界主机不并入", func(t *testing.T) {
		run := newIngestTestRun(t, "example.com")
		run.handleResult(pipeline.AssetHttp{
			Host: "evil.other.net", URL: "https://evil.other.net", StatusCode: 200,
			Technologies: []string{"nginx"},
		})
		if len(run.assetRecords) != 0 {
			t.Fatalf("授权边界外的主机不得进资产域，实际 %d 条", len(run.assetRecords))
		}
	})
}
