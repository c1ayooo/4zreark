package pipeline

import "testing"

// FailModule 的三态契约：failed 覆盖 completed（defer CompleteModule 先跑）；
// 未知模块补最小记录；重复失败幂等不覆盖首个原因。
func TestFailModuleMarksRunningModuleFailed(t *testing.T) {
	pt := NewProgressTracker(1, nil)
	pt.StartModule("SubdomainScan", 3)

	pt.FailModule("SubdomainScan", "boom")
	rep := pt.GetReport()
	mp := rep.ModuleProgresses["SubdomainScan"]
	if mp == nil || mp.Status != "failed" || mp.Error != "boom" {
		t.Fatalf("want failed/boom, got %+v", mp)
	}

	// completed 先于 failed 到达（defer 顺序）也被覆盖
	pt.CompleteModule("SubdomainScan")
	pt.FailModule("SubdomainScan", "later")
	if mp := pt.GetReport().ModuleProgresses["SubdomainScan"]; mp.Status != "failed" || mp.Error != "later" {
		t.Fatalf("completed should be overwritable by failed, got %+v", mp)
	}
}

func TestFailModuleUnknownModuleCreatesRecord(t *testing.T) {
	pt := NewProgressTracker(1, nil)
	pt.FailModule("PortScan", "construct error")
	mp := pt.GetReport().ModuleProgresses["PortScan"]
	if mp == nil || mp.Status != "failed" {
		t.Fatalf("unknown module should get a minimal failed record, got %+v", mp)
	}
}

func TestFailModuleIdempotent(t *testing.T) {
	pt := NewProgressTracker(1, nil)
	pt.StartModule("Crawler", 0)
	pt.FailModule("Crawler", "first")
	pt.FailModule("Crawler", "second")
	if mp := pt.GetReport().ModuleProgresses["Crawler"]; mp.Error != "first" {
		t.Fatalf("first failure reason should stick, got %+v", mp)
	}
}
