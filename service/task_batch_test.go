package service

import "testing"

// 批量层只做逐项分发：动作白名单与空集行为在此覆盖（DB 相关的状态守卫由各单任务
// 操作自带，带库用例另跑全量门禁）。
func TestBatchTaskActionUnknownAction(t *testing.T) {
	s := NewTaskService()
	ok, failed, items := s.BatchTaskAction("explode", []string{"a", "b"})
	if ok != 0 || failed != 2 || len(items) != 2 {
		t.Fatalf("want 0 ok / 2 failed, got %d/%d/%d", ok, failed, len(items))
	}
	for _, it := range items {
		if it.OK || it.Error == "" {
			t.Fatalf("unknown action must fail every item: %+v", it)
		}
	}
}

func TestBatchTaskActionEmptyIDs(t *testing.T) {
	s := NewTaskService()
	ok, failed, items := s.BatchTaskAction("pause", nil)
	if ok != 0 || failed != 0 || len(items) != 0 {
		t.Fatalf("empty ids should no-op, got %d/%d/%d", ok, failed, len(items))
	}
}

func TestBatchCruiseActionUnknownAction(t *testing.T) {
	s := NewCruiseService()
	ok, failed, items := s.BatchCruiseAction("nope", []string{"x"})
	if ok != 0 || failed != 1 || len(items) != 1 {
		t.Fatalf("want 0 ok / 1 failed, got %d/%d/%d", ok, failed, len(items))
	}
	if items[0].OK || items[0].Error == "" {
		t.Fatalf("unknown action must fail the item: %+v", items[0])
	}
}

func TestBatchCruiseActionEmptyIDs(t *testing.T) {
	s := NewCruiseService()
	ok, failed, items := s.BatchCruiseAction("run", []string{})
	if ok != 0 || failed != 0 || len(items) != 0 {
		t.Fatalf("empty ids should no-op, got %d/%d/%d", ok, failed, len(items))
	}
}
