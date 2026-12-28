package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/c1ayooo/4zreark/models"
	"github.com/c1ayooo/4zreark/oid"
	"github.com/c1ayooo/4zreark/repo"
)

// create_task 幂等的单测：数据层换成 fakeTaskStore（隔离 DB），时钟换成 stubClock（不靠 sleep）。
// fakeTaskStore.creates 每次调用 CreateTask 加一，即一个入队的任务——
// 「重复创建不得二次入队」直接数它。

// fakeTaskStore 替换 create_task 幂等路径的数据层。
type fakeTaskStore struct {
	mu        sync.Mutex
	creates   int // CreateTask 被调用的次数 = 入队任务数
	tasks     map[string]*models.Task
	failNext  int           // 接下来多少次 CreateTask 返回错误（模拟落库失败）
	lookupErr error         // 非 nil：GetTaskByID 返回它（模拟回查失败）
	block     chan struct{} // 非 nil：CreateTask 阻塞到它关闭（模拟慢创建）
	entered   chan struct{} // 非 nil：CreateTask 进入后关闭一次，测试据此知道已进入创建中
	enteredDo sync.Once
	// persistAs 非空：CreateTask 像分阶段采集计划（CollectionPlanService.CreatePlan）那样
	// 落库一份置为该状态的副本，传进去的任务指针不会带回这个状态（状态仍是空串）。
	persistAs models.TaskStatus
}

func (f *fakeTaskStore) CreateTask(task *models.Task) error {
	f.mu.Lock()
	f.creates++
	block, entered := f.block, f.entered
	persistAs := f.persistAs
	f.mu.Unlock()
	if entered != nil {
		f.enteredDo.Do(func() { close(entered) })
	}
	if block != nil {
		<-block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext > 0 {
		f.failNext--
		return errors.New("库不可用")
	}
	task.ID = oid.NewObjectID()
	if persistAs != "" {
		stored := *task
		stored.Status = persistAs
		f.tasks[task.ID.Hex()] = &stored
		return nil
	}
	task.Status = models.TaskStatusPending
	f.tasks[task.ID.Hex()] = task
	return nil
}

func (f *fakeTaskStore) GetTaskByID(taskID string) (*models.Task, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lookupErr != nil {
		return nil, f.lookupErr
	}
	task, ok := f.tasks[taskID]
	if !ok {
		return nil, fmt.Errorf("任务不存在: %w", repo.ErrNotFound)
	}
	return task, nil
}

func (f *fakeTaskStore) Creates() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.creates
}

func (f *fakeTaskStore) FailNext(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failNext = n
}

func (f *fakeTaskStore) SetLookupErr(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookupErr = err
}

func (f *fakeTaskStore) SetPersistStatus(status models.TaskStatus) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.persistAs = status
}

func (f *fakeTaskStore) SetStatus(taskID string, status models.TaskStatus) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if task, ok := f.tasks[taskID]; ok {
		task.Status = status
	}
}

func (f *fakeTaskStore) Delete(taskID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.tasks, taskID)
}

// stubClock 是可手动拨动的时钟。
type stubClock struct{ t time.Time }

func (c *stubClock) Now() time.Time          { return c.t }
func (c *stubClock) Advance(d time.Duration) { c.t = c.t.Add(d) }

// stubTaskCreates 给 create_task 换上干净的幂等缓存（可控时钟）与假数据层，测试结束还原。
func stubTaskCreates(t *testing.T) (*taskCreateCache, *stubClock, *fakeTaskStore) {
	t.Helper()
	clock := &stubClock{t: time.Unix(1_700_000_000, 0)}
	cache := newTaskCreateCache()
	cache.now = clock.Now
	store := &fakeTaskStore{tasks: map[string]*models.Task{}}
	prevCache, prevStore := mcpTaskCreates, mcpTaskStoreFor
	mcpTaskCreates = cache
	mcpTaskStoreFor = func(*MCPService) mcpTaskStore { return store }
	t.Cleanup(func() { mcpTaskCreates, mcpTaskStoreFor = prevCache, prevStore })
	return cache, clock, store
}

// createTaskReq 是一次 create_task 调用。key 一律是「全部项目」的 tasks:write key，
// 目标归属校验因此不查库。
type createTaskReq struct {
	projectID int64
	taskType  string
	targets   []string
	force     bool
	name      string
}

func newCreateTaskReq(taskType string, targets ...string) createTaskReq {
	return createTaskReq{projectID: 1, taskType: taskType, targets: targets, name: "幂等测试"}
}

func (r createTaskReq) raw() json.RawMessage {
	args := map[string]any{
		"project_id": r.projectID, "type": r.taskType, "targets": r.targets,
		"target_type": "domain", "force": r.force,
	}
	if r.name != "" {
		args["name"] = r.name
	}
	b, err := json.Marshal(args)
	if err != nil {
		panic(err)
	}
	return b
}

func (r createTaskReq) callWithContext(s *MCPService, ctx context.Context) *mcpToolResult {
	return s.createTask(ctx, &repo.APIKey{ID: 1, Scopes: []string{ScopeTasksWrite}}, r.raw())
}

func (r createTaskReq) call(s *MCPService) *mcpToolResult {
	return r.callWithContext(s, context.Background())
}

// created 断言调用成功，并按 agent 在线路上看到的样子（JSON 往返）取出结构化结果。
func created(t *testing.T, res *mcpToolResult) map[string]any {
	t.Helper()
	if res.IsError {
		t.Fatalf("create_task 不应报错: %s", res.Content[0].Text)
	}
	body, err := wireBody(res.StructuredContent)
	if err != nil {
		t.Fatalf("create_task 结构化结果应为对象: %v", err)
	}
	return body
}

// wireBody 把结构化结果按 JSON 往返一次：返回体在进程内是 int64 / TaskStatus，
// agent 拿到的是数字 / 字符串，断言要对齐后者。
func wireBody(v any) (map[string]any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, err
	}
	return body, nil
}

func taskIDOf(t *testing.T, body map[string]any) string {
	t.Helper()
	id, _ := body["task_id"].(string)
	if id == "" {
		t.Fatalf("返回体缺少 task_id: %v", body)
	}
	return id
}

// 同目标同类型：第二次调用命中，返回既有任务且 CreateTask 只调用一次（不二次入队）。
// 顺序、大小写、首尾空白、重复项不同的目标集合算同一个。
func TestMCPCreateTaskSameTargetsHitsDuplicate(t *testing.T) {
	s := NewMCPService()
	_, _, store := stubTaskCreates(t)

	first := created(t, newCreateTaskReq("port_scan", "Example.com", "1.1.1.1").call(s))
	if first["duplicate"] != false || taskIDOf(t, first) != first["id"] {
		t.Fatalf("首次创建应 duplicate=false 且 task_id 与 id 同值: %v", first)
	}
	if first["status"] != string(models.TaskStatusPending) || first["targets"] != float64(2) || first["project_id"] != float64(1) {
		t.Fatalf("首次创建的返回体字段不对: %v", first)
	}

	second := created(t, newCreateTaskReq("port_scan", " 1.1.1.1 ", "example.COM", "example.com").call(s))
	if second["duplicate"] != true || taskIDOf(t, second) != taskIDOf(t, first) || second["id"] != first["task_id"] {
		t.Fatalf("同目标同类型应命中既有任务: first=%v second=%v", first, second)
	}
	if n := store.Creates(); n != 1 {
		t.Fatalf("重复调用不得二次创建入队，CreateTask 应为 1 次，实际 %d", n)
	}
	if note, _ := second["note"].(string); !strings.Contains(note, "未重复创建") || !strings.Contains(note, "start_task") {
		t.Fatalf("命中提示应说明未重复创建并指出下一步，实际 %q", note)
	}
}

// 不同目标不命中；类型、项目任一不同也各建各的——幂等键由三者共同决定。
func TestMCPCreateTaskDifferentTargetsMiss(t *testing.T) {
	s := NewMCPService()
	_, _, store := stubTaskCreates(t)

	otherProject := newCreateTaskReq("port_scan", "a.com")
	otherProject.projectID = 2
	cases := []struct {
		name string
		req  createTaskReq
	}{
		{"基准", newCreateTaskReq("port_scan", "a.com")},
		{"目标不同", newCreateTaskReq("port_scan", "b.com")},
		{"多一个目标（另一个集合）", newCreateTaskReq("port_scan", "a.com", "b.com")},
		{"类型不同", newCreateTaskReq("vuln_scan", "a.com")},
		{"资产组不同", otherProject},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		body := created(t, c.req.call(s))
		id := taskIDOf(t, body)
		if body["duplicate"] != false || seen[id] {
			t.Fatalf("「%s」不应命中，应创建新任务: %v", c.name, body)
		}
		seen[id] = true
	}
	if n := store.Creates(); n != len(cases) {
		t.Fatalf("各不相同的请求应各建一个任务，CreateTask 应为 %d 次，实际 %d", len(cases), n)
	}
}

// 过期后不命中：窗口从创建成功起算，边界前一纳秒仍命中，到点即过期并被下一次写入清扫。
func TestMCPCreateTaskExpiredMiss(t *testing.T) {
	s := NewMCPService()
	cache, clock, store := stubTaskCreates(t)
	req := newCreateTaskReq("port_scan", "a.com")

	first := taskIDOf(t, created(t, req.call(s)))
	clock.Advance(taskCreateIdempotencyTTL - time.Nanosecond)
	if edge := created(t, req.call(s)); edge["duplicate"] != true || taskIDOf(t, edge) != first {
		t.Fatalf("窗口内最后一纳秒仍应命中: %v", edge)
	}
	clock.Advance(time.Nanosecond)
	after := created(t, req.call(s))
	if after["duplicate"] != false || taskIDOf(t, after) == first {
		t.Fatalf("窗口过期后应重新创建: %v", after)
	}
	if n := store.Creates(); n != 2 {
		t.Fatalf("过期后应再创建一次，CreateTask 应为 2 次，实际 %d", n)
	}

	cache.mu.Lock()
	size := len(cache.entries)
	cache.mu.Unlock()
	if size != 1 {
		t.Fatalf("过期项应随下一次写入被清扫，缓存应只剩新建的 1 项，实际 %d", size)
	}
}

// force=true 跳过查重：窗口内对同目标再建一个任务；创建成功后幂等键指向新任务，
// 之后的普通调用命中新任务而不是旧的。
func TestMCPCreateTaskForceSkipsIdempotency(t *testing.T) {
	s := NewMCPService()
	_, _, store := stubTaskCreates(t)
	req := newCreateTaskReq("port_scan", "a.com")

	first := taskIDOf(t, created(t, req.call(s)))
	forcedReq := req
	forcedReq.force = true
	forced := created(t, forcedReq.call(s))
	if forced["duplicate"] != false || taskIDOf(t, forced) == first {
		t.Fatalf("force=true 应跳过查重新建任务: first=%s forced=%v", first, forced)
	}
	again := created(t, req.call(s))
	if again["duplicate"] != true || taskIDOf(t, again) != taskIDOf(t, forced) {
		t.Fatalf("force 创建后幂等键应指向新任务: %v", again)
	}
	if n := store.Creates(); n != 2 {
		t.Fatalf("force 应恰好多建一个任务，CreateTask 应为 2 次，实际 %d", n)
	}
}

// force 只跳过幂等，不跳过参数校验与项目边界。
func TestMCPCreateTaskForceStillValidates(t *testing.T) {
	s := NewMCPService()
	_, _, store := stubTaskCreates(t)
	created(t, newCreateTaskReq("port_scan", "a.com").call(s))

	noName := newCreateTaskReq("port_scan", "a.com")
	noName.force, noName.name = true, ""
	if res := noName.call(s); !res.IsError || !strings.Contains(res.Content[0].Text, "name 必填") {
		t.Fatalf("force=true 也应被参数校验拒绝，实际 %+v", res)
	}

	// 绑定项目的 key 访问别的项目：在幂等之前就被项目边界拒绝
	bound := int64(1)
	cross := newCreateTaskReq("port_scan", "a.com")
	cross.projectID, cross.force = 2, true
	key := &repo.APIKey{ID: 2, Scopes: []string{ScopeTasksWrite}, ProjectID: &bound}
	if res := s.createTask(context.Background(), key, cross.raw()); !res.IsError {
		t.Fatalf("绑定资产组的 key 跨资产组建任务应被拒，实际 %+v", res)
	}
	if n := store.Creates(); n != 1 {
		t.Fatalf("被拒的请求不得创建任务，CreateTask 应为 1 次，实际 %d", n)
	}
}

// 校验排在幂等之前：命中与否都不影响「不合法的请求必被拒」，拒绝的请求也不碰幂等缓存。
func TestMCPCreateTaskValidationBeforeIdempotency(t *testing.T) {
	s := NewMCPService()
	cache, _, store := stubTaskCreates(t)
	created(t, newCreateTaskReq("port_scan", "a.com").call(s))

	noName := newCreateTaskReq("port_scan", "a.com")
	noName.name = ""
	if res := noName.call(s); !res.IsError || !strings.Contains(res.Content[0].Text, "name 必填") {
		t.Fatalf("同参但缺 name 的请求应被参数校验拒绝，而不是命中重复: %+v", res)
	}
	if n := store.Creates(); n != 1 {
		t.Fatalf("被拒的请求不得创建任务，CreateTask 应为 1 次，实际 %d", n)
	}
	cache.mu.Lock()
	size := len(cache.entries)
	cache.mu.Unlock()
	if size != 1 {
		t.Fatalf("被拒的请求不应改动幂等缓存，应仍只有 1 项，实际 %d", size)
	}
}

// 命中时带回既有任务的真实状态，提示随状态变化。
func TestMCPCreateTaskDuplicateReflectsStatus(t *testing.T) {
	s := NewMCPService()
	_, _, store := stubTaskCreates(t)
	req := newCreateTaskReq("port_scan", "a.com")
	first := taskIDOf(t, created(t, req.call(s)))

	for _, c := range []struct {
		status models.TaskStatus
		want   string
	}{
		{models.TaskStatusRunning, "wait_task"},
		{models.TaskStatusPaused, "resume_task"},
		{models.TaskStatusCompleted, "force=true"},
		{models.TaskStatusCancelled, "force=true"},
	} {
		store.SetStatus(first, c.status)
		body := created(t, req.call(s))
		if body["status"] != string(c.status) || taskIDOf(t, body) != first {
			t.Fatalf("命中应带回既有任务的真实状态 %s: %v", c.status, body)
		}
		if note, _ := body["note"].(string); !strings.Contains(note, c.want) {
			t.Fatalf("状态 %s 的提示应提到 %s，实际 %q", c.status, c.want, note)
		}
	}
	if n := store.Creates(); n != 1 {
		t.Fatalf("CreateTask 应为 1 次，实际 %d", n)
	}
}

// 命中的既有任务已被删除：窗口内没有可比对的任务，照常创建，而不是把一个失效的 ID 交给 agent。
func TestMCPCreateTaskDuplicateButDeletedCreatesAgain(t *testing.T) {
	s := NewMCPService()
	cache, _, store := stubTaskCreates(t)
	req := newCreateTaskReq("port_scan", "a.com")
	first := taskIDOf(t, created(t, req.call(s)))

	store.Delete(first)
	second := created(t, req.call(s))
	if second["duplicate"] != false || taskIDOf(t, second) == first {
		t.Fatalf("既有任务已删除应重新创建: %v", second)
	}
	if n := store.Creates(); n != 2 {
		t.Fatalf("CreateTask 应为 2 次，实际 %d", n)
	}
	cache.mu.Lock()
	size := len(cache.entries)
	cache.mu.Unlock()
	if size != 1 {
		t.Fatalf("作废的键应被新任务替换，缓存应只有 1 项，实际 %d", size)
	}
}

// 命中但回查失败（库抖动）：按命中处理并带回缓存的 task_id，不冒险二次入队。
func TestMCPCreateTaskDuplicateLookupFailureKeepsHit(t *testing.T) {
	s := NewMCPService()
	_, _, store := stubTaskCreates(t)
	req := newCreateTaskReq("port_scan", "a.com")
	first := taskIDOf(t, created(t, req.call(s)))

	store.SetLookupErr(errors.New("连接超时"))
	second := created(t, req.call(s))
	if second["duplicate"] != true || taskIDOf(t, second) != first {
		t.Fatalf("回查失败时仍应按命中处理: %v", second)
	}
	if note, _ := second["note"].(string); !strings.Contains(note, "get_task") {
		t.Fatalf("回查失败的提示应让 agent 用 get_task 查看，实际 %q", note)
	}
	// 状态读不回来就是未知（JSON null），不能拿 pending 冒充——agent 会据此去调 start_task。
	if second["status"] != nil {
		t.Fatalf("回查失败时 status 应为 null（未知），实际 %v", second["status"])
	}
	if n := store.Creates(); n != 1 {
		t.Fatalf("回查失败不得触发二次创建，CreateTask 应为 1 次，实际 %d", n)
	}
}

// 新建任务的 status 取自落库后的那一行：type=collection 走分阶段计划时，父任务一落库就是
// running（入参指针不带回这个状态），要如实返回并提示 wait_task，而不是 pending ＋「调 start_task」。
func TestMCPCreateTaskReflectsPersistedStatus(t *testing.T) {
	s := NewMCPService()
	_, _, store := stubTaskCreates(t)
	store.SetPersistStatus(models.TaskStatusRunning)

	body := created(t, newCreateTaskReq("collection", "a.com").call(s))
	if body["duplicate"] != false || body["status"] != string(models.TaskStatusRunning) || body["project_id"] != float64(1) {
		t.Fatalf("新建任务应带回落库后的 running 状态: %v", body)
	}
	note, _ := body["note"].(string)
	if !strings.Contains(note, "wait_task") || !strings.Contains(note, "已在执行") || strings.Contains(note, "调用 start_task 后才会执行") {
		t.Fatalf("running 任务的提示应让 agent 等待而不是再启动，实际 %q", note)
	}
	if n := store.Creates(); n != 1 {
		t.Fatalf("CreateTask 应为 1 次，实际 %d", n)
	}

	// 创建成功但读不回落库行（库抖动）：状态未知给 null，提示先用 get_task 查看，创建本身不报错。
	store.SetLookupErr(errors.New("连接超时"))
	unknown := created(t, newCreateTaskReq("collection", "b.com").call(s))
	if unknown["duplicate"] != false {
		t.Fatalf("读不回落库行不应影响创建结果: %v", unknown)
	}
	if unknown["status"] != nil {
		t.Fatalf("状态读不回来应为 null（未知），实际 %v", unknown["status"])
	}
	if note, _ := unknown["note"].(string); !strings.Contains(note, "get_task") || strings.Contains(note, "调用 start_task 后才会执行") {
		t.Fatalf("状态未知的提示应让 agent 先用 get_task 查看，实际 %q", note)
	}
}

// 创建失败要撤销占位：否则同参的重试会被一个指向空任务的占位挡住。
func TestMCPCreateTaskFailedCreateReleasesReservation(t *testing.T) {
	s := NewMCPService()
	_, _, store := stubTaskCreates(t)
	req := newCreateTaskReq("port_scan", "a.com")

	store.FailNext(1)
	if res := req.call(s); !res.IsError || !strings.Contains(res.Content[0].Text, "创建任务失败") {
		t.Fatalf("创建失败应报错，实际 %+v", res)
	}
	retry := created(t, req.call(s))
	if retry["duplicate"] != false {
		t.Fatalf("创建失败后同参重试应重新创建，而不是命中空占位: %v", retry)
	}
	if n := store.Creates(); n != 2 {
		t.Fatalf("CreateTask 应为 2 次（失败 1 次 + 成功 1 次），实际 %d", n)
	}
}

type createTaskOutcome struct {
	body map[string]any
	err  string
}

// runCreateTask 在协程里发一次 create_task，结果经缓冲通道返回。
func runCreateTask(s *MCPService, req createTaskReq, ctx context.Context) <-chan createTaskOutcome {
	ch := make(chan createTaskOutcome, 1)
	go func() {
		res := req.callWithContext(s, ctx)
		if res.IsError {
			ch <- createTaskOutcome{err: res.Content[0].Text}
			return
		}
		body, err := wireBody(res.StructuredContent)
		if err != nil {
			ch <- createTaskOutcome{err: "结构化结果不是合法对象: " + err.Error()}
			return
		}
		ch <- createTaskOutcome{body: body}
	}()
	return ch
}

// awaitOutcome 取结果；实现卡死时在 10 秒后判失败，而不是挂住整个测试包。
func awaitOutcome(t *testing.T, ch <-chan createTaskOutcome, who string) createTaskOutcome {
	t.Helper()
	select {
	case o := <-ch:
		return o
	case <-time.After(10 * time.Second):
		t.Fatalf("%s 未返回", who)
		return createTaskOutcome{}
	}
}

// blockCreateTask 让假数据层的 CreateTask 阻塞，返回放行函数与「已进入创建中」信号。
func blockCreateTask(store *fakeTaskStore) (release chan struct{}, entered chan struct{}) {
	release, entered = make(chan struct{}), make(chan struct{})
	store.mu.Lock()
	store.block, store.entered = release, entered
	store.mu.Unlock()
	return release, entered
}

// 并发的同参调用只有一个真正创建：后到的等它结束后拿回同一个任务（duplicate=true）。
func TestMCPCreateTaskConcurrentSameParamsCreateOnce(t *testing.T) {
	s := NewMCPService()
	_, _, store := stubTaskCreates(t)
	release, entered := blockCreateTask(store)
	req := newCreateTaskReq("port_scan", "a.com")

	creator := runCreateTask(s, req, context.Background())
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("创建请求未进入 CreateTask")
	}
	late := runCreateTask(s, req, context.Background()) // 同参请求在创建完成前到达
	close(release)

	a := awaitOutcome(t, creator, "创建方")
	b := awaitOutcome(t, late, "等待方")
	if a.err != "" || b.err != "" {
		t.Fatalf("两方都不应报错: 创建方=%q 等待方=%q", a.err, b.err)
	}
	if a.body["duplicate"] != false || b.body["duplicate"] != true || taskIDOf(t, b.body) != taskIDOf(t, a.body) {
		t.Fatalf("等待方应拿回创建方的同一个任务并标记重复: 创建方=%v 等待方=%v", a.body, b.body)
	}
	if n := store.Creates(); n != 1 {
		t.Fatalf("并发的同参请求不得二次创建入队，CreateTask 应为 1 次，实际 %d", n)
	}
}

// 等待进行中的创建时调用被取消：报「正在创建中」而不是再建一个；
// 那次创建完成后，同参调用照常命中。
func TestMCPCreateTaskInflightWaitCancelled(t *testing.T) {
	s := NewMCPService()
	_, _, store := stubTaskCreates(t)
	release, entered := blockCreateTask(store)
	req := newCreateTaskReq("port_scan", "a.com")

	creator := runCreateTask(s, req, context.Background())
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("创建请求未进入 CreateTask")
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if res := req.callWithContext(s, ctx); !res.IsError || !strings.Contains(res.Content[0].Text, "正在创建中") {
		t.Fatalf("等待被取消应报正在创建中，实际 %+v", res)
	}
	close(release)

	a := awaitOutcome(t, creator, "创建方")
	if a.err != "" {
		t.Fatalf("创建方不应报错: %q", a.err)
	}
	if n := store.Creates(); n != 1 {
		t.Fatalf("被取消的等待方不得创建任务，CreateTask 应为 1 次，实际 %d", n)
	}
	again := created(t, req.call(s))
	if again["duplicate"] != true || taskIDOf(t, again) != taskIDOf(t, a.body) {
		t.Fatalf("创建完成后同参调用应命中: %v", again)
	}
}

// 创建方失败时，等待方接手创建（而不是跟着失败，或拿到一个指向空任务的占位）。
func TestMCPCreateTaskWaiterTakesOverWhenCreatorFails(t *testing.T) {
	s := NewMCPService()
	_, _, store := stubTaskCreates(t)
	release, entered := blockCreateTask(store)
	req := newCreateTaskReq("port_scan", "a.com")

	creator := runCreateTask(s, req, context.Background())
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("创建请求未进入 CreateTask")
	}
	waiter := runCreateTask(s, req, context.Background())
	store.FailNext(1) // 只让卡在 CreateTask 里的创建方失败
	close(release)

	a := awaitOutcome(t, creator, "创建方")
	b := awaitOutcome(t, waiter, "等待方")
	if a.err == "" || !strings.Contains(a.err, "创建任务失败") {
		t.Fatalf("创建方应失败: %+v", a)
	}
	if b.err != "" || b.body["duplicate"] != false {
		t.Fatalf("等待方应接手创建成功: %+v", b)
	}
	if n := store.Creates(); n != 2 {
		t.Fatalf("CreateTask 应为 2 次（失败 1 次 + 接手 1 次），实际 %d", n)
	}
	again := created(t, req.call(s))
	if again["duplicate"] != true || taskIDOf(t, again) != taskIDOf(t, b.body) {
		t.Fatalf("接手创建的任务应在窗口内被命中: %v", again)
	}
}

// 经完整 JSON-RPC 入口走一遍：force 从参数解码生效，tools/call 的审计路径不受影响。
func TestMCPCreateTaskIdempotentOverRPC(t *testing.T) {
	s := NewMCPService()
	_, _, store := stubTaskCreates(t)
	stubGovernance(t, nil, nil)
	key := &repo.APIKey{ID: 1, Scopes: []string{ScopeTasksWrite}}

	call := func(force bool) map[string]any {
		t.Helper()
		params, _ := json.Marshal(map[string]any{"name": "create_task", "arguments": map[string]any{
			"project_id": 1, "name": "rpc", "type": "port_scan", "targets": []string{"a.com"},
			"target_type": "domain", "force": force,
		}})
		resp, err := s.Handle(context.Background(), &RPCRequest{
			JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/call", Params: params,
		}, key)
		if err != nil {
			t.Fatalf("Handle: %v", err)
		}
		return created(t, resp.Result.(*mcpToolResult))
	}

	first := call(false)
	if second := call(false); second["duplicate"] != true || taskIDOf(t, second) != taskIDOf(t, first) {
		t.Fatalf("经 RPC 的重复调用应命中: %v", second)
	}
	forced := call(true)
	if forced["duplicate"] != false || taskIDOf(t, forced) == taskIDOf(t, first) {
		t.Fatalf("经 RPC 的 force 调用应新建任务: %v", forced)
	}
	if n := store.Creates(); n != 2 {
		t.Fatalf("CreateTask 应为 2 次，实际 %d", n)
	}
}

// tools/list 里 create_task 要把幂等规则和 force 的语义讲给 agent；force 可省略。
func TestMCPCreateTaskSchemaDocumentsForce(t *testing.T) {
	s := NewMCPService()
	stubGovernance(t, nil, nil)
	resp, err := s.Handle(context.Background(), &RPCRequest{
		JSONRPC: "2.0", ID: json.RawMessage("1"), Method: "tools/list",
	}, &repo.APIKey{ID: 1, Scopes: AllScopes()})
	if err != nil {
		t.Fatalf("Handle: %v", err)
	}
	tools, _ := resp.Result.(map[string]any)["tools"].([]mcpTool)
	var tool *mcpTool
	for i := range tools {
		if tools[i].Name == "create_task" {
			tool = &tools[i]
		}
	}
	if tool == nil {
		t.Fatal("tools/list 缺少 create_task")
	}

	props, _ := tool.InputSchema["properties"].(map[string]any)
	force, _ := props["force"].(map[string]any)
	if force["type"] != "boolean" || force["default"] != false {
		t.Fatalf("create_task.force 应为默认 false 的布尔参数: %v", force)
	}
	if required, _ := tool.InputSchema["required"].([]string); slices.Contains(required, "force") {
		t.Fatalf("force 应可省略，实际被列为必填: %v", required)
	}
	for _, want := range []string{"幂等", "duplicate=true", "force=true"} {
		if !strings.Contains(tool.Description, want) {
			t.Fatalf("create_task 描述应说明 %q，实际: %s", want, tool.Description)
		}
	}
}

func TestNormalizeTaskTargets(t *testing.T) {
	got := normalizeTaskTargets([]string{" B.com ", "a.com", "A.COM", "", "   ", "b.com"})
	if want := []string{"a.com", "b.com"}; !slices.Equal(got, want) {
		t.Fatalf("规范化结果不对: got %q want %q", got, want)
	}
	if got := normalizeTaskTargets(nil); len(got) != 0 {
		t.Fatalf("空输入应得到空集合，实际 %q", got)
	}
}

func TestTaskCreateIdemKey(t *testing.T) {
	base := taskCreateIdemKey(1, "port_scan", []string{"a.com", "B.com"})
	if len(base) != 64 {
		t.Fatalf("幂等键应为 sha256 十六进制（64 字符），实际 %q", base)
	}

	// 等价：顺序 / 大小写 / 首尾空白 / 重复项 / 类型大小写
	for _, c := range []struct {
		name string
		got  string
	}{
		{"顺序与大小写", taskCreateIdemKey(1, "port_scan", []string{"b.COM ", " a.com"})},
		{"重复项", taskCreateIdemKey(1, "port_scan", []string{"a.com", "b.com", "a.com"})},
		{"类型大小写", taskCreateIdemKey(1, "Port_Scan", []string{"B.com", "A.com"})},
	} {
		if c.got != base {
			t.Fatalf("%s 不应改变幂等键: %q vs %q", c.name, c.got, base)
		}
	}

	// 不等价：项目 / 类型 / 目标集合
	for _, c := range []struct {
		name string
		got  string
	}{
		{"资产组不同", taskCreateIdemKey(2, "port_scan", []string{"a.com", "b.com"})},
		{"类型不同", taskCreateIdemKey(1, "vuln_scan", []string{"a.com", "b.com"})},
		{"少一个目标", taskCreateIdemKey(1, "port_scan", []string{"a.com"})},
		{"多一个目标", taskCreateIdemKey(1, "port_scan", []string{"a.com", "b.com", "c.com"})},
		{"含换行的目标不与两个目标撞键", taskCreateIdemKey(1, "port_scan", []string{"a.com\nb.com"})},
	} {
		if c.got == base {
			t.Fatalf("%s应得到不同的幂等键", c.name)
		}
	}
}

// force 创建与进行中的普通创建撞车：force 顶替占位并唤醒等待方，等待方读到 force 建的任务；
// 被顶替的创建完成后不会把幂等键改回旧任务。
func TestTaskCreateCachePutOverridesInflight(t *testing.T) {
	cache, _, _ := stubTaskCreates(t)

	reserved, hit := cache.reserve("k")
	if hit != nil || reserved == nil {
		t.Fatalf("首次应拿到占位: reserved=%v hit=%v", reserved, hit)
	}
	_, waiting := cache.reserve("k")
	if waiting == nil || waiting.taskID != "" {
		t.Fatalf("第二次应命中进行中的占位: %+v", waiting)
	}

	cache.put("k", "forced-id")
	select {
	case <-waiting.done:
	default:
		t.Fatal("put 顶替进行中的占位时应唤醒等待方")
	}
	if _, hit := cache.reserve("k"); hit == nil || hit.taskID != "forced-id" {
		t.Fatalf("顶替后应读到 force 写入的任务: %+v", hit)
	}

	cache.complete(reserved, "old-id")
	if _, hit := cache.reserve("k"); hit == nil || hit.taskID != "forced-id" {
		t.Fatalf("被顶替的创建完成后不得把键改回旧任务: %+v", hit)
	}
}

// abandon 撤销占位：等待方被唤醒，键可以被重新占位；重复 abandon 无副作用。
func TestTaskCreateCacheAbandonFreesKey(t *testing.T) {
	cache, _, _ := stubTaskCreates(t)

	reserved, _ := cache.reserve("k")
	_, waiting := cache.reserve("k")
	cache.abandon(reserved)
	select {
	case <-waiting.done:
	default:
		t.Fatal("abandon 应唤醒等待方")
	}
	if again, hit := cache.reserve("k"); hit != nil || again == nil {
		t.Fatalf("撤销后应可重新占位: %+v / %+v", again, hit)
	}
	cache.abandon(reserved) // 重复撤销：不得 panic，也不得删掉别人新占的位
	if _, hit := cache.reserve("k"); hit == nil || hit.taskID != "" {
		t.Fatalf("重复 abandon 不得影响新占位: %+v", hit)
	}
}

// forget 只作废指向它的那一项。
func TestTaskCreateCacheForget(t *testing.T) {
	cache, _, _ := stubTaskCreates(t)

	reserved, _ := cache.reserve("k")
	cache.complete(reserved, "id-1")
	_, hit := cache.reserve("k")
	cache.forget(hit)
	if again, hit := cache.reserve("k"); hit != nil || again == nil {
		t.Fatalf("作废后应可重新占位: %+v / %+v", again, hit)
	}
}

// create_task 建完的任务已入队、会自动开跑（实例上实测：落库后一秒内 running）：任何状态下
// 的提示都不能让 agent 再去调 start_task——任务已在跑时那样只会多一次失败调用。pending 是
// 刚落库那一瞬的真实状态，提示应指向 wait_task。
func TestTaskCreatedNoteNeverAsksForStart(t *testing.T) {
	statuses := []models.TaskStatus{
		models.TaskStatusPending, models.TaskStatusRunning, models.TaskStatusCompleted,
		models.TaskStatusFailed, models.TaskStatusCancelled,
	}
	for _, st := range statuses {
		if note := taskCreatedNote(&models.Task{Status: st}); strings.Contains(note, "调用 start_task 后才会执行") {
			t.Errorf("status=%s 的提示不应让 agent 去调 start_task: %q", st, note)
		}
	}
	note := taskCreatedNote(&models.Task{Status: models.TaskStatusPending})
	if !strings.Contains(note, "自动开始执行") || !strings.Contains(note, "wait_task") {
		t.Errorf("刚落库的 pending 任务提示应说明会自动执行并指向 wait_task: %q", note)
	}
}
