package service

// file_settings.go：轻量 JSON 文件设置存储（原在 nuclei_runtime_service.go，
// 引擎切换后通用化保留）。只保存白名单键，进程重启后仍生效；密钥类配置
// 不在这里。消费方：enterprise_service 的采集上限设置等。
import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
)

// fileSettings 是运行时的轻量持久化设置（JSON 文件）。
type fileSettings struct {
	path string
	mu   sync.Mutex
	m    map[string]string
}

func newFileSettings(path string) *fileSettings {
	fs := &fileSettings{path: path, m: map[string]string{}}
	raw, err := os.ReadFile(path)
	if err == nil {
		_ = json.Unmarshal(raw, &fs.m)
	}
	if fs.m == nil {
		fs.m = map[string]string{}
	}
	return fs
}

func (f *fileSettings) GetSetting(key string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.m[key]
	return v, ok, nil
}

func (f *fileSettings) SetSetting(key, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.m[key] = value
	raw, err := json.MarshalIndent(f.m, "", "  ")
	if err != nil {
		return err
	}
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.path)
}

func intValue(v any) (int, bool) {
	switch t := v.(type) {
	case float64:
		return int(t), true
	case int:
		return t, true
	case string:
		var n int
		if _, err := fmt.Sscanf(t, "%d", &n); err == nil {
			return n, true
		}
	}
	return 0, false
}
