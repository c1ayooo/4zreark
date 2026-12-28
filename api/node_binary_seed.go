package api

import (
	"compress/gzip"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
)

// SeedNodeBinaryForGateway 保证节点网关有 worker 二进制可发：托管文件缺失、且
// 平台自身运行在 linux/amd64 时，把当前进程的可执行文件 gzip 后落到托管路径。
// master 与 worker 是同一个二进制（role 由配置决定），这样默认部署即有自更新与
// 瘦安装引导脚本的二进制来源，不再要求操作者手工准备 data/dist 托管包。
//
// 规则：
//   - 操作者显式准备的托管文件（存在且非空）永远优先，本函数不覆盖；
//   - 平台不在 linux/amd64 上时不种子——种子出来的必须是 Linux 目标机能跑的
//     ELF，用其它平台的自身二进制冒充只会让节点首次启动就失败；
//   - 只记日志不报错：种子失败（磁盘满等）不影响控制面启动，网关对下载请求
//     会以 503 明说平台没有托管二进制。
//
// 返回托管路径（参数原样），可直接交给 NewNodeBinaryHandler。
func SeedNodeBinaryForGateway(path string) string {
	exe, err := os.Executable()
	if err != nil {
		log.Printf("[NodeBinary] 找不到当前可执行文件，跳过 worker 二进制种子: %v", err)
		return path
	}
	hostOK := runtime.GOOS == "linux" && runtime.GOARCH == "amd64"
	if seeded, err := seedNodeBinary(path, exe, hostOK); err != nil {
		log.Printf("[NodeBinary] worker 二进制种子失败（网关下载会回 503，可用 ZRE_WORKER_BINARY 指定托管包）: %v", err)
	} else if seeded {
		log.Printf("[NodeBinary] 已用平台自身二进制生成节点托管包 %s（节点可经 /api/node/binary 自取/自更新）", path)
	}
	return path
}

// seedNodeBinary 是可注入自路径与平台形态的种子实现，供测试。返回是否写了文件。
func seedNodeBinary(path, selfPath string, hostLinuxAMD64 bool) (bool, error) {
	if st, err := os.Stat(path); err == nil && st.Size() > 0 {
		return false, nil
	}
	if !hostLinuxAMD64 {
		return false, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	src, err := os.Open(selfPath)
	if err != nil {
		return false, err
	}
	defer src.Close()

	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return false, err
	}
	zw := gzip.NewWriter(f)
	if _, err := io.Copy(zw, src); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return false, err
	}
	if err := zw.Close(); err != nil {
		f.Close()
		_ = os.Remove(tmp)
		return false, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return false, err
	}
	// 原子换入：并发下载看到的要么是旧状态（缺失→503）要么是完整文件
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return false, err
	}
	return true, nil
}
