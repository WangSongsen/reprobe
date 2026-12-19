package artifacts

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
)

// tmpPrefix 标记进行中的写入。带此前缀的文件从不被视为未知内容：
// rename 之前崩溃只会留下被忽略的临时文件。
const tmpPrefix = ".tmp-"

// atomicWrite 通过同目录临时文件、fsync 和原子 rename 持久化数据。
// 读取方永远不会观察到撕裂的文件。
func atomicWrite(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := writeTemp(dir, data)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(dir)
}

// writeTemp 在新的同目录临时文件中持久暂存数据：O_EXCL 创建、完整写入、
// fsync 和 close。任何失败都会移除临时文件。发布步骤（Rename 或 Link）
// 及目录 fsync 归调用方负责；那是 atomicWrite 与 writeIndexExclusive
// 的分歧点，因此留在本辅助函数之外。
func writeTemp(dir string, data []byte) (tmpPath string, err error) {
	suffix, err := tmpSuffix()
	if err != nil {
		return "", err
	}
	tmp := filepath.Join(dir, tmpPrefix+suffix)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

// syncDir 刷写目录项本身，使 rename 在崩溃后仍然生效。
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func tmpSuffix() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("temp name: %w", err)
	}
	return hex.EncodeToString(buf), nil
}
