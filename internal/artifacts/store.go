package artifacts

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Begin 把 idempotency key 解析为一个 run（design §11.3）。key 为
// task_id + normalized_task_hash + knowledge_version。它从不静默覆盖已有
// run：新 run 总是获得全新 id，崩溃的 run 被标记为 incomplete 而非继续。
//
// 返回的 action 报告剩余要做的事；ErrTampered 表示该 key 已被阻断，
// 只有 ForceNewRun 可以继续。
func (s *Store) Begin(taskID, normalizedTaskHash, knowledgeVersion string) (*Run, Action, error) {
	if !validKey(taskID, normalizedTaskHash, knowledgeVersion) {
		return nil, 0, fmt.Errorf("%w: malformed idempotency key", ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	indexPath := s.indexPathFor(taskID, normalizedTaskHash, knowledgeVersion)
	for range 3 {
		index, err := s.readIndex(indexPath)
		if errors.Is(err, os.ErrNotExist) {
			run, createErr := s.createRun(indexPath, taskID, normalizedTaskHash, knowledgeVersion)
			if errors.Is(createErr, errIndexContended) {
				continue
			}
			if createErr != nil {
				return nil, 0, createErr
			}
			return run, ActionProbe, nil
		}
		if err != nil {
			return nil, 0, err
		}
		// index 已存在：下面的一切都是读-改-写循环，排他创建无法跨进程
		// 线性化。在每 key 的 index 锁上串行化并重读 index，
		// 使替换操作绝不丢失其他进程创建的 run
		unlock, lockErr := s.lockIndex(indexPath)
		if lockErr != nil {
			return nil, 0, lockErr
		}
		index, err = s.readIndex(indexPath)
		if errors.Is(err, os.ErrNotExist) {
			unlock()
			continue
		}
		if err != nil {
			unlock()
			return nil, 0, err
		}
		run, action, err := s.beginExisting(indexPath, index, taskID, normalizedTaskHash, knowledgeVersion)
		unlock()
		return run, action, err
	}
	// 每轮创建都在排他创建竞争中输给其他进程。复用竞争哨兵错误，使调用方
	// 即使重试 budget 耗尽后也能用 errors.Is 识别这种情形
	return nil, 0, fmt.Errorf("%w: unresolved after three rounds", errIndexContended)
}

// beginExisting 针对新的 index 快照解析 Begin。调用方必须持有每 key 的
// index 锁（lockIndex）：没有它，这里的读-改-写循环会跨进程竞争
func (s *Store) beginExisting(indexPath string, index idempotencyIndex,
	taskID, normalizedTaskHash, knowledgeVersion string) (*Run, Action, error) {
	runID := index.CurrentRunID
	if !s.runDirExists(runID) {
		// 创建者在写 index 与创建 run 目录之间崩溃：把记录的目录创建出来，
		// 然后继续向下执行
		if err := s.mkRunDir(runID); err != nil {
			return nil, 0, err
		}
	}
	tampered, err := s.markerExists(runID, tamperedName)
	if err != nil {
		return nil, 0, err
	}
	if tampered {
		return nil, 0, fmt.Errorf("%w: run %s", ErrTampered, runID)
	}
	incomplete, err := s.markerExists(runID, incompleteName)
	if err != nil {
		return nil, 0, err
	}
	if incomplete {
		return s.startReplacementRun(indexPath, index, taskID, normalizedTaskHash, knowledgeVersion)
	}
	switch err := s.verify(runID); {
	case err == nil:
		// 交叉核对 run 确实属于该 key
		manifest, _, merr := s.readManifest(runID)
		if merr != nil || manifest.TaskID != index.TaskID ||
			manifest.NormalizedTaskHash != index.NormalizedTaskHash ||
			manifest.KnowledgeVersion != index.KnowledgeVersion {
			_ = s.writeTamperedMarker(runID, tamperManifestMismatch)
			return nil, 0, fmt.Errorf("%w: run %s does not match idempotency index", ErrTampered, runID)
		}
		action := ActionResume
		complete, err := s.markerExists(runID, completionName)
		if err != nil {
			return nil, 0, err
		}
		if complete {
			action = ActionReuse
		}
		return &Run{store: s, runID: runID, taskID: taskID,
			normalizedTaskHash: normalizedTaskHash, knowledgeVersion: knowledgeVersion}, action, nil
	case errors.Is(err, ErrIncomplete):
		return s.startReplacementRun(indexPath, index, taskID, normalizedTaskHash, knowledgeVersion)
	case errors.Is(err, ErrTampered):
		_ = s.writeTamperedMarker(runID, reasonOf(err))
		return nil, 0, fmt.Errorf("%w: run %s", ErrTampered, runID)
	default:
		return nil, 0, err
	}
}

var errIndexContended = errors.New("idempotency index already exists")

// createRun 以创建排他 index 文件作为线性化点，然后创建 run 目录。
// 两步之间崩溃由 Begin 修复。
func (s *Store) createRun(indexPath, taskID, normalizedTaskHash, knowledgeVersion string) (*Run, error) {
	runID, err := newRunID()
	if err != nil {
		return nil, err
	}
	index := idempotencyIndex{
		SchemaVersion:      "reprobe.idempotency.v1",
		TaskID:             taskID,
		NormalizedTaskHash: normalizedTaskHash,
		KnowledgeVersion:   knowledgeVersion,
		Runs:               []string{runID},
		CurrentRunID:       runID,
	}
	if err := s.writeIndexExclusive(indexPath, index); err != nil {
		if errors.Is(err, os.ErrExist) {
			return nil, errIndexContended
		}
		return nil, err
	}
	if err := s.mkRunDir(runID); err != nil {
		_ = os.Remove(indexPath)
		return nil, err
	}
	return &Run{store: s, runID: runID, taskID: taskID,
		normalizedTaskHash: normalizedTaskHash, knowledgeVersion: knowledgeVersion}, nil
}

// startReplacementRun 把崩溃的当前 run 标记为 incomplete，并把 index 切换
// 到新 run。旧 run 目录被保留。
func (s *Store) startReplacementRun(indexPath string, index idempotencyIndex,
	taskID, normalizedTaskHash, knowledgeVersion string) (*Run, Action, error) {
	if err := s.writeIncompleteMarker(index.CurrentRunID); err != nil {
		return nil, 0, err
	}
	runID, err := newRunID()
	if err != nil {
		return nil, 0, err
	}
	index.Runs = append(index.Runs, runID)
	index.CurrentRunID = runID
	if err := s.writeIndex(indexPath, index); err != nil {
		return nil, 0, err
	}
	if err := s.mkRunDir(runID); err != nil {
		return nil, 0, err
	}
	return &Run{store: s, runID: runID, taskID: taskID,
		normalizedTaskHash: normalizedTaskHash, knowledgeVersion: knowledgeVersion}, ActionProbe, nil
}

// ForceNewRun 即使 key 被 tampered 或已完成的 run 阻断，也创建新 run
// （design §11.3）。旧 run 从不被修改；新 run 记录带 reason 与被取代 run id
// 的审计条目。授权、频率与 budget 管控由调用方负责。
func (s *Store) ForceNewRun(taskID, normalizedTaskHash, knowledgeVersion, reason string) (*Run, error) {
	if !validKey(taskID, normalizedTaskHash, knowledgeVersion) {
		return nil, fmt.Errorf("%w: malformed idempotency key", ErrInvalidInput)
	}
	if !validReason(reason) {
		return nil, fmt.Errorf("%w: force requires a non-empty audit reason (max 256 bytes, no control characters)", ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	indexPath := s.indexPathFor(taskID, normalizedTaskHash, knowledgeVersion)
	index, err := s.readIndex(indexPath)
	superseded := ""
	runID, idErr := newRunID()
	if idErr != nil {
		return nil, idErr
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		// 与 Begin 的 createRun 不同，此分支在排他创建返回 EEXIST 时不重试：
		// 在单 dispatcher 架构下，ForceNewRun 只在 Begin 解析过该 key 之后
		// 才会到达，因此同一 key 的第二个写入方不可能在这里竞争。如果未来
		// 多写入方设计允许出现，失败方的 EEXIST 会直接抛给调用方——从而
		// fail closed，而不是基于 stale 状态静默继续
		index = idempotencyIndex{
			SchemaVersion:      "reprobe.idempotency.v1",
			TaskID:             taskID,
			NormalizedTaskHash: normalizedTaskHash,
			KnowledgeVersion:   knowledgeVersion,
			Runs:               []string{runID},
			CurrentRunID:       runID,
		}
		if err := s.writeIndexExclusive(indexPath, index); err != nil {
			return nil, err
		}
	case err != nil:
		return nil, err
	default:
		superseded = index.CurrentRunID
		index.Runs = append(index.Runs, runID)
		index.CurrentRunID = runID
		if err := s.writeIndex(indexPath, index); err != nil {
			return nil, err
		}
	}
	if err := s.mkRunDir(runID); err != nil {
		return nil, err
	}
	record := forceRecord{
		SchemaVersion:   "reprobe.force.v1",
		RunID:           runID,
		SupersededRunID: superseded,
		Reason:          reason,
		ForcedAt:        time.Now().UTC().Format(time.RFC3339Nano),
	}
	raw, err := marshalStrict(record)
	if err != nil {
		return nil, err
	}
	if err := atomicWrite(filepath.Join(s.runDir(runID), forceName), raw); err != nil {
		return nil, err
	}
	return &Run{store: s, runID: runID, taskID: taskID,
		normalizedTaskHash: normalizedTaskHash, knowledgeVersion: knowledgeVersion}, nil
}

// Verify 从磁盘重算 core manifest 与标记完整性。任何违规都会原子地把 run
// 标记为 tampered 并 fail closed；tampered 标记具有粘性，自动路径无法清除
func (s *Store) Verify(runID string) error {
	if !identifierRe.MatchString(runID) {
		return fmt.Errorf("%w: invalid run id", ErrInvalidInput)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tampered, err := s.markerExists(runID, tamperedName)
	if err != nil {
		return err
	}
	if tampered {
		return fmt.Errorf("%w: run %s", ErrTampered, runID)
	}
	if err := s.verify(runID); err != nil {
		if errors.Is(err, ErrTampered) {
			_ = s.writeTamperedMarker(runID, reasonOf(err))
		}
		return err
	}
	return nil
}

// verify 无副作用地重算完整性。返回 nil 表示 probe-complete 标记
// （以及 completion，若存在）有效。
func (s *Store) verify(runID string) error {
	incomplete, err := s.markerExists(runID, incompleteName)
	if err != nil {
		return err
	}
	if incomplete {
		return verifyErr(ErrIncomplete, "")
	}
	dir := s.runDir(runID)
	manifest, manifestRaw, err := s.readManifest(runID)
	if err != nil {
		return err
	}
	if err := s.checkCoreFiles(runID, manifest); err != nil {
		return err
	}
	if err := s.checkDirEntries(dir); err != nil {
		return err
	}
	manifestHash := sha256hex(manifestRaw)
	probeComplete, err := s.markerExists(runID, probeCompleteName)
	if err != nil {
		return err
	}
	if probeComplete {
		raw, err := os.ReadFile(filepath.Join(dir, probeCompleteName))
		if err != nil {
			return err
		}
		var marker probeCompleteMarker
		if decodeStrict(raw, &marker) != nil || !marker.valid(runID, manifestHash, s.key) {
			return verifyErr(ErrTampered, tamperMarkerSchema)
		}
	} else {
		complete, err := s.markerExists(runID, completionName)
		if err != nil {
			return err
		}
		if complete {
			return verifyErr(ErrTampered, tamperMarkerMissing)
		}
		return verifyErr(ErrIncomplete, "")
	}
	complete, err := s.markerExists(runID, completionName)
	if err != nil {
		return err
	}
	if complete {
		raw, err := os.ReadFile(filepath.Join(dir, completionName))
		if err != nil {
			return err
		}
		var done completionMarker
		if decodeStrict(raw, &done) != nil || !done.valid(runID, manifestHash, dir) {
			return verifyErr(ErrTampered, tamperCompletionMismatch)
		}
	}
	return nil
}

func (s *Store) readManifest(runID string) (coreManifest, []byte, error) {
	raw, err := os.ReadFile(filepath.Join(s.runDir(runID), manifestName))
	if errors.Is(err, os.ErrNotExist) {
		// core 撕裂属于 incomplete；已有标记之下的 core 撕裂则不是
		probeComplete, merr := s.markerExists(runID, probeCompleteName)
		if merr != nil {
			return coreManifest{}, nil, merr
		}
		if probeComplete {
			return coreManifest{}, nil, verifyErr(ErrTampered, tamperCoreManifestMissing)
		}
		complete, merr := s.markerExists(runID, completionName)
		if merr != nil {
			return coreManifest{}, nil, merr
		}
		if complete {
			return coreManifest{}, nil, verifyErr(ErrTampered, tamperMarkerMissing)
		}
		return coreManifest{}, nil, verifyErr(ErrIncomplete, "")
	}
	if err != nil {
		return coreManifest{}, nil, err
	}
	var manifest coreManifest
	if decodeStrict(raw, &manifest) != nil || !manifest.valid(runID) {
		return coreManifest{}, nil, verifyErr(ErrTampered, tamperManifestSchema)
	}
	return manifest, raw, nil
}

func (s *Store) checkCoreFiles(runID string, manifest coreManifest) error {
	coreDir := filepath.Join(s.runDir(runID), coreDirName)
	entries, err := os.ReadDir(coreDir)
	if errors.Is(err, os.ErrNotExist) {
		// run 目录与 manifest 存在但 core/ 消失：目录级删除，
		// 与字节翻转同属一类篡改（NFR-010）
		return verifyErr(ErrTampered, tamperCoreDirMissing)
	}
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, tmpPrefix) {
			continue // rename 前崩溃造成的撕裂写入：忽略
		}
		if entry.IsDir() || name != "task.json" && name != "evidence.json" && name != "result.json" {
			return verifyErr(ErrTampered, tamperUnknownFile)
		}
	}
	for name, want := range manifest.Files {
		raw, err := os.ReadFile(filepath.Join(coreDir, strings.TrimPrefix(name, "core/")))
		if err != nil || sha256hex(raw) != want {
			return verifyErr(ErrTampered, tamperManifestMismatch)
		}
	}
	return nil
}

// manifestHashOnDisk 重算磁盘上 core manifest 的哈希
func (s *Store) manifestHashOnDisk(runID string) (string, error) {
	raw, err := os.ReadFile(filepath.Join(s.runDir(runID), manifestName))
	if errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("%w: run %s has no core manifest", ErrIncomplete, runID)
	}
	if err != nil {
		return "", err
	}
	return sha256hex(raw), nil
}

func (s *Store) mkRunDir(runID string) error {
	dir := s.runDir(runID)
	if err := os.MkdirAll(filepath.Join(dir, coreDirName), 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, stagingDirName), 0o700); err != nil {
		return err
	}
	// 先持久化子项，再持久化父项本身
	if err := syncDir(dir); err != nil {
		return err
	}
	return syncDir(filepath.Join(s.root, "runs"))
}

// writeIndexExclusive 发布某 key 的第一个 index。线性化点是完整写入的临时
// 文件到最终路径的原子硬链接：另一进程赢得竞争时链接以 EEXIST 失败，
// 并发读取方永远观察不到写了一半的 index（O_EXCL 后就地写入会在创建与
// 写入之间暴露空文件）
func (s *Store) writeIndexExclusive(indexPath string, index idempotencyIndex) error {
	raw, err := marshalStrict(index)
	if err != nil {
		return err
	}
	dir := filepath.Dir(indexPath)
	tmp, err := writeTemp(dir, raw)
	if err != nil {
		return err
	}
	if err := os.Link(tmp, indexPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Remove(tmp)
	return syncDir(dir)
}

// lockIndex 跨进程串行化单个 idempotency index 上的读-改-写循环。锁文件
// 紧邻 index 存放，从不被 rename 或删除：flock 绑定打开的文件描述，
// 因此每个参与者必须打开同一稳定路径才能在同一个锁上竞争。内核会在进程
// 退出时释放锁，崩溃的持锁者不会卡死该 key。
//
// 可移植性：syscall.Flock 仅限 Unix；与硬链接发布和目录 fsync 一样，
// 本包已全程依赖 Unix 语义。syscall 已被废弃，未来清理时应切换到行为
// 一致的 golang.org/x/sys/unix.Flock。flock(2) 被信号中断时也可能以
// EINTR 失败：Go 会直接暴露该错误而非重试，当前代码将其传播
// （fail closed）；如果该问题在线上出现，值得考虑加有界重试循环。
func (s *Store) lockIndex(indexPath string) (unlock func(), err error) {
	f, err := os.OpenFile(indexPath+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open index lock: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("lock index: %w", err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// writeIndex 原子替换已有 index。原子性只防撕裂读：它不跨进程线性化并发
// 的读-改-写循环——两个写入方可能静默丢弃彼此的 Run。Begin 用每 key 的
// index 锁（见 lockIndex）串行化替换循环；ForceNewRun 则依赖单 dispatcher
// 架构（同一时刻每 key 一个写入方）。未来若有更多写入方，必须先取同一把
// 锁或先合并 Run 再写入。
func (s *Store) writeIndex(indexPath string, index idempotencyIndex) error {
	raw, err := marshalStrict(index)
	if err != nil {
		return err
	}
	return atomicWrite(indexPath, raw)
}

func (s *Store) readIndex(indexPath string) (idempotencyIndex, error) {
	raw, err := os.ReadFile(indexPath)
	if err != nil {
		return idempotencyIndex{}, err
	}
	var index idempotencyIndex
	if decodeStrict(raw, &index) != nil || !index.valid() {
		return idempotencyIndex{}, fmt.Errorf("%w: malformed idempotency index %s", ErrTampered, indexPath)
	}
	return index, nil
}

func (s *Store) writeIncompleteMarker(runID string) error {
	incomplete, err := s.markerExists(runID, incompleteName)
	if err != nil {
		return err
	}
	if incomplete {
		return nil
	}
	marker := incompleteMarker{
		SchemaVersion: "reprobe.incomplete.v1",
		RunID:         runID,
		MarkedAt:      time.Now().UTC().Format(time.RFC3339Nano),
	}
	raw, err := marshalStrict(marker)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(s.runDir(runID), incompleteName), raw)
}

// writeTamperedMarker 记录 run 的第一个篡改 reason。粘性守卫（先检查后
// 写入）仅在进程内 store 互斥锁下是原子的：跨进程时它与 writeIndex 一样
// 依赖单 dispatcher 架构——同一时刻每 run 一个写入方，两个检测者不会竞争。
// 即使未来多写入方设计允许竞争，原子 rename 也只会用另一个合法 reason
// 替换标记、绝不会损坏它；"第一个 reason 胜出"的审计轨迹仍值得在依赖它
// 之前用每 key 的 index 锁重新串行化。
func (s *Store) writeTamperedMarker(runID, reason string) error {
	tampered, err := s.markerExists(runID, tamperedName)
	if err != nil {
		return err
	}
	if tampered {
		return nil // 粘性：第一个 reason 即审计轨迹
	}
	marker := tamperedMarker{
		SchemaVersion: "reprobe.tampered.v1",
		RunID:         runID,
		DetectedAt:    time.Now().UTC().Format(time.RFC3339Nano),
		Reason:        reason,
	}
	raw, err := marshalStrict(marker)
	if err != nil {
		return err
	}
	return atomicWrite(filepath.Join(s.runDir(runID), tamperedName), raw)
}
