# SCSI Persistent Reservation Validator

零第三方依赖的 Python 参考状态机与验收器，用于复现并修复共享 LUN 在两个计算节点之间切换时的
SCSI 持久预留注册、键复用、抢占/中止、释放、LUN 复位和读回顺序竞态。仓库把题面事故固化为
确定性状态机、不安全负对照、七阶段混沌剧本、随机交错战役、有界内存压力、并发测试和 SLO 门禁。

本项目不操作真实 `/dev/sg*`、不发送 SCSI 命令、不依赖 root 或网络；所有时序都来自逻辑时钟或
进程内确定性事件。它既是可运行的回归套件，也是把安全协议映射到真实 SCSI PR、多路径和集群
fencing 实现的行为 oracle。

## 核心结论

**64 位注册键只是凭据值，不是节点身份。** 新主机复用旧键时，平面必须创建新的注册身份和更高
预留/交接代次，并原子 fence 旧节点路径与旧 I/O；旧节点即使恢复路径、重放旧键或继续提交排队
写，也只能收到明确拒绝，不能写入新所有者区域。

本仓的安全不变量：

- 每个 `(LUN, scope)` 在任一稳定点最多有一个当前有效所有者；孤儿/失活 owner 会被审计器判失败。
- 键索引只指向当前 ACTIVE registration；旧 registration 进入有界 tombstone/代次环，旧 token 逐字段校验。
- 所有 I/O 在入队时只做边界/容量检查，在**提交点**重新校验 registration、key、node/path、
  reservation epoch、reset epoch 和范围；检查与 `bytearray` 提交在同一把线性化锁内。
- `REGISTER / RESERVE / PREEMPT / RELEASE / DEREGISTER / CLEAR / RESET` 都通过单一
  `ControlResult` 返回；同一 `op_id` 幂等，不同参数冲突；异常会回滚整个 LUN 草稿。
  多阶段交接失败且新注册已提交时，编排器执行补偿性 `CLEAR`，收敛到无活动注册者、无所有者状态。
- 安全切换顺序固定为：单调交接授权 → 新代次注册并 fence 旧路径/队列 → 抢占并切换 owner epoch
  → LUN reset 递增 reset epoch 并中止残余命令 → 一次 checksum 快照读回 → 才签发新 I/O token。
- reset 是命令/代次栅栏，不会用乱序读回结果覆盖新所有者；旧 token 的 `reset_epoch` 不匹配即失败。
- 注册者、路径、scope、等待 I/O 条数与载荷字节、in-flight、代次记录、tombstone、操作台账、
  事件环和授权记录都有硬上限；超限默认 fail-closed。
- LUN 状态按 `lun_id` 隔离；共享 LUN 切换期间，未受影响 LUN 上的同节点或其他节点 I/O 继续成功。

## 快速运行

要求 Python 3.10+，不需要安装依赖：

```bash
./run_checks.sh
```

该脚本依次执行编译、39 个 `unittest`、七阶段混沌、内存压力、6000 次 SLO 基准和 12 项严格验收，
并把报告写入 `artifacts/`。也可以分步运行：

```bash
python3 -m unittest discover -s tests -p 'test_*.py' -v

python3 -m scsi_pr_validator demo
python3 -m scsi_pr_validator chaos --json --output artifacts/chaos-report.json
python3 -m scsi_pr_validator pressure --json --output artifacts/memory-pressure-report.json
python3 -m scsi_pr_validator benchmark --requests 6000 --threads 4 --cycles 12 \
  --json --output artifacts/slo-report.json
python3 -m scsi_pr_validator acceptance --strict --profile standard \
  --output artifacts/scsi-pr-acceptance-report.json
```

根目录也提供 `python3 validate.py`，输出精简验收 JSON 并在失败时返回非零退出码。

最近一次 `./run_checks.sh` 中：

- `39 tests OK`；
- 七阶段混沌全部通过，逻辑切换耗时约 `80 ms`，远低于 `5000 ms`；
- 内存压力的 8 项硬上限检查全部通过；
- 100 轮随机交错中 71 次新所有者写成功、29 次旧 token 写全部拒绝，审计零问题；
- `artifacts/slo-report.json` 使用 3 轮、每轮 6000 次写并池化 P99：吞吐比 `0.9417`（门禁 `>= 0.75`），
  P99 比 `1.0889`（门禁 `<= 1.20`），12 个故障周期最大墙钟约 `13.46 ms`；
- `artifacts/scsi-pr-acceptance-report.json` 的 2 轮 SLO 口径为吞吐比 `0.9896`、P99 比 `1.0345`；
- `acceptance` 的 12 项需求门禁全部通过。

性能数字随共享机器负载变化；CLI 和 `tests/test_concurrency_slo.py` 会按阈值显式判定，报告保留
每轮原始吞吐、P50/P99/P999、池化 P99、最大值和故障切换周期耗时。

## 目录结构

- `scsi_pr_validator/models.py`：`ReservationKey`、`ByteRange`、`PathEndpoint`、`Registration`、
  `AuthorityToken`、`ReservationOwnership`、`IORequest/IOCompletion`、`HandoffGrant`、控制请求/结果。
- `scsi_pr_validator/bounded.py`：`BoundedMap`、`BoundedQueue`、`BoundedRing` 与容量异常。
- `scsi_pr_validator/limits.py`：注册者、路径、等待 I/O、载荷字节、代次记录、台账和 5 秒预算。
- `scsi_pr_validator/plane.py`：权威 LUN 平面、控制操作事务边界、I/O 提交裁决、队列排空、快照和审计数据。
- `scsi_pr_validator/authority.py`：单调 key-reuse 授权和原子读回校验。
- `scsi_pr_validator/orchestrator.py`：两节点安全切换状态机和截止时间检查。
- `scsi_pr_validator/validator.py`：独立不变量扫描器。
- `scsi_pr_validator/unsafe.py`：只认 key、不做代次/提交点复核/原子读回的负对照模型。
- `scsi_pr_validator/chaos.py`：题面事故剧本、内存压力和随机交错战役。
- `scsi_pr_validator/slo.py`：同平面 baseline/protected 配对并发基准与 P99 统计。
- `scsi_pr_validator/acceptance.py`：12 项需求门禁聚合。
- `scsi_pr_validator/cli.py`、`__main__.py`：`demo/chaos/acceptance/benchmark/pressure/legacy`。
- `tests/`：基础类型、协议状态机、混沌验收、内存上限、并发/SLO 和 CLI 测试。

## 编程示例

```python
from scsi_pr_validator import (
    FailoverOrchestrator, PersistentReservationPlane, MemoryLimits,
    register_request, reserve_request, validate_plane,
)

plane = PersistentReservationPlane(MemoryLimits())
plane.create_lun("shared-lun", size_bytes=1 << 20)
plane.add_path(lun_id="shared-lun", path_id="path-a", node_id="node-a")
plane.add_path(lun_id="shared-lun", path_id="path-b", node_id="node-b")

key = 0x5C01A11E00000001
old_reg = plane.execute(register_request(
    "register-a", "shared-lun", node_id="node-a", path_id="path-a", key=key,
))
plane.execute(reserve_request(
    "reserve-a", "shared-lun", registration_id=old_reg.registration_id,
))

outcome = FailoverOrchestrator(plane).safe_handoff(
    op_id="failover-1",
    lun_id="shared-lun",
    old_node_id="node-a",
    new_node_id="node-b",
    new_path_id="path-b",
    key=key,  # 新主机故意复用旧 64-bit key
    old_registration_id=old_reg.registration_id,
    command_delay_ms=20,
)
outcome.raise_if_failed()
assert outcome.token is not None
assert validate_plane(plane).ok
```

直接处理排队旧 I/O 时，不需要信任入队时的授权快照：

```python
completions = plane.drain_io("shared-lun")
for completion in completions:
    if not completion.success:
        print(completion.io_id, completion.error_code)
```

## 需求映射

| 题面要求 | 实现与证据 |
| --- | --- |
| 同一 LUN/范围任一时刻只有一个有效所有者 | `validator.py` 扫描 owner、registration、key index 和 epoch；`test_protocol.py`、`test_chaos_acceptance.py` |
| 旧注册键复用不能恢复旧节点权限 | key 只是值；新注册生成新 `registration_id/generation`，无更新授权的旧节点复用被拒；`test_registration_identity`、混沌旧路径阶段 |
| 旧路径恢复后继续写新所有者区域必须失败 | 路径代次/fence、registration tombstone、reservation/reset epoch 多重校验；目标区间保持零或旧数据；`test_authorized_key_reuse...` |
| 移除注册后排队写仍执行的问题 | 队列在 `drain_io` 提交点重新鉴权；注销测试验证 5 个排队写全部 `REGISTRATION_REMOVED` 且 backing 不变 |
| 抢占节点旧 I/O 必须明确失败 | `PREEMPT AND ABORT` 立即返回 aborted IDs；`abort_io=False` 时排空得到显式失败 completion |
| 重置/预留读回顺序导致双独占 | `snapshot()` 单锁生成 checksum 和统一版本；`verify_readback` 比对 owner/双 epoch/handoff epoch；乱序混合快照被检测 |
| 注册、抢占、释放、复位形成单一结果 | `ControlResult` + `execute` 幂等台账 + 异常回滚；`test_same_operation_id...`、`test_failed_operation_restores_state` |
| 失败后不留两个注册者或半释放区域 | 同 key 交接原子替换旧注册；失败操作恢复深拷贝；审计在每个混沌阶段后运行；内存压力下审计通过 |
| 故障切换不超过 5 秒 | 逻辑时钟预算和真实周期墙钟双指标；默认剧本 80ms，SLO 周期最大约十几 ms，门禁 5000ms |
| 吞吐 >= 基线 75%、P99 增幅 <= 20% | `slo.run_slo_benchmark` 同平面配对负载和故障线程；报告 ratios/gates，测试断言阈值 |
| 注册者/路径/等待 I/O/预留代次真实上限 | `MemoryLimits` + `BoundedMap/BoundedQueue/BoundedRing`；`run_memory_pressure()` 和 `tests/test_memory_bounds.py` |
| 未受影响 LUN 正常访问 | `business-lun` 在切换前/中/后完成 56 个写和读回；`test_fleet` 由混沌阶段覆盖 |
| 并发正确性 | 8 线程 800 次写串行提交无错误；SLO 4 线程 + 12 故障周期；完整套件 38 测试 |
| 故意错误实现能复现事故 | `unsafe.run_legacy_reproduction()` 复现排队写、旧键恢复和双读回视图三类病理，混沌报告要求 3/3 |

## 故障码

- `HANDOFF_GRANT_REQUIRED`：不同节点/主机代次复用活动 key，但没有更新的单调交接授权。
- `STALE_HANDOFF_EPOCH`：授权重放、过期或绑定到错误 LUN/节点/key。
- `REGISTRATION_REMOVED` / `REGISTRATION_FENCED` / `UNKNOWN_REGISTRATION`：token 指向的注册已移除、被 fence 或不存在。
- `STALE_RESERVATION_GENERATION`：token 的预留代次落后于当前 owner epoch。
- `STALE_RESET_EPOCH`：LUN reset 后未重新读回并签发带新 reset epoch 的 token。
- `NOT_RESERVATION_OWNER` / `RESERVATION_RELEASED` / `RESERVATION_CONFLICT`：所有权不匹配或已释放。
- `PATH_FENCED`：旧路径已被交接/注销流程 fence。
- `WAIT_QUEUE_FULL` / `CAPACITY_EXCEEDED`：等待队列、注册者、路径或代次环达到硬上限。
- `READBACK_INCONSISTENT`：原子快照与预期提交结果不一致，编排器 fail-closed，不签发新 token。

## 接入真实 SCSI/集群系统时的映射

该包是协议模型和验收 oracle，不是 Linux SCSI target 源码补丁。生产接入时建议把模型中的裁决点
映射到以下真实边界：

1. **注册身份**：不要只把 8 字节 PR key 当主机身份；在目标/集群控制面维护 key、I_T nexus、
   initiator/portal、节点 UUID、启动 incarnation、路径代次和单调 registration generation。
2. **交接授权**：`HandoffGrant` 对应集群 quorum/fencing manager、分布式锁或可靠控制面的单调
   term；真实 SCSI 数据面仍应使用 `PERSISTENT RESERVE OUT` 的 REGISTER/PREEMPT/RELEASE/CLEAR
   和 `PERSISTENT RESERVE IN` 读回。
3. ** fencing 顺序**：先 fence 旧节点路径/控制面 term 并中止旧任务，再让新节点注册/抢占；
   `PREEMPT AND ABORT` 后必须让旧路径上的迟到命令在 target 提交点失败。
4. **复位屏障**：`LOGICAL UNIT RESET`/target reset 后重新读取 registration、reservation、
   reset/任务集状态和版本号；所有客户端缓存的 owner/token 必须失效并以一次一致读回为准。
5. **队列重验**：块层或目标队列中的写请求不能只在入队时鉴权；下发到后端前必须重新检查
   generation/owner/fence epoch，并把失败稳定映射为 `RESERVATION CONFLICT`、`COMMAND ABORTED`
   或本地 I/O error，而不是重试到新所有者区域。
6. **资源上限**：在真实 target/多路径守护进程中给每个 LUN 的注册数、路径数、排队 I/O 数、
   队列字节、代次历史和事件台账设置与本仓 `MemoryLimits` 对应的硬限制和可观测指标。
7. **隔离与 SLO**：按 LUN 加锁和统计，避免一个共享 LUN 的切换阻塞其他 LUN；用本仓的
   chaos/SLO 剧本作为 CI 回归，再把真实 `fio`/ multipath 故障切换数据填入同样的阈值口径。

## 验证入口

```bash
./run_checks.sh
python3 -m unittest discover -s tests -v
python3 -m scsi_pr_validator acceptance --strict
```

所有报告均为标准 JSON；`acceptance --strict`、`chaos`、`benchmark` 和 `pressure` 在门禁失败时
返回非零退出码，适合直接接入 CI 或任务验收脚本。
