# 隔离维护测试

先完整审读 `install.sh` 与测试源码。**不要执行或 source 真实脚本入口（含 `--help`），不要在业务 VPS 上演练。** 测试只提取真实函数到普通私有 fixture；系统文件转至 scratch，服务、包、进程信号、网络和校时操作使用 mock。

依赖 Bash、Python 3.9+、jq、OpenSSL、coreutils、acl（getfacl/setfacl）、tar/xz、ShellCheck。权限用例需 root、支持 POSIX ACL 的 scratch，以及 nobody 和 daemon 账户。以下命令使用共享 `hermes-tests.slice`（2,000,000,000 字节、禁用 swap），并在执行前核验当前进程实际所在 scope 及共享祖先的内核限额。先设置 `TMPDIR` 为私有 scratch 目录：

```bash
/opt/test-tools/bin/run-bounded-test env PYTHONDONTWRITEBYTECODE=1 bash -ec '
  : "${TMPDIR:?请设置私有 scratch 目录}"
  IFS=: read -r _ _ cg < /proc/self/cgroup
  shared=${cg%/*}
  [[ ${shared##*/} == hermes-tests.slice ]] || exit 98
  for rel in "$cg" "$shared"; do
    read -r mem < "/sys/fs/cgroup$rel/memory.max"
    read -r swap < "/sys/fs/cgroup$rel/memory.swap.max"
    [[ $mem =~ ^[0-9]+$ && $mem -le 2000000000 && $swap == 0 ]] || exit 98
  done
  for file in install.sh tests/harness.sh; do bash -n "$file"; done
  shellcheck install.sh tests/harness.sh
  for test in protocol process_safety download time_sync transaction consumers; do python3 "tests/$test.py"; done
'
```

- `protocol.py`：参数/密钥/URI、IPv4/IPv6、可选缓存原子写入与链接/目录保护、残留识别。
- `process_safety.py`：进程身份与停止、查询失败拒绝、原文件元数据、恢复稳定性、真实菜单的 pending-recovery 拒绝。
- `download.py`：先校验后停止、校验/解压/版本失败、原子写入拒绝目录目标、配置权限保留、活动残缺 unit 的停止顺序。
- `time_sync.py`：现有 provider 复用、同名 alias、冲突/错误拒绝、真实同步检查的 mock 边界。
- `transaction.py`、`build_harness.py`、`harness.sh`：菜单 OR-list 上下文中的安装/更新/修改/卸载、保留配置预检、重复操作和配置单独回滚。
- `consumers.py`：真实生成/修改两方向算法切换、自定义字段与停止状态保留，状态查询正负控制。

`native_protocol.py` 另外需要已核官方发布摘要/版本的同架构 `ssurl`。在相同限额下传 `SSURL_TEST_BINARY=/path/to/verified/ssurl`，执行 `python3 tests/native_protocol.py`；未提供会 skip，不可计作完整原生验收。该工具只通过上游共享配置解析器和 URI 编解码，不启动 `ssserver`，不支持用短暂监听代替 dry-run。

读取新增调用者时同步提取依赖：快照/卸载需要 `service_active_state`；服务启动及回滚稳定性需要 `wait_service_stable` 与 `service_main_pid`。菜单有 `exit`，其后断言不可达；使用父 fixture 的 EXIT 断言或保留进程外状态检查。

这些证据不等于真实安装、服务/防火墙/校时或客户端连接验收，不保证并发、强杀和断电恢复。复用身份相同的通过证据，只补受影响、失败或缺失项。
