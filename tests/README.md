# 隔离维护测试

先审读 `install.sh` 和测试源码。**不要在业务 VPS 上运行测试，也不要直接运行或加载原脚本（包括 `--help`）。** 测试只提取真实函数到私有测试文件；系统路径重定向至临时目录，服务、包、进程信号、网络和校时操作均由测试模拟。

依赖 Bash、Python 3.9+、jq、OpenSSL、coreutils、acl（getfacl/setfacl）、tar/xz、ShellCheck。权限用例需 root、支持 POSIX ACL 的临时目录，以及 nobody 和 daemon 账户。

以下命令依赖维护机的 `/opt/test-tools`，会检查当前进程及共享 `hermes-tests.slice` 的内存上限（不超过 2,000,000,000 字节，禁用 Swap）。先将 `TMPDIR` 设为私有可写目录的绝对路径并导出，再从仓库根目录执行：

```bash
/opt/test-tools/bin/run-bounded-test /opt/test-tools/run-in-repo "$PWD" \
  bash -ec '
    : "${TMPDIR:?请设置私有临时目录}"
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
- `process_safety.py`：进程身份与停止、查询失败拒绝、原文件元数据、恢复稳定性、恢复未完成时阻止后续菜单操作。
- `download.py`：先校验后停止、校验/解压/版本失败、原子写入拒绝目录目标、配置权限保留、服务单元不完整时的停服顺序。
- `time_sync.py`：复用现有时间服务、识别别名、拒绝冲突及模拟同步检查。
- `transaction.py`、`build_harness.py`、`harness.sh`：菜单 OR-list 上下文中的安装/更新/修改/卸载、保留配置预检、重复操作和配置单独回滚。
- `consumers.py`：生成和修改配置时的双向算法切换、自定义字段与停止状态保留，状态查询正负控制。

`native_protocol.py` 另外需要已核官方发布摘要/版本的同架构 `ssurl`。将 `SSURL_TEST_BINARY` 设为该二进制文件的绝对路径并导出，再在同一限额下执行 `python3 tests/native_protocol.py`。未设置时该项会跳过，不能算作原生验证通过。该测试只验证上游配置解析和 URI 编解码，不启动 `ssserver`，也不监听端口。

提取函数时须一并提取依赖：快照/卸载需要 `service_active_state`；服务启动及回滚稳定性需要 `wait_service_stable` 与 `service_main_pid`。菜单有 `exit`，其后断言不可达；请在父进程捕获退出状态或检查外部文件。

这些证据不等于真实安装、服务/防火墙/校时或客户端连接验收，不保证并发、强杀和断电恢复。复用身份相同的通过证据，只补受影响、失败或缺失项。
