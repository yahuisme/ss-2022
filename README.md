# Shadowsocks 2022 一键安装脚本

版本：`v26.12.22`

## 使用

适用于 Debian、Ubuntu 或 CentOS，支持 `x86_64`、`aarch64` 和 `armv7l`。以 **root** 在交互终端运行，需 Bash、`curl` 和 systemd。

安装前请确认：

- 文件系统支持 POSIX ACL。脚本可安装 `acl` 工具。
- 服务器能访问时间源（出站 UDP 123）。脚本会启用并核验时间同步，客户端也须保持时间准确。
- 若 systemd 版本低于 229，新装时请选择 `1024–65535` 范围内的端口。

```bash
curl -fsSLo ss-2022.sh https://raw.githubusercontent.com/yahuisme/ss-2022/main/install.sh && bash ss-2022.sh
```

1. 选择 `1` 安装。默认端口为 `8388`，密钥留空时随机生成。
2. 选择客户端支持的算法：默认 `2022-blake3-aes-128-gcm`，也可选 `2022-blake3-chacha20-poly1305`。
3. 在防火墙和云安全组放行所选端口的 TCP 和 UDP 流量，再将链接导入客户端。

## 管理

在下载目录执行 `bash ss-2022.sh` 返回菜单。 **配置和链接包含密钥，请勿公开。**

| 项目 | 位置或操作 |
| --- | --- |
| 配置文件 | `/etc/ss-rust/config.json` |
| 应用配置 | 选 `8` 重启服务，不要发送 HUP |
| 最近日志 | `journalctl -u ss-rust -n 50 --no-pager` |
| 参数与非交互安装 | `bash ss-2022.sh --help` |

旧版默认权限可通过菜单 `1` 重装并保留配置来收紧。自定义属主、权限和已有服务单元不会被重置。恢复失败时保留提示的备份目录，手动恢复后再重试。

### 卸载

**菜单卸载时按回车即确认，`--uninstall` 不询问。** 卸载将删除程序、服务和 `/etc/ss-rust` 下的全部配置。请先备份，恢复目录不会自动删除。

[隔离测试说明](tests/README.md)
