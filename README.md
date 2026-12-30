# Shadowsocks 2022 一键安装脚本

版本：`v26.12.31`

使用 shadowsocks-rust 部署 Shadowsocks 2022。适用于 Debian、Ubuntu 或 CentOS，支持 `x86_64`、`aarch64` 和 `armv7l`。

## 安装

请以 **root** 在交互终端运行，需 Bash、`curl` 和 systemd。文件系统须支持 POSIX ACL，脚本可安装 `acl` 工具。服务器须能访问时间源（出站 UDP `123`），客户端也要保持时间准确。

```bash
curl -fsSLo ss-2022.sh https://raw.githubusercontent.com/yahuisme/ss-2022/main/install.sh && bash ss-2022.sh
```

1. 选 `1` 安装，再选择客户端支持的算法：默认 `2022-blake3-aes-128-gcm`，也可选 `2022-blake3-chacha20-poly1305`。
2. 设置端口（默认 `8388`）。若 systemd 低于 229，新装时请选择 `1024–65535`。首次安装时，密钥留空即可随机生成。
3. 在防火墙和云安全组放行所选端口的 TCP 和 UDP 流量，再将链接导入客户端。

同时指定 `--port` 和 `--password` 即可非交互安装，仅限全新安装。密钥须用标准 Base64 编码，解码后 AES 为 16 字节、ChaCha20 为 32 字节。为避免密钥出现在命令历史或进程列表中，建议通过菜单生成。

## 管理

在下载目录运行 `bash ss-2022.sh`。选 `4` 修改配置，选 `5` 查看连接信息，选 `8` 重启服务（不要发送 HUP）。**配置和链接含密钥，请勿公开。**

| 项目 | 位置或命令 |
| --- | --- |
| 配置文件 | `/etc/ss-rust/config.json` |
| 最近日志 | `journalctl -u ss-rust -n 50 --no-pager` |
| 参数说明 | `bash ss-2022.sh --help` |

选 `1` 重装并保留原配置，可收紧旧版默认权限。自定义属主、权限和已有服务单元不会被重置。恢复失败时，请保留提示中的备份目录。

### 卸载

卸载会删除程序、服务及 `/etc/ss-rust` 下的全部配置，保留恢复目录。请先备份。

菜单选 `3` 后，**回车即确认，输入 `n` 取消**。`--uninstall` 不询问。

[隔离测试说明](tests/README.md)
