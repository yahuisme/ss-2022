# Shadowsocks 2022 一键安装脚本

版本：`v26.12.18`

## 使用

以 **root** 在 Debian、Ubuntu 或 CentOS（`x86_64`、`aarch64`、`armv7l`）的交互终端运行，需 Bash、`curl` 和 systemd。systemd 低于 229 时，新装请选择 `1024–65535` 端口：

```bash
curl -fsSLo ss-2022.sh https://raw.githubusercontent.com/yahuisme/ss-2022/main/install.sh && bash ss-2022.sh
```

选择 `1` 安装。默认端口 `8388`，默认算法 `2022-blake3-aes-128-gcm`，也可选 `2022-blake3-chacha20-poly1305`；密钥留空随机生成。在防火墙和云安全组放行所选 TCP/UDP 端口，再将链接导入支持所选算法的客户端。

新装需文件系统支持 POSIX ACL，脚本可安装 `acl` 工具。安装前会启用并核验时间同步；服务器需能访问时间源（出站 UDP 123），客户端也要保持时间准确。

## 管理

再次运行 `bash ss-2022.sh` 进入菜单。配置：`/etc/ss-rust/config.json`；日志：`journalctl -u ss-rust -n 50 --no-pager`。配置和链接含密钥，请勿公开。旧版默认权限可通过菜单 `1` 重装并保留配置来收紧；自定义属主、权限及已有服务单元不会被重置。应用配置请用 `8` 重启，不要发送 HUP。

**卸载会删除程序、服务和 `/etc/ss-rust` 下的全部配置。菜单卸载时回车即确认；命令行 `--uninstall` 不询问。**

参数及无交互安装：`bash ss-2022.sh --help`。恢复失败时，保留脚本报出的备份目录，手动恢复后再重试。
