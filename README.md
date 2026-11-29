# Shadowsocks 2022 一键安装脚本

版本：`v26.11.29`

基于 [shadowsocks-rust](https://github.com/shadowsocks/shadowsocks-rust) 的 Shadowsocks 2022 一键安装与管理脚本。

## 使用

支持 Debian、Ubuntu、CentOS（`x86_64`、`aarch64`、`armv7l`）。需要 **root、Bash、curl、systemd**。新建服务使用非特权用户；systemd 低于 229 时，请选 `1024–65535` 端口。在交互终端运行：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/yahuisme/ss-2022/main/install.sh)
```

选择 `1` 安装，按提示设置端口和密钥，完成后将 `ss://` 链接导入支持所选算法的客户端。

- 默认端口 `8388`，密钥留空随机生成。
- `2022-blake3-aes-128-gcm`：默认，16 字节密钥，有 AES 硬件加速时优先。
- `2022-blake3-chacha20-poly1305`：32 字节密钥，适合无 AES 硬件加速的设备。

请在服务器防火墙和云安全组放行所选 **TCP/UDP 端口**。

## 管理

再次运行上方命令，按菜单更新、卸载、修改配置或查看链接，也可管理服务启停。

- 安装前会启用并验证时间同步：优先复用已有时间服务，否则安装 chrony；失败时不替换原代理服务。菜单 `10` 可单独执行校时。服务端需能访问时间源（出站 UDP 123），客户端也需保持时间准确。卸载代理不关闭校时。
- 配置：`/etc/ss-rust/config.json`；状态：`systemctl status ss-rust`。
- 日志：`journalctl -u ss-rust -n 50 --no-pager`。
- 修改时留空保留当前值；切换算法后密钥留空重新生成，输入 `random` 也会生成新密钥。更改后重新导入客户端。
- 更新、重装和修改保留原服务的运行及自启状态。重装可保留配置；修改仅更新端口、密钥和算法。
- **卸载删除程序、服务及 `/etc/ss-rust` 全部内容；菜单确认回车即同意。**
- 新建配置文件权限为 `0644`；编辑保留现有权限和属主。请限制主机访问，勿公开配置或链接。查看配置的输出走 stderr，仅重定向 stdout 不会隐藏这些信息。

<details>
<summary>无交互安装与帮助</summary>

须同时提供端口和密钥，且无已有安装或残留。以下为默认 AES 算法，需先安装 OpenSSL：

```bash
PASSWORD="$(openssl rand -base64 16)" && bash <(curl -fsSL https://raw.githubusercontent.com/yahuisme/ss-2022/main/install.sh) --port 8388 --password "$PASSWORD" --method 2022-blake3-aes-128-gcm
```

使用 ChaCha 时，将 `16` 改为 `32`，算法改为 `2022-blake3-chacha20-poly1305`。

在首次命令末尾加 `--help` 查看参数，或加 `--uninstall` 直接卸载，后者无需确认。

</details>

恢复不完整时，当前菜单会阻止继续修改或启停代理。请保留报出的 `${TMPDIR:-/tmp}/ss-rust.*` 目录，按其中的 `old-*` 文件和 `was-*` 状态手动恢复后再重试（仅修改配置时只备份配置和运行状态）。重新运行不会接续恢复。请勿并发运行。
