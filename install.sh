#!/usr/bin/env bash
# shellcheck disable=SC2034,SC2155

# Shadowsocks Rust 2022 安装管理脚本 v26.12.31
# 安装、更新、卸载、配置和 systemd 服务管理。

set -euo pipefail

# --- 脚本配置与变量 ---
readonly SCRIPT_VERSION="26.12.31"
readonly INSTALL_DIR="/etc/ss-rust"
readonly BINARY_PATH="/usr/local/bin/ss-rust"
readonly CONFIG_PATH="${INSTALL_DIR}/config.json"
readonly VERSION_FILE="${INSTALL_DIR}/ver.txt"
readonly SYSTEMD_SERVICE_FILE="/etc/systemd/system/ss-rust.service"

# --- 加密配置常量 ---
readonly DEFAULT_ENCRYPTION_METHOD="2022-blake3-aes-128-gcm"
readonly AES_KEY_BYTES=16
readonly CHACHA_KEY_BYTES=32
readonly DEFAULT_PORT=8388
readonly MIN_PORT=1
readonly MAX_PORT=65535

# --- 网络配置常量 ---
readonly NETWORK_TIMEOUT=10
readonly DOWNLOAD_TIMEOUT=60
readonly MAX_RETRIES=3
readonly SERVICE_START_WAIT=1
readonly SERVICE_START_ATTEMPTS=5

# --- 颜色定义 ---
readonly C_RESET=$'\033[0m'
readonly C_RED=$'\033[91m'
readonly C_GREEN=$'\033[92m'
readonly C_YELLOW=$'\033[93m'
readonly C_BLUE=$'\033[94m'
readonly C_CYAN=$'\033[96m'
readonly C_MAGENTA=$'\033[95m'

# --- 临时目录和失败恢复 ---
TMP_DIR=""
RELEASE_DIR=""

init_temp_dir() {
    TMP_DIR=$(mktemp -d -t ss-rust.XXXXXX) ||
        error "无法创建临时目录。"
}

cleanup() {
    if [[ -f "${TMP_DIR}/KEEP" ]]; then
        warn "恢复材料保留在: $TMP_DIR"
    elif [[ -d "$TMP_DIR" ]]; then
        rm -rf "$TMP_DIR" || warn "无法清理临时目录: $TMP_DIR"
    fi
}

cleanup_uninstall_residue() {
    # 本次原子替换的暂存文件由创建者清理，前缀不代表其他文件的所有权。
    # 不删除其他会话或回滚失败留下的恢复目录。
    rm -rf /etc/systemd/system/ss-rust.service.d /run/ss-rust || return 1
}

BACKUP_ACTIVE=false
INSTALL_COMMITTED=false

service_active_state() {
    local state
    state=$(systemctl show ss-rust --property=ActiveState 2>/dev/null) || return 1
    case "$state" in
        ActiveState=active) printf 'true\n' ;;
        ActiveState=inactive|ActiveState=failed) printf 'false\n' ;;
        *) return 1 ;;
    esac
}

restore_install_state() {
    [[ "$BACKUP_ACTIVE" == true ]] || return 0
    local failed=false name target staged
    local scope=${BACKUP_SCOPE:-install}
    local -a files=(binary version config service)
    if [[ "$scope" == config ]]; then files=(config); fi
    # 只在替换程序或已尝试重启时停止进程；未重启的服务仍使用旧配置。
    if [[ "$scope" == install || "${CONFIG_RESTART_ATTEMPTED:-false}" == true ]]; then
        if [[ -f "$SYSTEMD_SERVICE_FILE" || -f "${TMP_DIR}/was-active" ]]; then
            if ! systemctl stop ss-rust; then
                warn "无法停止服务，请手动恢复: $TMP_DIR"
                return 1
            fi
            if [[ "$scope" == install && ! -f "${TMP_DIR}/old-service" && ! -L "${TMP_DIR}/old-service" ]] && ! systemctl disable ss-rust; then
                warn "无法禁用新服务，请手动恢复: $TMP_DIR"
                return 1
            fi
        fi
        # unit 停止不能证明外部同路径进程已退出。
        stop_residual_processes || { warn "无法确认残留进程已停止，请手动恢复: $TMP_DIR"; return 1; }
    fi
    for name in "${files[@]}"; do
        case "$name" in
            binary) target="$BINARY_PATH" ;;
            version) target="$VERSION_FILE" ;;
            config) target="$CONFIG_PATH" ;;
            service) target="$SYSTEMD_SERVICE_FILE" ;;
        esac
        if [[ -f "${TMP_DIR}/old-$name" || -L "${TMP_DIR}/old-$name" ]]; then
            # 同目录暂存并原子替换，保留快照权限/属主/时间，不覆盖运行中的 inode。
            staged=$(mktemp "${target}.restore.XXXXXX") || { failed=true; continue; }
            if ! cp -pP "${TMP_DIR}/old-$name" "$staged" || ! mv -fT "$staged" "$target"; then
                rm -f "$staged" || true
                failed=true
            fi
        else
            rm -f "$target" || failed=true
        fi
    done
    if [[ ${DIR_ACL_CHANGED:-false} == true ]]; then
        setfacl -b "$INSTALL_DIR" || failed=true
    fi
    if [[ "$scope" == install && -f "${TMP_DIR}/had-no-install-dir" && -d "$INSTALL_DIR" ]]; then
        rmdir "$INSTALL_DIR" || failed=true
    fi
    if command -v systemctl >/dev/null 2>&1; then
        if [[ "$scope" == install ]]; then
            systemctl daemon-reload || failed=true
            if [[ -f "${TMP_DIR}/was-enabled-runtime" ]]; then
                systemctl enable --runtime ss-rust || failed=true
            elif [[ -f "${TMP_DIR}/was-enabled" ]]; then
                systemctl enable ss-rust || failed=true
            elif [[ -f "${TMP_DIR}/was-disabled" ]]; then
                systemctl disable ss-rust || failed=true
            fi
        fi
        if [[ "$failed" == false ]]; then
            if [[ -f "${TMP_DIR}/was-active" && ( "$scope" == install || "${CONFIG_RESTART_ATTEMPTED:-false}" == true ) ]]; then
                if [[ ! -f "$SYSTEMD_SERVICE_FILE" ]] || ! systemctl restart ss-rust || ! wait_service_stable; then failed=true; fi
            elif [[ "$scope" == install && -f "$SYSTEMD_SERVICE_FILE" ]]; then
                systemctl stop ss-rust || failed=true
            fi
        fi
    fi
    if [[ "$failed" == true ]]; then
        warn "回滚未完成，请手动恢复: $TMP_DIR"
        return 1
    fi
}

on_exit() {
    local status=$?
    if [[ -n ${RELEASE_DIR:-} ]]; then
        rm -rf -- "$RELEASE_DIR" || warn "无法清理下载目录: $RELEASE_DIR"
    fi
    if [[ $status -ne 0 && "$BACKUP_ACTIVE" == true && "$INSTALL_COMMITTED" != true ]]; then
        warn "操作失败，正在恢复原有安装..."
        : > "${TMP_DIR}/KEEP" || { warn "无法标记恢复材料: $TMP_DIR"; return 1; }
        if restore_install_state; then
            rm -f "${TMP_DIR}/KEEP" || return 1
        fi
    fi
    # 仅主 shell 退出时清理；菜单子 shell 退出不清理（TMP_DIR 跨菜单操作共享）
    [[ $$ == "$BASHPID" ]] && cleanup
    return "$status"
}

trap 'on_exit' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

backup_install_state() {
    INSTALL_COMMITTED=false
    BACKUP_ACTIVE=false
    BACKUP_SCOPE=${1:-install}
    CONFIG_RESTART_ATTEMPTED=false
    DIR_ACL_CHANGED=false
    if [[ -f "${TMP_DIR}/KEEP" ]]; then
        error "有未恢复的备份，请先处理: $TMP_DIR"
    fi
    local was_active
    was_active=$(service_active_state) || error "无法确认服务运行状态，未修改安装或快照。"
    if [[ "$was_active" == true && ! -f "$SYSTEMD_SERVICE_FILE" ]]; then
        error "服务正在运行，但缺少本地 unit 文件，无法保证回滚。"
    fi
    mkdir -p "$TMP_DIR" || error "创建临时目录失败。"
    rm -f "${TMP_DIR}/old-"{binary,version,config,service} "${TMP_DIR}/was-"{active,enabled,enabled-runtime,disabled} \
        "${TMP_DIR}/had-no-install-dir" || error "清理旧快照失败。"
    if [[ -f "$CONFIG_PATH" || -L "$CONFIG_PATH" ]]; then cp -pP "$CONFIG_PATH" "${TMP_DIR}/old-config" || error "备份配置文件失败，已中止操作。"; fi
    if [[ "$was_active" == true ]]; then
        : > "${TMP_DIR}/was-active" || error "保存服务状态失败。"
    fi
    if [[ "$BACKUP_SCOPE" == config ]]; then
        BACKUP_ACTIVE=true
        return 0
    fi
    if [[ ! -e "$INSTALL_DIR" && ! -L "$INSTALL_DIR" ]]; then
        : > "${TMP_DIR}/had-no-install-dir" || error "保存安装目录状态失败。"
    fi
    if [[ -f "$BINARY_PATH" || -L "$BINARY_PATH" ]]; then cp -pP "$BINARY_PATH" "${TMP_DIR}/old-binary" || error "备份旧程序失败，已中止操作。"; fi
    if [[ -f "$VERSION_FILE" || -L "$VERSION_FILE" ]]; then cp -pP "$VERSION_FILE" "${TMP_DIR}/old-version" || error "备份版本文件失败，已中止操作。"; fi
    if [[ -f "$SYSTEMD_SERVICE_FILE" || -L "$SYSTEMD_SERVICE_FILE" ]]; then cp -pP "$SYSTEMD_SERVICE_FILE" "${TMP_DIR}/old-service" || error "备份服务文件失败，已中止操作。"; fi
    if [[ -f "$SYSTEMD_SERVICE_FILE" ]] && command -v systemctl >/dev/null 2>&1; then
        local enabled_state
        enabled_state=$(systemctl is-enabled ss-rust 2>/dev/null) || {
            [[ $? = 1 ]] || error "读取服务自启状态失败。"
        }
        case "$enabled_state" in
            enabled|enabled-runtime|disabled)
                : > "${TMP_DIR}/was-$enabled_state" || error "保存服务状态失败。" ;;
            static|indirect|alias|generated|transient|linked|linked-runtime|masked|masked-runtime) : ;;
            *) error "无法识别服务自启状态。" ;;
        esac
    fi
    BACKUP_ACTIVE=true
}

# 按实际输出 fd 判断：重定向到 stderr 后，fd 1 即 stderr 的目标。
# shellcheck disable=SC2059 # printf 包装器，格式串均来自脚本常量
cprintf() {
    local arg
    local -a args=()
    if [[ -t 1 && -z "${NO_COLOR+x}" && "${TERM:-dumb}" != dumb ]]; then
        printf "$@"
    else
        for arg in "$@"; do
            arg=${arg//${C_RESET}/}
            arg=${arg//${C_RED}/}
            arg=${arg//${C_GREEN}/}
            arg=${arg//${C_YELLOW}/}
            arg=${arg//${C_BLUE}/}
            arg=${arg//${C_CYAN}/}
            arg=${arg//${C_MAGENTA}/}
            args+=("$arg")
        done
        printf "${args[@]}"
    fi
}

# --- 日志函数 ---
info() { cprintf '%b[信息]%b %s\n' "$C_BLUE" "$C_RESET" "$1" >&2; }
success() { cprintf '%b[成功]%b %s\n' "$C_GREEN" "$C_RESET" "$1" >&2; }
warn() { cprintf '%b[警告]%b %s\n' "$C_YELLOW" "$C_RESET" "$1" >&2; }
error() {
    local msg="$1"
    local code="${2:-1}"
    cprintf '%b[错误]%b %s\n' "$C_RED" "$C_RESET" "$msg" >&2
    exit "$code"
}

# --- 界面助手 ---
draw_divider() {
    printf '%s\n' "────────────────────────────────────"
}

menu_item() { # <颜色> <编号> <说明>
    local color="$1" num="$2" label="$3"
    cprintf "  %b%-2s%b %s\n" "$color" "$num" "$C_RESET" "$label"
}

# --- 安全网络请求函数 ---
readonly CURL_USER_AGENT="ss-rust-manager/$SCRIPT_VERSION"

safe_curl() {
    local url="$1"

    curl -s -fL --retry "$MAX_RETRIES" \
        --connect-timeout "$NETWORK_TIMEOUT" \
        --max-time "$NETWORK_TIMEOUT" \
        --tlsv1.2 \
        --user-agent "$CURL_USER_AGENT" \
        "$url"
}

download_file() {
    local output="$1"
    local url="$2"

    curl -fsSL --retry "$MAX_RETRIES" \
        --connect-timeout "$NETWORK_TIMEOUT" \
        --max-time "$DOWNLOAD_TIMEOUT" \
        --tlsv1.2 \
        --user-agent "$CURL_USER_AGENT" \
        -o "$output" "$url"
}

decode_base64() {
    if base64 --help 2>&1 | grep -q -- '--strict'; then
        base64 --decode --strict
    else
        base64 --decode
    fi
}

# --- 基础检查函数 ---
check_root() {
    if [[ "$EUID" -ne 0 ]]; then
        error "此脚本必须以 root 权限运行，请使用 sudo。"
    fi
}

check_systemd() {
    command -v systemctl >/dev/null 2>&1 ||
        error "未找到 systemd/systemctl，此脚本无法安装或管理服务。"
}

check_tty() {
    if ! ( : </dev/tty ) 2>/dev/null; then
        error "交互模式需要可用的 TTY，请使用完整参数执行非交互安装。"
    fi
}

# --- 端口可用性检查 ---
check_port_available() {
    local port="$1" listeners occupied
    if listeners=$(ss -H -lntu "sport = :$port" 2>/dev/null); then
        [[ -z $listeners ]] || error "端口 ${port} 已被占用，请选择其他端口。"
        return 0
    fi
    # Older ss may not support -H; a successful netstat query covers both protocols.
    if command -v netstat >/dev/null 2>&1 && listeners=$(netstat -tuln 2>/dev/null) &&
       occupied=$(awk -v p=":$port" '$4 ~ p"$" {print "occupied"; exit}' <<< "$listeners"); then
        [[ -z "$occupied" ]] || error "端口 ${port} 已被占用，请选择其他端口。"
        return 0
    fi
    error "无法查询 TCP/UDP 监听状态，请检查 ss 或 netstat。" 3
}

validate_port() {
    local port="$1"
    # 拒绝前导 0 与 0 本身：避免 bash 八进制解析歧义，且端口应无前导零
    [[ "$port" =~ ^[1-9][0-9]{0,4}$ && "$port" -le "$MAX_PORT" ]] ||
        error "端口 $port 无效，必须在 ${MIN_PORT}-${MAX_PORT} 范围内。"
}

check_service_port() {
    local port="$1" new_unit="${2:-false}" version user
    (( port < 1024 )) || return 0
    if [[ "$new_unit" == false && -f "$SYSTEMD_SERVICE_FILE" ]]; then
        user=$(systemctl show ss-rust --property=User) || error "无法读取服务用户。"
        [[ "$user" != User= && "$user" != User=root ]] || return 0
    fi
    version=$(systemctl --version) || error "无法读取 systemd 版本。"
    [[ "$version" =~ ^systemd[[:space:]]+([0-9]+) ]] || error "无法识别 systemd 版本。"
    (( BASH_REMATCH[1] >= 229 )) || error "当前 systemd 不支持非特权用户监听低端口，请使用 1024-65535 端口。"
}

validate_version() {
    local version="$1"
    [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]] ||
        error "版本号格式无效: $version"
}

# --- 密码验证函数 ---
validate_password() {
    local password="$1"
    local key_bytes="$2"
    
    # 检查是否为严格有效的 Base64
    if [[ ! "$password" =~ ^[A-Za-z0-9+/]+={0,2}$ || $((${#password} % 4)) -ne 0 ]]; then
        error "密码必须是有效的 Base64 编码字符串。"
    fi
    local decoded_file canonical_password
    decoded_file=$(mktemp "${TMP_DIR}/decoded-key.XXXXXX") || error "创建临时文件失败。"
    if ! printf '%s' "$password" | decode_base64 >"$decoded_file" 2>/dev/null; then
        rm -f "$decoded_file"
        error "密码必须是有效的 Base64 编码字符串。"
    fi

    # 检查解码后的长度
    local decoded_len
    decoded_len=$(wc -c <"$decoded_file") || error "读取密钥长度失败。"
    if [[ "$decoded_len" -ne "$key_bytes" ]]; then
        rm -f "$decoded_file"
        error "密码解码后的长度必须为 ${key_bytes} 字节，当前为 ${decoded_len} 字节。"
    fi
    canonical_password=$(base64 <"$decoded_file" | tr -d '\n') || error "编码密钥失败。"
    rm -f "$decoded_file"
    [[ "$password" == "$canonical_password" ]] || \
        error "密码必须使用规范的 Base64 编码格式。"
}

get_key_bytes() {
    case "$1" in
        2022-blake3-aes-128-gcm) echo "$AES_KEY_BYTES" ;;
        2022-blake3-chacha20-poly1305) echo "$CHACHA_KEY_BYTES" ;;
        *) error "不支持的加密方式: $1" ;;
    esac
}

# 宽松校验：用于读取/更新既有配置，不强制规范 Base64（shadowsocks-rust 运行时接受无填充 key），
# 避免用户手动修改过的合法配置阻断更新、修改或查看。
validate_existing_password() {
    local password="$1" key_bytes="$2"

    # 仅检查字符集与解码长度；不要求 4 的倍数长度（无 padding 的标准 base64 合法；
    # base64url 字符 -_ 非法，上游 STANDARD 字母表与下方正则均拒绝）
    if [[ ! "$password" =~ ^[A-Za-z0-9+/]+={0,2}$ ]]; then
        error "配置中的密码不是有效的 Base64 字符串，请先备份，再通过选项 1 重装并选择重新配置。"
    fi
    # Normalize only optional padding, then reuse strict decoding and pad-bit checks.
    local unpadded="${password%%=*}" normalized
    normalized="$unpadded"
    while (( ${#normalized} % 4 != 0 )); do normalized+='='; done
    [[ ${#password} -le ${#normalized} ]] || error "配置中的 Base64 填充无效。"
    validate_password "$normalized" "$key_bytes"
}

validate_existing_config_values() {
    local port="$1" password="$2" method="$3" key_bytes

    validate_port "$port"
    key_bytes=$(get_key_bytes "$method") || error "获取密钥长度失败。"
    validate_existing_password "$password" "$key_bytes"
}

validate_ipv4() {
    local ip="$1" octet
    local -a octets
    [[ "$ip" =~ ^(0|[1-9][0-9]{0,2})(\.(0|[1-9][0-9]{0,2})){3}$ ]] || return 1
    IFS=. read -ra octets <<< "$ip"
    for octet in "${octets[@]}"; do
        ((10#$octet <= 255)) || return 1
    done
}

validate_ipv6() {
    local ip="$1" tail group left right count=0 compressed=false
    local -a groups
    [[ "$ip" == *:* ]] || return 1
    [[ "$ip" != :* || "$ip" == ::* ]] || return 1
    [[ "$ip" != *: || "$ip" == *:: ]] || return 1
    if [[ "$ip" == *.* ]]; then
        tail=${ip##*:}
        validate_ipv4 "$tail" || return 1
        ip="${ip%:*}:0:0"
    fi
    [[ "$ip" =~ ^[0-9a-fA-F:]+$ && "$ip" != *:::* ]] || return 1
    if [[ "$ip" == *::* ]]; then
        compressed=true
        left=${ip%%::*}; right=${ip#*::}
        [[ "$right" != *::* ]] || return 1
        ip="${left}${left:+:}${right}"
        ip=${ip%:}
    else
        [[ "$ip" != :* && "$ip" != *: ]] || return 1
    fi
    if [[ -n "$ip" ]]; then
        IFS=: read -ra groups <<< "$ip"
        for group in "${groups[@]}"; do
            [[ "$group" =~ ^[0-9a-fA-F]{1,4}$ ]] || return 1
            count=$((count + 1))
        done
    fi
    if [[ "$compressed" == true ]]; then
        ((count < 8))
    else
        ((count == 8))
    fi
}

get_public_ip() {
    local cached_ip="" cache_file="${INSTALL_DIR}/.public-ip" staged ip service family
    local only=${1:-dual}
    # 缓存可选；不读取链接，不把失败的时间查询当成新鲜缓存。
    if [[ ! -L "$cache_file" && -f "$cache_file" && -r "$cache_file" &&
          -n "$(find "$cache_file" -mmin -1440 -print 2>/dev/null)" ]]; then
        cached_ip=$(<"$cache_file") || cached_ip=""
    fi
    if { [[ $only != 6 ]] && validate_ipv4 "$cached_ip"; } ||
       { [[ $only != 4 && "$cached_ip" == \[*\] ]] && validate_ipv6 "${cached_ip:1:${#cached_ip}-2}"; }; then
        echo "$cached_ip"
        return 0
    fi

    info "正在查询公网IP地址..."
    for service in https://api.ipify.org https://ip.sb https://api6.ipify.org https://ipv6.ip.sb; do
        case "$service" in
            https://api6.ipify.org|https://ipv6.ip.sb) family=6 ;;
            *) family=4 ;;
        esac
        [[ $only == dual || $family == "$only" ]] || continue
        if [[ $only == dual && $service == https://api6.ipify.org ]]; then
            warn "未能获取公网 IPv4 地址，正在尝试获取 IPv6..."
        fi
        ip=$(safe_curl "$service" | tr -d '[:space:]') || continue
        if [[ $family == 6 ]]; then
            validate_ipv6 "$ip" || continue
            ip="[$ip]"
        else
            validate_ipv4 "$ip" || continue
        fi
        # 同目录原子替换，不跟随旧链接；目录/不可写缓存不影响有效地址。
        if staged=$(mktemp "${cache_file}.XXXXXX" 2>/dev/null); then
            { printf '%s\n' "$ip" > "$staged" && mv -fT -- "$staged" "$cache_file"; } 2>/dev/null ||
                rm -f -- "$staged" 2>/dev/null || true
        fi
        printf '%s\n' "$ip"
        success "成功获取公网 IPv${family} 地址。"
        return 0
    done
    
    warn "无法获取公网IP地址，请检查网络连接。"
    return 1
}

detect_os() {
    if grep -qs "ubuntu" /etc/os-release; then
        echo "ubuntu"
    elif [[ -e /etc/debian_version ]]; then
        echo "debian"
    elif [[ -e /etc/redhat-release ]]; then
        echo "centos"
    else
        error "不支持的操作系统。支持的系统: Ubuntu, Debian, CentOS"
    fi
}

# 复用已有时间服务；缺省安装 chrony，不覆盖发行版或云厂商的时间源配置。
enable_time_sync() {
    check_systemd
    local os_type unit candidate state id line load_state attempt running=false enabled=false
    local wait_message="正在等待时间同步，最多约 60 秒..."
    local -a available=()
    os_type=$(detect_os) || error "检测系统失败。"
    for candidate in chrony chronyd systemd-timesyncd ntp ntpd ntpsec openntpd; do
        state=$(systemctl show "$candidate" --property=LoadState --property=Id 2>/dev/null) ||
            error "读取时间同步服务状态失败: $candidate"
        id=""
        load_state=""
        while IFS= read -r line; do
            case "$line" in
                Id=*) id=${line#Id=}; id=${id%.service} ;;
                LoadState=*) load_state=${line#LoadState=} ;;
            esac
        done <<< "$state"
        case "$load_state" in
            not-found|masked) continue ;;
            loaded) ;;
            *) error "读取时间同步服务状态失败: $candidate" ;;
        esac
        [[ -n "$id" ]] || error "无法识别时间同步服务: $candidate"
        for unit in "${available[@]}"; do
            [[ "$unit" != "$id" ]] || { id=""; break; }
        done
        [[ -z "$id" ]] || available+=("$id")
    done
    unit=""
    for candidate in "${available[@]}"; do
        if systemctl is-active --quiet "$candidate"; then
            [[ -z "$unit" ]] || error "多个时间同步服务正在运行，请先处理冲突。"
            unit="$candidate"
            running=true
        elif [[ $? -ne 3 ]]; then
            error "读取时间同步服务运行状态失败: $candidate"
        fi
    done
    if [[ -n "$unit" ]]; then
        available=("$unit")
    elif (( ${#available[@]} == 0 )); then
        info "正在安装 chrony 时间同步服务..."
        install_dependencies "$os_type" chrony || error "安装 chrony 失败。"
        if [[ "$os_type" == centos ]]; then available=(chronyd); else available=(chrony); fi
    fi
    # 优先复用运行中的服务，否则选择已启用的服务。查询失败不等于未启用。
    for candidate in "${available[@]}"; do
        if state=$(systemctl is-enabled "$candidate" 2>/dev/null); then
            case "$state" in
                enabled) enabled=true ;;
                enabled-runtime) ;;
                *) error "读取时间同步服务自启状态异常: $candidate ($state)" ;;
            esac
            unit="$candidate"
            break
        elif [[ $? -ne 1 || $state != disabled ]]; then
            error "读取时间同步服务自启状态失败: $candidate"
        fi
    done
    unit=${unit:-${available[0]}}
    if [[ $enabled == false ]]; then
        info "正在开启自动时间同步: $unit"
        systemctl enable "$unit" || error "开启自动时间同步失败。"
        if ! state=$(systemctl is-enabled "$unit" 2>/dev/null) || [[ $state != enabled ]]; then
            error "无法确认时间同步服务已持久启用: $unit"
        fi
    fi
    if [[ $running == false ]]; then
        systemctl start "$unit" || error "启动时间同步服务失败。"
        systemctl is-active --quiet "$unit" || error "时间同步服务未运行。"
    fi
    case "$unit" in
        chrony|chronyd)
            command -v chronyc >/dev/null 2>&1 || error "未找到 chronyc，无法核验同步结果。"
            if ! chronyc waitsync 1 1 0 1 >/dev/null; then
                info "$wait_message"
                chronyc waitsync 60 1 0 1 || error "时间尚未同步，请检查时间源及出站 UDP 123 后重试。"
            fi
            ;;
        *)
            for ((attempt=0; attempt<60; attempt++)); do
                if ! state=$(timedatectl show --property=NTPSynchronized 2>/dev/null); then
                    # systemd 219 没有 timedatectl show，使用固定英文状态输出。
                    state=$(LC_ALL=C timedatectl status 2>/dev/null) || error "读取时间同步结果失败。"
                fi
                if [[ "$state" == NTPSynchronized=yes || "$state" =~ NTP[[:space:]]synchronized:[[:space:]]+yes ]]; then
                    break
                fi
                if (( attempt == 0 )); then info "$wait_message"; fi
                if (( attempt < 59 )); then sleep 1; fi
            done
            (( attempt < 60 )) || error "时间尚未同步，请检查时间源及出站 UDP 123 后重试。"
            ;;
    esac
    success "自动时间同步已开启，系统时间已同步。"
}

detect_arch() {
    # 使用静态链接的 musl 构建，不依赖系统 glibc 版本，兼容老发行版。
    case "$(uname -m)" in
        x86_64) echo "x86_64-unknown-linux-musl" ;;
        aarch64) echo "aarch64-unknown-linux-musl" ;;
        armv7l) echo "armv7-unknown-linux-musleabihf" ;;
        *) error "不支持的CPU架构: $(uname -m). 支持的架构: x86_64, aarch64, armv7l" ;;
    esac
}

check_dependencies() {
    info "正在检查必要的依赖工具..."
    local os_type="$1"
    local dependencies=("curl" "jq" "tar" "xz" "openssl" "pgrep")
    local missing_deps=()

    for dep in "${dependencies[@]}"; do
        if ! command -v "$dep" &>/dev/null; then
            missing_deps+=("$dep")
        fi
    done

    if ! command -v setfacl >/dev/null || ! command -v getfacl >/dev/null; then
        missing_deps+=(acl)
    fi

    # ss and netstat are interchangeable for the port probe; install ss only
    # when neither tool is available on a minimal system.
    if ! command -v ss &>/dev/null && ! command -v netstat &>/dev/null; then
        missing_deps+=("ss")
    fi

    if [[ ${#missing_deps[@]} -gt 0 ]]; then
        warn "检测到以下依赖缺失: ${missing_deps[*]}"
        if [[ "${non_interactive:-false}" == "true" ]]; then
            info "将在非交互模式下自动安装..."
        else
            read -r -p " -> 是否需要现在自动安装它们? (Y/n): " choice < /dev/tty || error "输入已终止。"
            if [[ "$choice" =~ ^[Nn]$ ]]; then
                error "缺少必要的依赖，脚本无法继续运行。"
            fi
        fi
        install_dependencies "$os_type" "${missing_deps[@]}" || error "安装依赖失败。"
    fi
    success "所有依赖均已满足。"
}

install_dependencies() {
    local os_type="$1"
    shift
    local deps_to_install=("$@")
    info "正在安装依赖: ${deps_to_install[*]}"

    local packages=()
    for dep in "${deps_to_install[@]}"; do
        case "$dep" in
            xz) 
                if [[ "$os_type" == "ubuntu" || "$os_type" == "debian" ]]; then
                    packages+=("xz-utils")
                else
                    packages+=("xz")
                fi
                ;;
            pgrep)
                if [[ "$os_type" == "ubuntu" || "$os_type" == "debian" ]]; then
                    packages+=("procps")
                else
                    packages+=("procps-ng")
                fi
                ;;
            ss)
                if [[ "$os_type" == "ubuntu" || "$os_type" == "debian" ]]; then
                    packages+=("iproute2")
                else
                    packages+=("iproute")
                fi
                ;;
            *) packages+=("$dep") ;;
        esac
    done

    case "$os_type" in
        ubuntu|debian)
            export DEBIAN_FRONTEND=noninteractive
            apt-get -o DPkg::Lock::Timeout=600 update -y || error "更新软件源失败。"
            apt-get -o DPkg::Lock::Timeout=600 install -y "${packages[@]}" || error "安装依赖失败。"
            ;;
        centos)
            yum install -y epel-release &>/dev/null || true
            yum install -y "${packages[@]}" || error "安装依赖失败。"
            ;;
    esac
    
    success "依赖安装完成。"
}

get_latest_version() {
    info "正在获取 shadowsocks-rust 的最新版本号..."
    local latest_version
    
    if ! latest_version=$(safe_curl "https://api.github.com/repos/shadowsocks/shadowsocks-rust/releases/latest" | jq -r '.tag_name // empty'); then
        error "获取最新版本失败，请检查网络连接或稍后重试。"
    fi

    if [[ -z "$latest_version" ]]; then
        error "获取最新版本失败，请检查网络连接或稍后重试。"
    fi
    
    latest_version="${latest_version#v}"
    validate_version "$latest_version"
    echo "$latest_version"
}

prepare_download() {
    local version="$1" arch="$2"
    PREPARED_BINARY=""
    RELEASE_DIR=$(mktemp -d "${TMP_DIR}/release.XXXXXX") || error "创建下载目录失败。"
    local download_url="https://github.com/shadowsocks/shadowsocks-rust/releases/download/v${version}/shadowsocks-v${version}.${arch}.tar.xz"
    local download_path="${RELEASE_DIR}/ss-rust.tar.xz"
    local checksum_path="${RELEASE_DIR}/ss-rust.tar.xz.sha256"

    info "正在下载 shadowsocks-rust v${version}..."

    if ! download_file "$download_path" "$download_url"; then
        error "下载失败，请检查网络连接或稍后重试。"
    fi

    info "正在下载校验文件..."
    if ! download_file "$checksum_path" "${download_url}.sha256"; then
        error "下载校验文件失败，已停止安装。"
    fi

    info "正在验证下载文件..."
    if [[ ! -s "$download_path" ]]; then
        error "下载的文件无效或为空。"
    fi
    # 取首行首个字段，兼容 CRLF 和没有末尾换行的摘要。
    local checksum=''
    IFS=$' \t\r' read -r checksum _ < "$checksum_path" || [[ -n "$checksum" ]] ||
        error "下载的校验文件无效或为空。"
    if [[ ! "$checksum" =~ ^[0-9A-Fa-f]{64}$ ]]; then
        error "下载的校验文件无效或为空。"
    fi
    if ! printf '%s  %s\n' "$checksum" "$download_path" | sha256sum -c - >/dev/null; then
        error "下载文件 SHA-256 校验失败。"
    fi

    info "正在解压并验证程序..."
    if ! tar -xf "$download_path" -C "$RELEASE_DIR" ssserver; then
        error "文件解压失败，可能下载文件已损坏。"
    fi
    if [[ ! -f "${RELEASE_DIR}/ssserver" || -L "${RELEASE_DIR}/ssserver" ]]; then
        error "解压后未找到 ssserver 普通文件。"
    fi
    local actual_version
    chmod 755 "${RELEASE_DIR}/ssserver" || error "设置程序权限失败。"
    actual_version=$("${RELEASE_DIR}/ssserver" --version) || error "下载的程序无法运行。"
    [[ "$actual_version" == "shadowsocks $version" ]] || error "下载的程序版本不符。"
    PREPARED_BINARY="${RELEASE_DIR}/ssserver"
}

download_and_install() {
    local version="$1"
    [[ -n "${PREPARED_BINARY:-}" && -f "$PREPARED_BINARY" ]] || error "缺少已验证的程序。"
    # 先准备临时文件，再原子替换，避免写入中断留下损坏二进制。
    [[ -d "$INSTALL_DIR" ]] || mkdir -m 700 "$INSTALL_DIR" || error "创建安装目录失败。"
    local new_binary
    new_binary=$(mktemp "${BINARY_PATH}.new.XXXXXX") || error "创建临时文件失败。"
    if ! install -m 755 "$PREPARED_BINARY" "$new_binary" || ! mv -fT "$new_binary" "$BINARY_PATH"; then
        rm -f "$new_binary" || true
        error "替换程序失败。"
    fi

    # 创建版本文件
    local new_version
    new_version=$(mktemp "${VERSION_FILE}.new.XXXXXX") || error "创建临时文件失败。"
    if ! printf '%s\n' "$version" > "$new_version" || ! chmod 644 "$new_version" ||
       ! chown root:root "$new_version" || ! mv -fT "$new_version" "$VERSION_FILE"; then
        rm -f "$new_version" || true
        error "写入版本失败。"
    fi

    info "程序 v${version} 已写入。"
}

# --- 配置写入函数 ---
# 仅接管新文件或旧版 root:root 0644 默认权限。自定义权限及命名 ACL 原样保留。
protect_config() {
    local target=$1 new_unit=$2 attrs acl="" user=nobody uid
    if [[ -f "$CONFIG_PATH" ]]; then
        attrs=$(stat -c '%u:%g:%a:%h' "$CONFIG_PATH") || return 1
        if [[ $attrs == 0:0:644:1 ]]; then
            acl=$(getfacl -cpsn "$CONFIG_PATH") || return 1
        fi
        if [[ $attrs != 0:0:644:1 || -n $acl ]]; then
            [[ $target == "$CONFIG_PATH" ]] && return 0
            cp --attributes-only --preserve=mode,ownership -- "$CONFIG_PATH" "$target"
            return
        fi
    fi
    if [[ $new_unit == false && -f "$SYSTEMD_SERVICE_FILE" ]]; then
        user=$(systemctl show ss-rust --property=User) || return 1
        [[ $user == User=* && $user != *$'\n'* ]] || return 1
        user=${user#User=}
    fi
    uid=$(id -u -- "${user:-root}") || return 1
    [[ $uid =~ ^[0-9]+$ ]] || return 1
    # 只给服务 UID 读权限，不给共享的 nobody 组；root 服务无需额外授权。
    acl='u::rw-,g::---,o::---'
    if [[ $uid != 0 ]]; then acl+=",u:$uid:r--"; fi
    if [[ $target != "$CONFIG_PATH" ]]; then chown root:root "$target" || return 1; fi
    setfacl --set "$acl" "$target" || return 1
    [[ $uid != 0 ]] || return 0

    if [[ ${BACKUP_SCOPE:-install} == install && -f ${TMP_DIR}/had-no-install-dir ]]; then
        setfacl --set "u::rwx,u:$uid:--x,g::---,o::---" "$INSTALL_DIR"
        return
    fi
    # 旧版在严格 umask 下可能无法穿越目录；不改链接、自定义属主或已有 ACL。
    attrs=$(stat -c '%u:%g:%a' "$INSTALL_DIR") || return 1
    if [[ $attrs == 0:0:700 || $attrs == 0:0:750 ]]; then
        acl=$(getfacl -cpsn "$INSTALL_DIR") || return 1
        if [[ -z $acl ]]; then
            DIR_ACL_CHANGED=true
            setfacl -m "u:$uid:--x" "$INSTALL_DIR" || return 1
        fi
    fi
}

write_config() {
    local port="$1"
    local password="$2"
    local method="$3"
    local new_unit="${4:-false}"
    
    # 低端口需要 systemd 的 ambient capability 支持；保留已有 root 服务。
    (( port >= 1024 )) || check_service_port "$port" "$new_unit"
    # 确保安装目录存在
    [[ -d "$INSTALL_DIR" ]] || mkdir -m 700 "$INSTALL_DIR" || { warn "创建安装目录失败。"; return 1; }

    # 同一次读取校验并合并原配置；暂存失败不替换原文件。
    local tmp_config source=/dev/null existing=false
    if [[ ( -e "$CONFIG_PATH" || -L "$CONFIG_PATH" ) && ! -f "$CONFIG_PATH" ]]; then
        warn "配置路径不是普通文件。"
        return 1
    fi
    if [[ -f "$CONFIG_PATH" ]]; then
        source="$CONFIG_PATH"
        existing=true
    fi
    tmp_config=$(mktemp "${CONFIG_PATH}.tmp.XXXXXX") || { warn "创建临时文件失败。"; return 1; }
    if ! SS_CONFIG_KEY="$password" jq -se --argjson existing "$existing" \
        --argjson server_port "$port" \
        --arg method "$method" \
        '(if $existing then
            if length == 1 and (.[0] | type == "object") then .[0] else error("expected one JSON object") end
        else {
            "server": "::",
            "fast_open": false,
            "mode": "tcp_and_udp",
            "timeout": 300,
            "no_delay": true
        } end)
        | .server_port = $server_port | .password = env.SS_CONFIG_KEY | .method = $method' \
        "$source" > "$tmp_config" || ! protect_config "$tmp_config" "$new_unit"; then
        rm -f "$tmp_config" || true
        return 1
    fi
    if ! mv -fT "$tmp_config" "$CONFIG_PATH"; then
        # Missing staging after an interrupted rename means it may have committed.
        if [[ ! -e "$tmp_config" ]]; then return 2; fi
        rm -f "$tmp_config" || true
        return 1
    fi
}

prompt_method() {
    local current=${1:-} method_choice hint='默认: 1'
    [[ -z $current ]] || hint='回车保留'
    printf '%s\n' "  1. 2022-blake3-aes-128-gcm" "  2. 2022-blake3-chacha20-poly1305" "  有 AES 加速优先 AES，否则选 ChaCha。" >&2
    while true; do
        read -r -p " -> 加密方式 [1-2] ($hint): " method_choice < /dev/tty || error "输入已终止。"
        case "$method_choice" in
            '') echo "${current:-$DEFAULT_ENCRYPTION_METHOD}"; return ;;
            1) echo '2022-blake3-aes-128-gcm'; return ;;
            2) echo '2022-blake3-chacha20-poly1305'; return ;;
            *) warn "无效的加密方式选项，请输入 1、2 或直接回车。" ;;
        esac
    done
}

prompt_port() {
    local current=${1:-} in_use=${2:-} new_port hint="默认: ${DEFAULT_PORT}"
    [[ -z $current ]] || hint="当前: $current"
    while true; do
        read -r -p " -> 请输入端口 [${MIN_PORT}-${MAX_PORT}] ($hint): " new_port < /dev/tty || error "输入已终止。"
        new_port=${new_port:-${current:-$DEFAULT_PORT}}
        if ! ( validate_port "$new_port" ) 2>/dev/null; then
            warn "输入无效，请输入一个 ${MIN_PORT} 到 ${MAX_PORT} 之间的数字。"
            continue
        fi
        if [[ $new_port == "$in_use" ]] || ( check_port_available "$new_port" ) 2>/dev/null; then
            echo "$new_port"
            return
        else
            [[ $? -ne 3 ]] || error "无法查询 TCP/UDP 监听状态，请检查 ss 或 netstat。" 3
            warn "端口 ${new_port} 已被占用，请换一个端口。"
        fi
    done
}

prompt_password() {
    local method=$1 current_method=${2:-} current_password=${3:-} key_bytes new_password_input
    local hint='回车随机'
    key_bytes=$(get_key_bytes "$method") || error "获取密钥长度失败。"
    if [[ -n $current_method ]]; then
        hint='回车保留，切换加密方式时回车则随机生成；random 随机'
    fi
    while true; do
        read -r -s -p " -> 密钥 (${key_bytes} 字节的规范 Base64，输入不回显；$hint): " new_password_input < /dev/tty || error "输入已终止。"
        printf '\n' >&2
        if [[ $method == "$current_method" && ( -z $new_password_input || $new_password_input == "$current_password" ) ]]; then
            # 原密钥已按原算法验证，保留无填充格式。
            printf '%s\n' "$current_password"
            return
        fi
        if [[ -z $new_password_input || ( -n $current_method && $new_password_input == random ) ]]; then
            new_password_input=$(openssl rand -base64 "$key_bytes") || error "生成随机密码失败。"
            validate_password "$new_password_input" "$key_bytes"
            success "已生成随机密码。"
            break
        fi
        if ( validate_password "$new_password_input" "$key_bytes" ) 2>/dev/null; then break; fi
        warn "密码无效：必须是 ${key_bytes} 字节的规范 Base64 编码。"
    done
    printf '%s\n' "$new_password_input"
}

create_systemd_service() {
    local staged
    info "正在创建 systemd 服务..."
    staged=$(mktemp "${SYSTEMD_SERVICE_FILE}.tmp.XXXXXX") || error "创建服务暂存文件失败。"
    if ! cat > "$staged" << EOF
[Unit]
Description=Shadowsocks-rust Server Service
After=network.target network-online.target
Wants=network-online.target

[Service]
Type=simple
User=nobody
AmbientCapabilities=CAP_NET_BIND_SERVICE
ExecStart=$BINARY_PATH -c $CONFIG_PATH
Restart=on-failure
RestartSec=3
LimitNOFILE=65535
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=full

[Install]
WantedBy=multi-user.target
EOF
    then
        rm -f -- "$staged" || true
        error "写入服务失败。"
    fi
    if ! chmod 644 "$staged" || ! mv -fT -- "$staged" "$SYSTEMD_SERVICE_FILE"; then
        rm -f -- "$staged" || true
        error "替换服务文件失败。"
    fi
    if ! systemctl daemon-reload; then
        error "systemd daemon-reload 失败。"
    fi
    if [[ ! -f "${TMP_DIR}/old-service" && ! -L "${TMP_DIR}/old-service" ]]; then
        systemctl enable ss-rust || error "ss-rust 服务设置开机自启失败。"
        success "Systemd 服务已创建并设为开机自启。"
    else
        success "Systemd 服务已重建，保留原自启状态。"
    fi
}

service_main_pid() {
    local pid exe
    pid=$(systemctl show ss-rust --property=MainPID) || return 1
    [[ "$pid" =~ ^MainPID=([1-9][0-9]*)$ ]] || return 1
    pid=${BASH_REMATCH[1]}
    exe=$(readlink "/proc/$pid/exe") || return 1
    # 已删除的程序仍属于待清理的残留进程，但不能证明启动成功。
    [[ "$exe" == "$BINARY_PATH" ]] || return 1
    printf '%s\n' "$pid"
}

wait_service_stable() {
    local attempt pid='' observed_pid stable=false
    for ((attempt=1; attempt<=SERVICE_START_ATTEMPTS; attempt++)); do
        if systemctl is-active --quiet ss-rust && pid=$(service_main_pid); then
            stable=true
            break
        fi
        sleep "$SERVICE_START_WAIT"
    done
    # Type=simple 的 active 不是就绪通知；确认同一真实主进程持续存活。
    if [[ "$stable" == true ]]; then
        for ((attempt=1; attempt<=SERVICE_START_ATTEMPTS; attempt++)); do
            sleep "$SERVICE_START_WAIT"
            if ! systemctl is-active --quiet ss-rust || ! observed_pid=$(service_main_pid) || [[ "$observed_pid" != "$pid" ]]; then
                stable=false
                break
            fi
        done
    fi
    [[ "$stable" == true ]] && return 0
    warn "服务启动失败，请检查配置或查看日志"
    journalctl -u ss-rust --no-pager -n 20 >&2 || true
    return 1
}

manage_service() {
    if ! command -v systemctl &> /dev/null; then
        error "未找到 systemd，无法管理服务。"
    fi
    if [[ ! -f "$SYSTEMD_SERVICE_FILE" ]]; then
        error "shadowsocks-rust 未安装，无法执行操作。"
    fi

    case "$1" in
        start|stop|restart)
            info "正在执行: systemctl $1 ss-rust"
            if systemctl "$1" ss-rust; then
                if [[ "$1" == "start" || "$1" == "restart" ]]; then
                    wait_service_stable || return 1
                    success "服务主进程持续运行"
                else
                    success "服务已停止。"
                fi
            else
                error "$1 命令执行失败"
            fi
            ;;
        status)
            cprintf '%b\n' "\\n${C_YELLOW}=== 服务状态 ===${C_RESET}"
            systemctl status --full --no-pager ss-rust || true
            cprintf '%b\n' "\\n${C_YELLOW}=== 最新日志 ===${C_RESET}"
            journalctl -u ss-rust --no-pager -n 10 || true
            ;;
        *)
            error "无效的操作: $1"
            ;;
    esac
}

# 只处理安装路径对应的进程，不按名称盲目 pkill（名称可被其他程序复用）。
ss_rust_pids() {
    local candidates status pid exe
    if candidates=$(pgrep -x 'ss-rust|ssserver'); then
        :
    else
        status=$?
        [[ $status -eq 1 ]] && return 0
        return 2
    fi
    for pid in $candidates; do
        [[ "$pid" =~ ^[1-9][0-9]*$ ]] || return 2
        if ! exe=$(readlink "/proc/$pid/exe"); then
            [[ ! -d "/proc/$pid" ]] && continue
            return 2
        fi
        if [[ "$exe" == "$BINARY_PATH" || "$exe" == "$BINARY_PATH (deleted)" ]]; then
            printf '%s\n' "$pid"
        fi
    done
}

stop_residual_processes() {
    local pids pid exe attempt
    pids=$(ss_rust_pids) || return 1
    for pid in $pids; do
        # 信号发出前再次确认身份，避免将同名的其他程序终止。
        if ! exe=$(readlink "/proc/$pid/exe"); then
            [[ ! -d "/proc/$pid" ]] && continue
            return 1
        fi
        [[ "$exe" == "$BINARY_PATH" || "$exe" == "$BINARY_PATH (deleted)" ]] || continue
        if ! kill -TERM "$pid"; then
            [[ ! -d "/proc/$pid" ]] || return 1
        fi
    done
    for ((attempt=1; attempt<=SERVICE_START_ATTEMPTS; attempt++)); do
        pids=$(ss_rust_pids) || return 1
        [[ -z "$pids" ]] && return 0
        sleep "$SERVICE_START_WAIT"
    done
    return 1
}

has_installation_residue() {
    [[ -e "$BINARY_PATH" || -L "$BINARY_PATH" || -e "$INSTALL_DIR" || -L "$INSTALL_DIR" ||
       -e "$SYSTEMD_SERVICE_FILE" || -L "$SYSTEMD_SERVICE_FILE" ||
       -e "${SYSTEMD_SERVICE_FILE}.d" || -L "${SYSTEMD_SERVICE_FILE}.d" ]] && return 0
    # 安装入口允许先补依赖；卸载入口无法检查时必须进入流程并明确失败。
    if ! command -v pgrep >/dev/null 2>&1; then
        [[ "${1:-}" != install ]]
        return
    fi
    local pids
    # 检查失败也进入卸载流程，在删除文件前明确报错。
    pids=$(ss_rust_pids) || return 0
    [[ -n "$pids" ]]
}

run_uninstall_logic() {
    info "正在卸载 shadowsocks-rust..."
    local active
    active=$(service_active_state) || error "无法确认服务运行状态，已中止卸载。"
    
    # 停止并禁用服务
    if command -v systemctl >/dev/null 2>&1; then
        if [[ -f "$SYSTEMD_SERVICE_FILE" || "$active" == true ]] || systemctl is-enabled --quiet ss-rust 2>/dev/null; then
            info "正在停止并禁用服务..."
            systemctl stop ss-rust &>/dev/null || error "无法停止 ss-rust 服务，已中止卸载。"
            systemctl disable ss-rust &>/dev/null || error "无法禁用服务，已中止卸载。"
        fi
    fi
    # 无论 unit 是否存在/活跃，都独立检查并验证外部残留进程。
    stop_residual_processes || error "无法确认 ss-rust 残留进程已停止，已中止卸载。"
    active=$(service_active_state) || error "无法确认服务已停止，已中止卸载。"
    [[ "$active" == false ]] || error "ss-rust 服务仍在运行，已中止卸载。"

    # 删除所有相关文件、配置和临时备份
    info "正在删除所有相关文件和配置..."
    rm -f "$BINARY_PATH" "$SYSTEMD_SERVICE_FILE" || error "删除程序或服务失败。"
    rm -rf "$INSTALL_DIR" || error "删除配置失败。"
    cleanup_uninstall_residue || error "清理卸载残留失败。"

    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload || error "systemd 重载失败。"
        systemctl reset-failed ss-rust >/dev/null 2>&1 || true
    fi

    success "卸载完成；恢复目录不自动删除。"
}

install_flow() {
    local configure="$1" port="${2:-}" password="${3:-}" method="${4:-$DEFAULT_ENCRYPTION_METHOD}" version="${5:-}"
    local os_type arch path config_line current_port="" current_password current_method new_unit=false

    check_systemd
    if [[ -L "$SYSTEMD_SERVICE_FILE" && ! -f "$SYSTEMD_SERVICE_FILE" ]]; then
        error "服务 unit 是已屏蔽或失效的符号链接，请先手动处理。"
    fi
    # 重建 unit 时不继承未纳入快照的用户覆盖；已有完整安装继续保留原 unit/drop-in。
    if [[ ( ! -f "$SYSTEMD_SERVICE_FILE" || ! -f "$BINARY_PATH" ) &&
          ( -e "${SYSTEMD_SERVICE_FILE}.d" || -L "${SYSTEMD_SERVICE_FILE}.d" ) ]]; then
        error "检测到残留的 systemd drop-in，请先备份并卸载或手动处理后重试。"
    fi
    for path in "$BINARY_PATH" "$VERSION_FILE" "$CONFIG_PATH" "$SYSTEMD_SERVICE_FILE"; do
        [[ ! -e "$path" || -f "$path" ]] || error "安装路径不是普通文件: $path"
    done
    if [[ ! -f "$SYSTEMD_SERVICE_FILE" || ! -f "$BINARY_PATH" ]]; then new_unit=true; fi
    os_type=$(detect_os) || error "检测系统失败。"
    arch=$(detect_arch) || return 1
    check_dependencies "$os_type" || error "检查依赖失败。"
    if [[ "$configure" == false ]]; then
        config_line=$(load_config) || return 1
        IFS=$'\t' read -r current_port current_password current_method _ <<< "$config_line"
        validate_existing_config_values "$current_port" "$current_password" "$current_method"
        if [[ "$new_unit" == true ]]; then check_service_port "$current_port" true; fi
    else
        # 命令行参数已在 main 校验。交互重装允许沿用运行中的端口，停机后再确认。
        if [[ -z $port ]]; then
            # 重配仍会合并旧配置中的其他字段；无法合并时不能停掉运行中的服务。
            if [[ -f $CONFIG_PATH || -L $CONFIG_PATH ]]; then
                current_port=$(load_config reconfigure) || return 1
                if [[ ! -f $SYSTEMD_SERVICE_FILE ]] || ! systemctl is-active --quiet ss-rust; then current_port=""; fi
            fi
            method=$(prompt_method) || exit $?
            info "使用加密方式: ${method}"
            port=$(prompt_port '' "$current_port") || exit $?
            password=$(prompt_password "$method") || exit $?
        else
            check_port_available "$port"
        fi
        check_service_port "$port" "$new_unit"
    fi
    enable_time_sync || error "时间同步失败，已中止安装。"
    version=${version:-$(get_latest_version)} || error "获取版本失败。"
    # 网络、校验、解压和可执行性检查完成后，才快照并停用现有服务。
    prepare_download "$version" "$arch" || error "准备程序失败。"
    backup_install_state || error "备份失败。"
    if [[ -f "${TMP_DIR}/was-active" ]]; then
        info "正在暂时停止旧服务，以安全替换程序..."
        systemctl stop ss-rust || error "无法停止旧服务，已中止操作。"
    fi
    # 缺少程序时重建残留 unit，但保留旧文件直到新 unit 可原子替换，避免回滚时无 unit 可停止。
    if [[ "$new_unit" == true && -f "$SYSTEMD_SERVICE_FILE" ]]; then
        warn "检测到残留的 systemd 服务文件（程序不存在），将重建服务。"
    fi

    stop_residual_processes || error "无法确认残留的 ss-rust 进程已停止，已中止操作。"
    if [[ "$configure" == true ]]; then check_port_available "$port"; fi
    download_and_install "$version" || error "安装程序失败。"

    if [[ "$configure" == true ]]; then
        write_config "$port" "$password" "$method" "$new_unit" || error "写入配置失败。"
        success "配置文件已创建于 $CONFIG_PATH"
    else
        protect_config "$CONFIG_PATH" "$new_unit" || error "设置配置权限失败，请检查服务用户及 ACL 支持。"
    fi
    # 新装或修复残留时发布 unit；完整安装的 unit 不变。
    if [[ "$new_unit" == true ]]; then
        create_systemd_service || error "创建服务失败。"
    fi
    if [[ ( ! -f "${TMP_DIR}/old-service" && ! -L "${TMP_DIR}/old-service" ) || -f "${TMP_DIR}/was-active" ]]; then
        manage_service "restart" || error "启动服务失败。"
    else
        info "服务在操作前处于停止状态，完成后保持停止。"
    fi
    INSTALL_COMMITTED=true
}

do_install() {
    if [[ -f "$BINARY_PATH" ]]; then
        warn "检测到 shadowsocks-rust 已安装。"
        read -r -p " -> 是否要重新安装? (y/N): " choice < /dev/tty || error "输入已终止。"
        if [[ ! "$choice" =~ ^[Yy]$ ]]; then
            info "安装已取消。"
            return
        fi
        if [[ -f "$CONFIG_PATH" ]]; then
            read -r -p " -> 是否保留当前配置? (Y/n): " keep_choice < /dev/tty || error "输入已终止。"
            if [[ "$keep_choice" =~ ^[Nn]$ ]]; then
                info "将覆盖现有安装并重新配置..."
                install_flow true || error "安装失败。"
            else
                info "将重新安装并保留现有配置..."
                install_flow false || error "安装失败。"
            fi
        else
            install_flow true || error "安装失败。"
        fi
    else
        install_flow true || error "安装失败。"
    fi

    success "安装完成；已有服务保留原运行状态。"
    ( view_config ) || warn "安装已完成，但无法显示配置；可稍后从菜单查看。"
}

installed_version() {
    local output version
    [[ -f $BINARY_PATH && -x $BINARY_PATH && ! -L $BINARY_PATH ]] || return 1
    output=$("$BINARY_PATH" --version) || return 1
    [[ $output == 'shadowsocks '* ]] || return 1
    version=${output#shadowsocks }
    validate_version "$version"
    printf '%s' "$version"
}

do_update() {
    local current_version latest_version
    current_version=$(installed_version) || error "无法确认已安装程序的实际版本，已停止更新。"
    latest_version=$(get_latest_version) || error "获取版本失败。"

    if [[ "$current_version" == "$latest_version" ]]; then
        info "您当前已是最新版本: v$current_version"
        return
    fi
    # sort -V 中 ~ 排在正式版之前；将预发行后缀按此规则比较。
    if ! LC_ALL=C sort -CV <<< "${current_version/-/\~}"$'\n'"${latest_version/-/\~}"; then
        warn "未能确认 v$latest_version 高于已安装的 v$current_version，保留现有版本。"
        return
    fi

    info "发现新版本，准备从 v$current_version 更新到 v$latest_version..."
    
    install_flow false "" "" "$DEFAULT_ENCRYPTION_METHOD" "$latest_version" || error "更新失败。"
    success "更新完成！"
}

do_uninstall() {
    if ! has_installation_residue; then
        warn "未发现任何 shadowsocks-rust 相关文件，无需卸载。"
        return
    fi

    warn "将删除程序、服务及全部配置；恢复目录不自动删除。"
    read -r -p " -> 确认卸载 shadowsocks-rust? (Y/n，回车确认): " choice < /dev/tty || error "输入已终止。"
    if [[ -n "$choice" && ! "$choice" =~ ^[Yy]$ ]]; then
        info "已取消卸载操作。"
        return
    fi

    run_uninstall_logic
}

load_config() {
    [[ -f "$CONFIG_PATH" ]] || error "找不到配置文件，请先执行安装。"
    # 重配只替换端口、密钥和算法；停服前也要检查仍将沿用的监听配置。
    jq -ser --arg action "${1:-read}" '
        if length != 1 then error("expected one config") else .[0] end |
        if type != "object" or (.server|type) != "string" or .server == "" or
           any(.ipv6_only, .fast_open, .no_delay; . != null and type != "boolean") or
           (.mode != null and .mode != "tcp_only" and .mode != "udp_only" and .mode != "tcp_and_udp") or
           (.timeout != null and (.timeout|type != "number" or . < 0 or floor != .)) then
            error("invalid listener")
        elif $action == "reconfigure" then (.server_port | numbers) // ""
        elif (.server_port|type)=="number" and (.server_port|floor)==.server_port and
             (.password|type)=="string" and (.method|type)=="string" then
            [.server_port, .password, .method, (.ipv6_only == true), .server] | @tsv
        else error("invalid config") end' "$CONFIG_PATH" 2>/dev/null ||
        error "配置文件格式错误，无法读取必要信息。"
}

do_modify_config() {
    info "加载当前配置..."
    local current_port current_password current_method new_port new_password config_line
    config_line=$(load_config) || return 1
    IFS=$'\t' read -r current_port current_password current_method _ <<< "$config_line"
    validate_existing_config_values "$current_port" "$current_password" "$current_method"

    info "当前配置："
    info "  端口: $current_port"
    info "  密钥: $current_password"
    info "  加密方式: $current_method"
    echo ""
    info "请输入新配置 (直接回车则保留当前值)"

    local new_method
    new_method=$(prompt_method "$current_method") || exit $?
    new_port=$(prompt_port "$current_port" "$current_port") || exit $?
    new_password=$(prompt_password "$new_method" "$current_method" "$current_password") || exit $?

    # 检查是否有变化
    if [[ "$new_port" == "$current_port" && "$new_password" == "$current_password" && "$new_method" == "$current_method" ]]; then
        info "配置无变化，操作已取消。"
        return
    fi

    # 在补装依赖和备份前拒绝不支持的低端口，写入前仍复核服务身份。
    if [[ $new_port != "$current_port" ]]; then check_service_port "$new_port"; fi
    # 旧版安装可能尚未安装 ACL 工具；自定义权限不需要迁移。
    if { ! command -v getfacl >/dev/null || ! command -v setfacl >/dev/null; } &&
       [[ $(stat -c '%u:%g:%a:%h' "$CONFIG_PATH") == 0:0:644:1 ]]; then
        local os_type
        os_type=$(detect_os) || error "检测系统失败。"
        check_dependencies "$os_type" || error "检查依赖失败。"
    fi
    # 输入期间端口可能已被占用。
    if [[ $new_port != "$current_port" ]]; then check_port_available "$new_port"; fi
    backup_install_state config || error "备份失败。"
    info "正在写入新配置..."
    if write_config "$new_port" "$new_password" "$new_method"; then
        :
    else
        # 仅确定未替换时解除回滚；可能已换入的配置由退出处理恢复。
        if [[ $? -eq 1 && $DIR_ACL_CHANGED == false ]]; then BACKUP_ACTIVE=false; fi
        error "写入配置失败。"
    fi

    if [[ -f "${TMP_DIR}/was-active" ]]; then
        info "正在重启服务以应用新配置..."
        CONFIG_RESTART_ATTEMPTED=true
        manage_service "restart" || error "启动服务失败。"
    else
        info "服务当前处于停止状态，配置已更新，将在下次启动时生效。"
    fi
    INSTALL_COMMITTED=true
    
    success "配置修改成功！"
    ( view_config ) || warn "配置已修改，但无法显示；可稍后从菜单查看。"
}

generate_ss_url() {
    printf '%s' "$3" | jq -sRr --arg host "$1" --arg port "$2" --arg method "$4" --arg name "$5" '
        "ss://\($method | @uri):\(. | @uri)@\($host):\($port)#\($name | @uri)"'
}

# shellcheck disable=SC2120
view_config() {
    local ip_address="${1:-}"
    local port password method node_name ss_link config_line listen_address ipv6_only only=dual
    config_line=$(load_config) || return 1
    IFS=$'\t' read -r port password method ipv6_only listen_address <<< "$config_line"
    validate_existing_config_values "$port" "$password" "$method"
    node_name=$(hostname) || return 1
    node_name+=-ss2022

    # 全零 IPv6 通配地址在未指定 ipv6_only 时支持双栈。
    if validate_ipv4 "$listen_address"; then
        only=4
    elif [[ $ipv6_only == true || ( $listen_address == *:* && ${listen_address//[0:]/} != '' ) ]]; then
        only=6
    fi
    [[ -n "$ip_address" ]] || ip_address=$(get_public_ip "$only") || ip_address=""
    if [[ "$ip_address" == *:* && "$ip_address" != \[*\] ]]; then
        ip_address="[$ip_address]"
    fi
    if [[ ( $only == 4 && $ip_address == *:* ) || ( $only == 6 && -n $ip_address && $ip_address != *:* ) ]]; then
        warn "当前配置仅监听 IPv${only}，请手动填写 IPv${only} 地址。"
        ip_address=""
    fi

    {
        echo ""
        draw_divider
        cprintf '%b\n' "  ${C_CYAN}Shadowsocks-2022 配置信息${C_RESET}"
        draw_divider
        cprintf '%b\n' "  ${C_YELLOW}节点名称:${C_RESET}       ${node_name}"
        if [[ -n "$ip_address" ]]; then
            cprintf '%b\n' "  ${C_YELLOW}服务器地址:${C_RESET}     ${ip_address}"
        else
            cprintf '%b\n' "  ${C_YELLOW}服务器地址:${C_RESET}     请手动填写服务器地址"
        fi
        cprintf '%b\n' "  ${C_YELLOW}端口:${C_RESET}           ${port}"
        cprintf '%b\n' "  ${C_YELLOW}密码:${C_RESET}           ${password}"
        cprintf '%b\n' "  ${C_YELLOW}加密方式:${C_RESET}       ${method}"
        draw_divider
        echo ""
        if [[ -n "$ip_address" ]]; then
            ss_link=$(generate_ss_url "$ip_address" "$port" "$password" "$method" "$node_name") || error "生成链接失败。"
            cprintf '%b\n' "  ${C_GREEN}SS链接:${C_RESET}"
            cprintf '%b\n' "  ${ss_link}"
        else
            cprintf '%b\n' "  ${C_YELLOW}SS链接:${C_RESET} 无法生成，请手动填写服务器地址"
        fi
        echo ""
        if [[ -n "$ip_address" ]]; then
            cprintf '%b\n' "  ${C_BLUE}提示:${C_RESET} 用支持 SS-2022 的客户端导入链接；先启动服务并放行 TCP/UDP 端口。"
        fi
        draw_divider
    } >&2
}

main_menu() {
    while true; do
        cprintf '%b\n' "${C_CYAN} Shadowsocks-rust 管理脚本${C_RESET}"
        cprintf '%b\n' "${C_YELLOW} Version: v${SCRIPT_VERSION}${C_RESET}"
        draw_divider

        local status_info version active
        if [[ -f $SYSTEMD_SERVICE_FILE && -f $CONFIG_PATH ]] && version=$(installed_version 2>/dev/null); then
            if ! active=$(service_active_state); then
                status_info="${C_YELLOW}v${version} (状态未知)${C_RESET}"
            elif [[ $active == true ]]; then
                status_info="${C_GREEN}v${version} (运行中)${C_RESET}"
            else
                status_info="${C_YELLOW}v${version} (已停止)${C_RESET}"
            fi
        elif [[ -e $BINARY_PATH || -e $SYSTEMD_SERVICE_FILE || -e $CONFIG_PATH || -e $VERSION_FILE ]]; then
            status_info="${C_YELLOW}安装不完整，请检查程序、服务和配置${C_RESET}"
        else
            status_info="${C_RED}未安装${C_RESET}"
        fi
        cprintf '%b\n' "  状态: ${status_info}"
        draw_divider

        menu_item "$C_GREEN" "1." "安装"
        menu_item "$C_CYAN" "2." "更新"
        menu_item "$C_RED" "3." "卸载"
        draw_divider
        menu_item "$C_YELLOW" "4." "修改加密方式/端口/密钥"
        menu_item "$C_CYAN" "5." "查看配置信息"
        draw_divider
        menu_item "$C_CYAN" "6." "启动服务"
        menu_item "$C_RED" "7." "停止服务"
        menu_item "$C_CYAN" "8." "重启服务"
        menu_item "$C_MAGENTA" "9." "查看服务状态"
        menu_item "$C_CYAN" "10." "时间同步"
        draw_divider
        menu_item "$C_YELLOW" "0." "退出脚本"
        draw_divider

        read -r -p "请输入您的选项 [0-10]: " choice < /dev/tty || { info "输入终止，退出脚本。"; exit 0; }

        if [[ -f "${TMP_DIR}/KEEP" && "$choice" != 0 && "$choice" != 5 && "$choice" != 9 && "$choice" != 10 ]]; then
            warn "有未恢复的备份，当前只允许查看信息、状态、时间同步或退出：$TMP_DIR"
            continue
        fi

        case "$choice" in
            # 菜单操作在子 shell 中执行：内部 error() 只终止本次操作，不退出整个脚本。
            # 子 shell 内显式设置 EXIT trap：操作失败(error/set -e)时同样触发回滚与状态恢复。
            # 子 shell 失败退出码用 || true 吸收，避免 set -e 使菜单整体退出。
            1) ( trap 'on_exit' EXIT; do_install ) || true ;;
            2) ( trap 'on_exit' EXIT; do_update ) || true ;;
            3) ( trap 'on_exit' EXIT; do_uninstall ) || true ;;
            4) ( trap 'on_exit' EXIT; do_modify_config ) || true ;;
            5) ( trap 'on_exit' EXIT; view_config ) || true ;;
            6) ( trap 'on_exit' EXIT; manage_service "start" ) || true ;;
            7) ( trap 'on_exit' EXIT; manage_service "stop" ) || true ;;
            8) ( trap 'on_exit' EXIT; manage_service "restart" ) || true ;;
            9) ( trap 'on_exit' EXIT; manage_service "status" ) || true ;;
            10) ( trap 'on_exit' EXIT; enable_time_sync ) || true ;;
            0) 
                info "感谢使用！"
                exit 0 
                ;;
            *) 
                warn "无效的选项，请输入正确的数字 (0-10)。"
                ;;
        esac

        echo ""
        read -r -p "按回车键返回主菜单..." < /dev/tty || break
    done
}

# --- 脚本入口 ---
main() {
    # 优先检查并响应帮助选项，普通用户查阅说明不应被 root 权限拦截
    local arg argc=$#
    for arg in "$@"; do
        if [[ "$arg" == -u || "$arg" == --uninstall ]] && [[ $argc -ne 1 ]]; then
            error "卸载选项必须单独使用。" 2
        fi
        if [[ "$arg" == "-h" || "$arg" == "--help" ]]; then
            if [[ $# -ne 1 ]]; then
                error "选项 $arg 不接受多余参数" 2
            fi
            cat << EOF
Shadowsocks-rust 管理脚本 v${SCRIPT_VERSION}

用法:
  $0 [选项]

选项:
  -p, --port <端口>     指定端口 (1-65535)
  -w, --password <密码> 指定 Base64 编码的密钥
  -m, --method <方式>   2022-blake3-aes-128-gcm 或 2022-blake3-chacha20-poly1305
  -u, --uninstall       完全卸载 shadowsocks-rust（无需交互确认）
  -h, --help            显示此帮助信息

示例:
  # 交互式安装
  $0

  # 一键安装 (指定端口和随机密码，默认 AES-128-GCM)
  $0 --port 8388 --password \$(openssl rand -base64 16)

  # 使用 ChaCha20-Poly1305
  $0 --port 8388 --password \$(openssl rand -base64 32) --method 2022-blake3-chacha20-poly1305
EOF
            exit 0
        fi
    done

    check_root

    local ss_port=""
    local ss_password=""
    local ss_method="$DEFAULT_ENCRYPTION_METHOD"

    # 参数解析
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -p|--port)
                if [[ -z "${2:-}" || "$2" =~ ^- ]]; then
                    error "参数 $1 需要指定端口号" 2
                fi
                ss_port="$2"
                shift 2
                ;;
            -w|--password)
                if [[ -z "${2:-}" || "${2:-}" =~ ^- ]]; then
                    error "参数 $1 需要指定密码" 2
                fi
                ss_password="$2"
                shift 2
                ;;
            -m|--method)
                if [[ -z "${2:-}" || "$2" =~ ^- ]]; then
                    error "参数 $1 需要指定加密方式" 2
                fi
                (get_key_bytes "$2") >/dev/null 2>&1 || error "不支持的加密方式: $2" 2
                ss_method="$2"
                shift 2
                ;;
            -u|--uninstall)
                if [[ $# -ne 1 ]]; then
                    error "选项 $1 不接受多余参数" 2
                fi
                init_temp_dir
                run_uninstall_logic || error "卸载失败。"
                exit 0
                ;;
            *)
                error "未知参数: $1. 使用 -h 或 --help 查看帮助信息。" 2
                ;;
        esac
    done

    init_temp_dir

    # 一键安装模式
    if [[ -n "$ss_port" && -n "$ss_password" ]]; then
        non_interactive=true
        info "=== 进入一键安装模式 ==="

        # 验证参数
        validate_port "$ss_port"
        
        validate_password "$ss_password" "$(get_key_bytes "$ss_method")"

        # 与菜单卸载共用残留判定，避免漏掉孤立 drop-in 或进程。
        if has_installation_residue install; then
            error "检测到 shadowsocks-rust 已安装或存在残留文件，请先执行 --uninstall 清理后再安装。"
        fi

        info "开始检查依赖、下载并安装..."
        install_flow true "$ss_port" "$ss_password" "$ss_method" || error "安装失败。"

        success "安装完成。"
        ( view_config ) || warn "安装已完成，但无法显示配置；可稍后从菜单查看。"
        exit 0
        
    elif [[ $argc -gt 0 ]]; then
        error "一键安装需要同时提供 --port 和 --password。" 2
    else
        check_tty
        main_menu
    fi
}

# 执行主函数
main "$@"
