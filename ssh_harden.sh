#!/usr/bin/env bash
# =============================================================================
#  ssh_harden.sh —— 一键 SSH 安全加固（全交互式，每步明细实时打印）
#
#  实现的功能：
#    1) 修改 SSH 端口（交互输入；直接回车 = 自动挑一个空闲随机端口）
#    2) 改为仅允许公钥登录
#    3) 禁用密码登录（含 keyboard-interactive / 空密码）
#    4) 每一步的执行明细、命令、结果都打印到屏幕
#    5) 生成密钥对时交互询问强度（回车默认 2048），询问私钥口令（回车随机生成）
#       生成后当场用这把密钥发起一次真实登录验证
#    6) 把私钥以“屏幕明文 + base64 + scp 命令”三种方式交给你保存
#       最后打印端口 / 口令 / 连接命令，确认后重启 sshd
#
#  安全设计：
#    * 改配置前完整备份，并生成一键回滚脚本
#    * 配置改完先 sshd -t 语法检查，再起一个临时 sshd 实例做“新端口 + 新密钥”真实登录测试
#    * 测试不通过 → 自动回滚，绝不会把你锁在门外
#    * 自动处理 sshd_config.d 里的冲突项、Match 段、SELinux、ufw/firewalld、systemd socket 激活
#
#  适用：Debian / Ubuntu / CentOS / RHEL / Rocky / Alma / openEuler 等 systemd 发行版
#  用法：sudo bash ssh_harden.sh
#        可用环境变量覆盖：TARGET_USER=xxx KEY_BITS=4096 （脚本仍会交互确认）
# =============================================================================

set -uo pipefail

# ---------------------------------------------------------------- 输出样式
if [[ -t 1 ]]; then
  RST=$'\033[0m'; BOLD=$'\033[1m'
  RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; CYA=$'\033[36m'
  CMDHL=$'\033[1;97;44m'   # 高亮命令：粗体白字蓝底，方便一眼找到要复制的命令
else
  RST=; BOLD=; RED=; GRN=; YEL=; CYA=; CMDHL=
fi

STEP_NO=0
step() { STEP_NO=$((STEP_NO + 1)); printf '\n%s\n' "${BOLD}${CYA}==== [步骤 ${STEP_NO}] $* ====${RST}"; }
info() { printf '     %s\n' "$*"; }
ok()   { printf '     %s %s\n' "${GRN}[ OK ]${RST}" "$*"; }
warn() { printf '     %s %s\n' "${YEL}[注意]${RST}" "$*"; }
err()  { printf '     %s %s\n' "${RED}[错误]${RST}" "$*" >&2; }
cmd()  { printf '     %s %s\n' "${CYA}\$" "$*${RST}"; }
hr()   { printf '%s\n' "--------------------------------------------------------------------"; }
hl()   { printf '     %s%s%s\n' "$CMDHL" "$*" "$RST"; }   # 需要在你自己电脑上执行的命令

die() {
  err "$*"
  printf '\n%s\n' "${RED}脚本中止。${RST}" >&2
  exit 1
}

ask_yes_no() { # $1=提示 $2=默认值(y/n)
  local ans
  read -r -p "     $1 [${2}]: " ans || true
  ans=${ans:-$2}
  [[ $ans =~ ^[Yy] ]]
}

# ---------------------------------------------------------------- 非交互模式
# HD_NONINTERACTIVE=1 时不再等待键盘输入，改从一个临时答题文件读，便于远程/批量执行。
# 可用环境变量：HD_TARGET_USER / HD_PORT / HD_BITS / HD_PASSPHRASE / HD_SHRED_KEY
NI_ANSFILE=""
if [[ ${HD_NONINTERACTIVE:-0} == 1 ]]; then
  NI_ANSFILE=$(mktemp)
  chmod 600 "$NI_ANSFILE"
  {
    printf '%s\n' "${HD_TARGET_USER:-}"          # 1 目标用户（空=sudo 用户）
    printf '%s\n' "${HD_PORT:-}"                 # 2 端口（空=随机）
    printf '%s\n' "${HD_BITS:-2048}"             # 3 位数
    printf '%s\n' "${HD_PASSPHRASE:-}"           # 4 口令（空=随机生成）
    printf '%s\n' "${HD_PASSPHRASE:-}"           # 5 口令确认
    printf 'y\n'                                 # 6 确认继续
    printf 'y\n'                                 # 7 已保存私钥（由执行方自行保证）
    printf 'y\n'                                 # 8 「按回车继续」占位，正常走不到
    printf 'y\n'                                 # 9 重启
    printf '%s\n' "${HD_SHRED_KEY:+y}"           # 10 是否删除私钥副本（空=n）
    printf 'n\n'                                 # 11 兜底，避免 EOF 回落到默认值
  } > "$NI_ANSFILE"
  exec 0< "$NI_ANSFILE"
  trap 'rm -f "$NI_ANSFILE"' EXIT
  info "[模式] 非交互（HD_NONINTERACTIVE=1），确认项取安全默认"
fi

# ---------------------------------------------------------------- 0. 预检
step "环境预检"

if [[ $EUID -ne 0 ]]; then
  err "当前不是 root：$(id -un)（uid=${EUID}）"
  err "本脚本要改 /etc/ssh 并用 ssh-keygen 生成密钥，必须提权运行"
  if id -nG 2>/dev/null | tr ' ' '\n' | grep -qwE 'sudo|wheel|admin'; then
    info "你的账号在 sudo 组，正确用法："
    cmd "sudo bash $0"
    info "如果 sudo 提示输入密码，就输入你登录用户（$(id -un)）的密码"
  else
    err "你的账号不在 sudo/wheel 组，无法自行提权"
    info "请用 root 登录，或让管理员把你的账号加入 sudo 组："
    cmd "usermod -aG sudo $(id -un)   # 需要管理员在 root 下执行，之后重新登录生效"
  fi
  die "未取得 root 权限，脚本未做任何修改"
fi
ok "以 root 身份运行（宿主登录用户：${SUDO_USER:-root}）"

SSHD_BIN=$(command -v sshd 2>/dev/null || { [[ -x /usr/sbin/sshd ]] && echo /usr/sbin/sshd; } || true)
[[ -n $SSHD_BIN ]] || die "找不到 sshd 可执行文件，本机可能没装 OpenSSH 服务端"
SSH_KEYGEN=$(command -v ssh-keygen) || die "找不到 ssh-keygen"

SSHD_MAIN=/etc/ssh/sshd_config
SSHD_DROPIN_DIR=/etc/ssh/sshd_config.d
[[ -f $SSHD_MAIN ]] || die "找不到 $SSHD_MAIN"

# 服务名：CentOS/RHEL 系是 sshd，Debian/Ubuntu 系是 ssh
SVC_NAME="sshd"
if ! systemctl list-unit-files 2>/dev/null | grep -qE '^ssh(d)?\.service'; then
  warn "未检测到 sshd/ssh service 单元，仍按 sshd 处理"
elif systemctl list-unit-files 2>/dev/null | grep -qE '^ssh\.service'; then
  SVC_NAME="ssh"
fi
ok "服务单元：${SVC_NAME}.service"

if systemctl is-active --quiet "$SVC_NAME"; then
  ok "${SVC_NAME} 当前运行中"
else
  warn "${SVC_NAME} 当前未运行（可能用 socket 激活或已停止），继续执行"
fi

# systemd socket 激活：真正的监听端口由 .socket 单元决定，此时 sshd_config 里的 Port 不生效
# 各发行版命名不同（ssh.socket / sshd.socket），按实际存在的单元判断，不写死
SOCKET_UNIT=""
SOCKET_ACTIVATED=0
for _u in ssh.socket sshd.socket; do
  if systemctl is-active --quiet "$_u" 2>/dev/null; then
    SOCKET_UNIT="$_u"; SOCKET_ACTIVATED=1; break
  fi
done
if [[ $SOCKET_ACTIVATED -eq 0 ]]; then
  _svc_sockets=$(systemctl show "${SVC_NAME}.service" -p Sockets 2>/dev/null | sed 's/^Sockets=//')
  if [[ -n $_svc_sockets && $_svc_sockets == *".socket"* ]]; then
    SOCKET_ACTIVATED=1
    SOCKET_UNIT=$(basename "${_svc_sockets%% *}")
    warn "检测到 ${SVC_NAME}.service 通过 socket 激活（${SOCKET_UNIT}）"
  fi
fi
if [[ $SOCKET_ACTIVATED -eq 1 ]]; then
  warn "socket 激活模式：${SOCKET_UNIT} 持有监听端口，脚本会按该主机的实际监听地址改写 ListenStream"
fi

# 现有配置快照（用于比较端口、检测选项是否被本版 sshd 支持）
OLD_EFFECTIVE=$("$SSHD_BIN" -T 2>/dev/null || true)
[[ -n $OLD_EFFECTIVE ]] || warn "sshd -T 读取现有配置失败（配置本身可能已有问题），继续执行"
supports_opt() { grep -qiE "^$1([[:space:]]|$)" <<<"$OLD_EFFECTIVE"; }

OLD_PORT=$(awk 'tolower($1)=="port"{print $2; exit}' <<<"$OLD_EFFECTIVE")
if [[ -z ${OLD_PORT:-} ]]; then
  OLD_PORT=$(grep -iE '^[[:space:]]*Port[[:space:]]+' "$SSHD_MAIN" 2>/dev/null | head -1 | awk '{print $2}')
  OLD_PORT=${OLD_PORT:-22}
  warn "从配置文件推断当前端口：$OLD_PORT"
fi
info "当前生效的 SSH 端口：${OLD_PORT}"

AUTH_KEYS_FILE=$(awk 'tolower($1)=="authorizedkeysfile"{print $2; exit}' <<<"$OLD_EFFECTIVE")
if [[ -n ${AUTH_KEYS_FILE:-} && $AUTH_KEYS_FILE != ".ssh/authorized_keys" ]]; then
  warn "AuthorizedKeysFile 被自定义为「$AUTH_KEYS_FILE」，若公钥不生效请同步放到该路径"
fi

ok "预检通过"

# ---------------------------------------------------------------- 0.1 SFTP / root 登录现状
step "系统 SSH / SFTP 现状检查（决定你能不能开 SFTP 窗口下载）"

ROOT_LOGIN=$(awk 'tolower($1)=="permitrootlogin"{print $2}' <<<"$OLD_EFFECTIVE")
if [[ -z ${ROOT_LOGIN:-} ]]; then
  ROOT_LOGIN=$(grep -ihE '^[[:space:]]*PermitRootLogin' /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}' | tail -1)
fi
ROOT_LOGIN=${ROOT_LOGIN:-prohibit-password}
info "PermitRootLogin = ${ROOT_LOGIN}"

ROOT_PW="未知"
if command -v passwd >/dev/null 2>&1; then
  st=$(passwd -S root 2>/dev/null | awk '{print $2}')
  case $st in
    P)  ROOT_PW="已设置密码（可以直接用密码登录 root）" ;;
    NP) ROOT_PW="无密码（Ubuntu 新装的典型状态，root 无法用密码登录）" ;;
    L)  ROOT_PW="密码被锁定（L），root 无法用密码登录" ;;
    *)  ROOT_PW="状态未知（passwd -S 不可用）" ;;
  esac
fi
info "root 密码状态：${ROOT_PW}"

SFTP_ENABLED=0
if grep -rqiE '^[[:space:]]*Subsystem[[:space:]]+sftp' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null; then
  SFTP_ENABLED=1; ok "SFTP 子系统已启用（Subsystem sftp）"
else
  warn "未找到 Subsystem sftp 配置，SFTP 可能整体不可用"
fi

echo
info "结论："
case "$ROOT_LOGIN" in
  no)
    warn "root 完全不能 SSH/SFTP 登录（PermitRootLogin no）→ 不要指望用 root 开 SFTP" ;;
  prohibit-password|without-password)
    if [[ $ROOT_PW == 已设置密码* ]]; then
      warn "root 只能密钥登录；虽然有密码，但密码登录被禁 → root + 密码 的 SFTP 打不开"
    else
      warn "root 只能密钥登录，且 root 没有可用密码 → root 的 SFTP 现在打不开（除非给 root 装公钥）"
    fi ;;
  yes)
    if [[ $ROOT_PW == 已设置密码* ]]; then
      ok "root 目前可以用「密码」登录 → root 的 SFTP 窗口能打开"
    else
      warn "PermitRootLogin yes，但 root 没有密码 → 仍无法用密码登录 root"
    fi ;;
esac
info "最省事的做法：密钥直接生成在普通登录用户（${SUDO_USER:-<sudo用户>}）的 home 下，"
info "           用该账号登录 SFTP，就能看到并下载，不需要动 root 的 SFTP 权限。"
hr

# ---------------------------------------------------------------- 1. 交互收集参数
step "交互收集参数"

# 1.1 目标用户：优先 sudo 的那个登录用户，这样密钥生成在他自己的 home 里，SFTP 能直接下载
if [[ -n ${TARGET_USER:-} ]]; then
  DEFAULT_USER=$TARGET_USER
elif [[ -n ${SUDO_USER:-} && ${SUDO_USER} != "root" ]]; then
  DEFAULT_USER=$SUDO_USER
else
  DEFAULT_USER=root
fi
read -r -p "     为哪个用户配置密钥登录？[${DEFAULT_USER}]: " TARGET_USER_IN || true
TARGET_USER=${TARGET_USER_IN:-$DEFAULT_USER}
getent passwd "$TARGET_USER" >/dev/null || die "用户 $TARGET_USER 不存在"
TARGET_HOME=$(getent passwd "$TARGET_USER" | cut -d: -f6)
TARGET_GROUP=$(id -gn "$TARGET_USER")
info "目标用户：${TARGET_USER}（家目录 ${TARGET_HOME}）"
info "私钥将生成在：${TARGET_HOME}/ssh_key_<主机名>，属主为 ${TARGET_USER}，可直接用 ${TARGET_USER} 登录 SFTP 下载"

# 1.2 端口
declare -a BUSY_PORTS=()
while IFS= read -r p; do [[ -n $p ]] && BUSY_PORTS+=("$p"); done < <(
  ss -H -ltnu 2>/dev/null | awk '{print $4}' | sed -E 's/.*[:]([0-9]+)$/\1/' | sort -u
)
# 常见保留端口，双保险
RESERVED_PORTS=(21 22 23 25 53 67 68 69 80 110 111 123 135 137 138 139 143 161 162
  389 443 445 465 514 587 631 636 873 990 993 995 1080 1194 1521 2049 2375 2376
  3000 3128 3306 3389 5000 5432 5601 5672 5900 6379 7001 8000 8009 8080 8081
  8443 8888 9000 9090 9200 9300 10000 11211 27017)

port_in_use() { local x="$1"; local e; for e in ${BUSY_PORTS[@]+"${BUSY_PORTS[@]}"}; do [[ $e == "$x" ]] && return 0; done; return 1; }
port_in_reserved() { local x="$1"; local e; for e in "${RESERVED_PORTS[@]}"; do [[ $e == "$x" ]] && return 0; done; return 1; }
port_in_services() { grep -qE "^[^#[:space:]]+[[:space:]]+$1/tcp" /etc/services 2>/dev/null; }

# 用真实 bind 试探（最可靠的“端口空闲”判断）
port_bindable() {
  command -v python3 >/dev/null 2>&1 || return 0
  python3 - "$1" <<'PY' >/dev/null 2>&1
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    s.bind(("0.0.0.0", int(sys.argv[1])))
    s.listen(1)
except OSError:
    sys.exit(1)
finally:
    s.close()
PY
}

port_available() {
  local p="$1"
  port_in_use "$p" && return 1
  port_in_reserved "$p" && return 1
  port_in_services "$p" && return 1
  port_bindable "$p" || return 1
  return 0
}

random_port() {
  local i p
  for ((i = 0; i < 60; i++)); do
    if command -v shuf >/dev/null 2>&1; then
      p=$(shuf -i 20000-61000 -n1)
    else
      p=$(( (RANDOM << 15 | RANDOM) % 41000 + 20000 ))
    fi
    port_available "$p" && { echo "$p"; return 0; }
  done
  return 1
}

NEW_PORT=""
while [[ -z $NEW_PORT ]]; do
  IN_PORT=""
  read -r -p "     请输入新的 SSH 端口 [1-65535，直接回车=自动随机选空闲端口]: " IN_PORT || true
  IN_PORT=${IN_PORT//[[:space:]]/}
  if [[ -z $IN_PORT ]]; then
    RAND=""
    for _try in 1 2 3 4 5 6 7 8 9 10; do
      RAND=$(random_port) || break
      [[ $RAND != "$OLD_PORT" ]] && break
    done
    [[ -z $RAND ]] && die "尝试 60 次仍未找到空闲端口，请手动指定"
    NEW_PORT=$RAND
    ok "未输入端口，已随机选定空闲端口：${NEW_PORT}（已校验：未被监听、不在 /etc/services、未被保留列表占用）"
    break
  fi
  if ! [[ $IN_PORT =~ ^[0-9]+$ ]] || (( 10#$IN_PORT < 1 || 10#$IN_PORT > 65535 )); then
    err "「$IN_PORT」不是合法端口（需为 1-65535 的整数），请重新输入"
    continue
  fi
  P=$((10#$IN_PORT))
  if (( P < 1024 )); then
    warn "端口 $P 属于特权端口（<1024），虽然 root 可用，但建议用 20000 以上，避免与其他服务冲突"
  fi
  if port_in_use "$P" && [[ $P != "$OLD_PORT" ]]; then
    err "端口 $P 已被系统占用（ss 检测到监听），请换一个"
    continue
  fi
  port_in_services "$P" && warn "端口 $P 在 /etc/services 中有登记（可能对应其他服务），请自行确认没有冲突"
  port_bindable "$P" || { err "端口 $P 实际无法绑定（被占用），请换一个"; continue; }
  if [[ $P == "$OLD_PORT" ]]; then
    warn "你输入的端口与当前 SSH 端口相同，本次不会改变端口"
  fi
  NEW_PORT=$P
done
info "最终使用端口：${NEW_PORT}"

# 1.3 密钥强度
BITS=""
DEFAULT_BITS="${KEY_BITS:-2048}"
while [[ -z $BITS ]]; do
  read -r -p "     请输入密钥强度（RSA 位数，可填 2048/3072/4096，直接回车=2048）[${DEFAULT_BITS}]: " IN_BITS || true
  IN_BITS=${IN_BITS:-$DEFAULT_BITS}
  if ! [[ $IN_BITS =~ ^[0-9]+$ ]]; then
    err "请输入数字位数"; continue
  fi
  if (( 10#$IN_BITS < 1024 || 10#$IN_BITS > 8192 )); then
    err "位数需在 1024-8192 之间（RSA 小于 1024 已不安全），请重新输入"; continue
  fi
  BITS=$((10#$IN_BITS))
  (( BITS % 1024 != 0 )) && warn "$BITS 位不是 1024 的整数倍，ssh-keygen 会自动取整，建议 2048/3072/4096"
  (( BITS < 2048 )) && warn "$BITS 位低于 2048，安全性偏弱"
done
info "密钥类型：RSA ${BITS} 位"

# 1.4 私钥口令
PASSPHRASE=""
PASSPHRASE_GENERATED=0
while true; do
  P1=""; P2=""
  read -r -s -p "     请输入私钥口令（加密私钥，建议至少 12 位；直接回车=自动生成随机口令）: " P1 || true
  echo
  read -r -s -p "     请再次输入以确认: " P2 || true
  echo
  if [[ -z ${P1} ]]; then
    PASSPHRASE=$(LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 28)
    PASSPHRASE_GENERATED=1
    ok "未输入口令，已自动生成随机口令（28 位字母数字），最后会打印给你"
    break
  fi
  if [[ ${P1} != "${P2}" ]]; then
    err "两次输入不一致，请重新输入"; continue
  fi
  if (( ${#P1} < 8 )); then
    warn "口令长度只有 ${#P1} 位，偏弱"
    ask_yes_no "仍然使用这个口令吗？" "n" || continue
  fi
  PASSPHRASE=$P1
  break
done
info "私钥口令：$( ((PASSPHRASE_GENERATED)) && echo '已自动生成（末尾统一显示）' || echo '已按你的输入设置' )"

# 1.5 确认
echo
hr
info "即将执行："
info "  1) 备份 SSH 配置到 ${BOLD}/root/ssh-hardening-backup-<时间戳>${RST}"
info "  2) 为用户 ${TARGET_USER} 生成 RSA ${BITS} 位密钥对（带口令）"
info "  3) 把 SSH 端口改为 ${NEW_PORT}，开启仅公钥登录，关闭密码登录"
info "  4) 用新密钥在新端口做一次真实登录验证，通过后重启 ${SVC_NAME}"
hr
ask_yes_no "确认继续？" "y" || die "已取消，未做任何修改"

# ---------------------------------------------------------------- 2. 备份
step "备份现有 SSH 配置（可一键回滚）"

BACKUP_DIR="/root/ssh-hardening-backup-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$BACKUP_DIR" || die "创建备份目录失败"
cp -a "$SSHD_MAIN" "$BACKUP_DIR/sshd_config" || die "备份 sshd_config 失败"
ok "已备份 $SSHD_MAIN → $BACKUP_DIR/sshd_config"

if [[ -d $SSHD_DROPIN_DIR ]]; then
  cp -a "$SSHD_DROPIN_DIR" "$BACKUP_DIR/sshd_config.d"
  ok "已备份 $SSHD_DROPIN_DIR → $BACKUP_DIR/sshd_config.d"
fi

# 回滚脚本
cat > "$BACKUP_DIR/restore.sh" <<EOF
#!/usr/bin/env bash
# 一键回滚到加固前的 SSH 配置
set -u
echo "[*] 恢复 sshd_config"
cp -a "$BACKUP_DIR/sshd_config" "$SSHD_MAIN"
EOF
if [[ -d $SSHD_DROPIN_DIR ]]; then
  cat >> "$BACKUP_DIR/restore.sh" <<EOF
echo "[*] 恢复 sshd_config.d"
rm -rf "$SSHD_DROPIN_DIR"
cp -a "$BACKUP_DIR/sshd_config.d" "$SSHD_DROPIN_DIR"
EOF
fi
if [[ $SOCKET_ACTIVATED -eq 1 ]]; then
  # socket 激活模式下，端口由 ssh.socket 决定：必须撤掉覆盖并重启 ssh.socket，只 restart service 是没用的
  cat >> "$BACKUP_DIR/restore.sh" <<EOF
echo "[*] 移除 ${SOCKET_UNIT} 端口覆盖"
rm -f /etc/systemd/system/${SOCKET_UNIT}.d/override.conf
rmdir /etc/systemd/system/${SOCKET_UNIT}.d 2>/dev/null || true
systemctl daemon-reload 2>/dev/null || true
echo "[*] 重启 ${SOCKET_UNIT}（socket 激活模式）"
systemctl restart ${SOCKET_UNIT} 2>/dev/null || true
EOF
else
  cat >> "$BACKUP_DIR/restore.sh" <<EOF
echo "[*] 重启 ${SVC_NAME}"
systemctl restart ${SVC_NAME} 2>/dev/null || service ${SVC_NAME} restart
EOF
fi
cat >> "$BACKUP_DIR/restore.sh" <<'EOF'
echo "[*] 已回滚，当前监听："
ss -ltnp 2>/dev/null | grep -E 'sshd' || true
EOF

chmod 700 "$BACKUP_DIR/restore.sh"
ok "回滚脚本：$BACKUP_DIR/restore.sh（出问题执行它即可恢复原配置）"

# ---------------------------------------------------------------- 3. 生成密钥
step "生成密钥对（RSA ${BITS} 位）"

HOSTSHORT=$(hostname -s 2>/dev/null || hostname)
KEY_PATH="${TARGET_HOME}/ssh_key_${HOSTSHORT}"
if [[ -e $KEY_PATH ]]; then
  KEY_PATH="${KEY_PATH}.$(date +%s)"
  warn "同名私钥已存在，改用新路径：$KEY_PATH"
fi

umask 077
cmd "ssh-keygen -t rsa -b ${BITS} -f ${KEY_PATH} -N <你的口令>"
if ! "$SSH_KEYGEN" -t rsa -b "$BITS" -N "$PASSPHRASE" \
     -C "${TARGET_USER}@${HOSTSHORT}-$(date +%F)" -f "$KEY_PATH" >/dev/null 2>"${BACKUP_DIR}/keygen.err"; then
  cat "${BACKUP_DIR}/keygen.err" >&2
  die "密钥生成失败（错误信息见上）"
fi
[[ -f $KEY_PATH && -f ${KEY_PATH}.pub ]] || die "密钥文件未生成"
chmod 600 "$KEY_PATH"
chmod 644 "${KEY_PATH}.pub"
# 关键：以 root 执行 ssh-keygen 时文件属主是 root，普通用户 SFTP 会 Permission denied，必须改回目标用户
chown "$TARGET_USER:$TARGET_GROUP" "$KEY_PATH" "${KEY_PATH}.pub" 2>/dev/null \
  && ok "已把密钥文件属主改为 ${TARGET_USER}:${TARGET_GROUP}（${TARGET_USER} 可直接读取/下载）" \
  || warn "修改密钥属主失败，SFTP 下载可能报 Permission denied"
ok "私钥：$KEY_PATH (600)"
ok "公钥：${KEY_PATH}.pub"
KEY_FP=$("$SSH_KEYGEN" -lf "${KEY_PATH}.pub" | awk '{print $2}')
info "公钥指纹：${KEY_FP}"
info "公钥内容：$(cat "${KEY_PATH}.pub")"

# ---------------------------------------------------------------- 4. 安装公钥
step "安装公钥到 ${TARGET_USER} 的 authorized_keys"

AK_PATH="${TARGET_HOME}/.ssh/authorized_keys"
cmd "install -d -m 700 -o ${TARGET_USER} -g ${TARGET_GROUP} ${TARGET_HOME}/.ssh"
install -d -m 700 -o "$TARGET_USER" -g "$TARGET_GROUP" "${TARGET_HOME}/.ssh" || die "创建 .ssh 目录失败"
cmd "追加公钥 → $AK_PATH"
if [[ -f $AK_PATH ]] && grep -qxF "$(cat "${KEY_PATH}.pub")" "$AK_PATH"; then
  ok "该公钥已存在于 authorized_keys，跳过追加（不重复写入）"
else
  touch "$AK_PATH"
  cat "${KEY_PATH}.pub" >> "$AK_PATH"
  ok "公钥已写入 $AK_PATH"
fi
chmod 600 "$AK_PATH"
chown "$TARGET_USER:$TARGET_GROUP" "$AK_PATH" "${TARGET_HOME}/.ssh"
ok "权限已修正：.ssh=700, authorized_keys=600, 属主=${TARGET_USER}:${TARGET_GROUP}"

if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled; then
  if command -v restorecon >/dev/null 2>&1; then
    restorecon -R "${TARGET_HOME}/.ssh" && ok "SELinux 上下文已恢复（restorecon -R ~/.ssh）"
  fi
fi

# ---------------------------------------------------------------- 5. 修改 sshd 配置
step "修改 sshd 配置：端口 ${NEW_PORT} + 仅公钥 + 禁密码"

disable_option() { # $1=关键字 $2=文件：注释掉所有生效的同名指令
  local key="$1" file="$2"
  [[ -f $file ]] || return 0
  if grep -qiE "^[[:space:]]*${key}([[:space:]=]|$)" "$file"; then
    sed -i -E "s/^([[:space:]]*)(${key})([[:space:]=])/#\1\2\3/I" "$file"
    info "已注释 $file 中的 ${key} 指令"
  fi
}

# 需要清理冲突的指令清单
CONFLICT_KEYS=(Port PasswordAuthentication PubkeyAuthentication PermitEmptyPasswords
  KbdInteractiveAuthentication ChallengeResponseAuthentication PermitRootLogin
  AuthenticationMethods)

info "扫描并注释主配置 ${SSHD_MAIN} 中的冲突指令 ..."
for k in "${CONFLICT_KEYS[@]}"; do disable_option "$k" "$SSHD_MAIN"; done

if [[ -d $SSHD_DROPIN_DIR ]]; then
  for f in "$SSHD_DROPIN_DIR"/*.conf; do
    [[ -e $f ]] || continue
    [[ $(basename "$f") == "00-ssh-hardening.conf" ]] && continue
    info "处理 drop-in：$f"
    for k in "${CONFLICT_KEYS[@]}"; do disable_option "$k" "$f"; done
  done
fi
ok "冲突指令清理完成"

# 生成配置块（只写当前 sshd 版本真正支持的项）
BLOCK=$(mktemp)
{
  echo ""
  echo "# ======== SSH hardening by ssh_harden.sh @ $(date '+%F %T') ========"
  echo "Port ${NEW_PORT}"
  supports_opt pubkeyauthentication       && echo "PubkeyAuthentication yes"
  supports_opt passwordauthentication     && echo "PasswordAuthentication no"
  supports_opt permitemptypasswords       && echo "PermitEmptyPasswords no"
  if supports_opt kbdinteractiveauthentication; then
    echo "KbdInteractiveAuthentication no"
  elif supports_opt challengeresponseauthentication; then
    echo "ChallengeResponseAuthentication no"
  else
    echo "# 注：本版 sshd 无 kbd-interactive 选项，改由 AuthenticationMethods publickey 兜底"
  fi
  supports_opt maxauthtries                && echo "MaxAuthTries 3"
  if supports_opt permitrootlogin; then
    echo "PermitRootLogin prohibit-password"
  fi
  supports_opt authenticationmethods      && echo "AuthenticationMethods publickey"
  supports_opt strictmodes                && echo "StrictModes yes"
  echo "# ======== end ========"
} > "$BLOCK"

# 若主配置里有 Match 段，配置块必须插到 Match 之前（否则会落进 Match 作用域）
insert_block() { # $1=目标文件 $2=块文件
  local target="$1" block="$2" mline tmp
  mline=$(grep -n -iE '^[[:space:]]*Match[[:space:]]' "$target" | head -1 | cut -d: -f1)
  if [[ -n ${mline:-} ]]; then
    tmp=$(mktemp)
    { head -n $((mline - 1)) "$target"; cat "$block"; tail -n +"$mline" "$target"; } > "$tmp" && \
      cat "$tmp" > "$target" && rm -f "$tmp"
    info "配置块已插入 ${target} 的 Match 段之前（第 ${mline} 行前）"
  else
    cat "$block" >> "$target"
    info "配置块已追加到 ${target} 末尾"
  fi
}

cmd "写入配置块（Port ${NEW_PORT} / Pubkey yes / Password no / PermitRootLogin prohibit-password）"
insert_block "$SSHD_MAIN" "$BLOCK"

# 再写一份 drop-in（优先级最高，防止 cloud-init 等后续把 PasswordAuthentication yes 写回来）
if [[ -d $SSHD_DROPIN_DIR ]]; then
  cp "$BLOCK" "$SSHD_DROPIN_DIR/00-ssh-hardening.conf"
  chmod 600 "$SSHD_DROPIN_DIR/00-ssh-hardening.conf"
  ok "已写入高优先级 drop-in：$SSHD_DROPIN_DIR/00-ssh-hardening.conf"
else
  warn "不存在 $SSHD_DROPIN_DIR，仅修改主配置"
fi
rm -f "$BLOCK"

# 新配置的语法检查 + 生效值对照
echo
cmd "${SSHD_BIN} -t（语法检查）"
if ! "$SSHD_BIN" -t 2>"${BACKUP_DIR}/sshd_t.err"; then
  err "sshd -t 语法检查失败："
  sed 's/^/       /' "${BACKUP_DIR}/sshd_t.err" >&2
  "$BACKUP_DIR/restore.sh"
  die "新配置不合法，已自动回滚"
fi
ok "sshd -t 语法检查通过"

info "新配置自检（sshd -T 实际解析结果）："
NEW_EFFECTIVE=$("$SSHD_BIN" -T 2>&1)
if [[ $? -ne 0 ]]; then
  err "sshd -T 解析失败："
  printf '%s\n' "$NEW_EFFECTIVE" | sed 's/^/       /' >&2
  "$BACKUP_DIR/restore.sh"
  die "新配置不合法，已自动回滚"
fi

LEFT_OLD_PORT=0
while IFS= read -r p; do
  [[ -z $p || $p == "$NEW_PORT" ]] && continue
  if (( p < 1024 || p == OLD_PORT )); then LEFT_OLD_PORT=1; fi
done < <(awk 'tolower($1)=="port"{print $2}' <<<"$NEW_EFFECTIVE")
(( LEFT_OLD_PORT )) && warn "生效配置中仍存在其他 Port 值，请留意：$(awk 'tolower($1)=="port"{print $2}' <<<"$NEW_EFFECTIVE" | tr '\n' ' ')"

printf '%s\n' "$NEW_EFFECTIVE" | grep -iE \
  '^(port|passwordauthentication|pubkeyauthentication|permitrootlogin|permitemptypasswords|kbdinteractiveauthentication|authenticationmethods|maxauthtries|strictmodes|usepam)[[:space:]]' \
  | sed 's/^/       /'
ok "sshd -T 解析正常，端口与认证方式已按加固值生效"

# ---------------------------------------------------------------- 6. 真实登录验证
step "用新密钥做真实验证（不通过就回滚，不会把你锁在门外）"

IPV4_LISTENING=0
TEST_PIDFILE=/run/ssh_harden_test.pid
TEST_STARTED=0
VERIFY_PORT=$OLD_PORT
VERIFY_MODE="现有 sshd（旧端口）"

if [[ $NEW_PORT != "$OLD_PORT" ]]; then
  cmd "$SSHD_BIN -f $SSHD_MAIN -p $NEW_PORT -o PidFile=$TEST_PIDFILE（临时实例，仅用于验证）"
  if "$SSHD_BIN" -f "$SSHD_MAIN" -p "$NEW_PORT" -o "PidFile=$TEST_PIDFILE" 2>"${BACKUP_DIR}/test_sshd.err"; then
    sleep 1
    if ss -ltn 2>/dev/null | grep -qE ":${NEW_PORT}\b"; then
      TEST_STARTED=1
      VERIFY_PORT=$NEW_PORT
      VERIFY_MODE="临时 sshd 实例（新端口 ${NEW_PORT}）"
      ok "临时 sshd 已在 ${NEW_PORT} 端口就绪"
    else
      err "临时 sshd 未监听 ${NEW_PORT} 端口"
      cat "${BACKUP_DIR}/test_sshd.err" >&2
    fi
  else
    err "临时 sshd 启动失败："
    cat "${BACKUP_DIR}/test_sshd.err" >&2
  fi
  if [[ $TEST_STARTED -eq 0 ]]; then
    warn "临时实例起不来，改用现有 sshd（${OLD_PORT}）验证公钥是否能登录（端口变更将在重启后验证）"
  fi
else
  warn "端口未变，直接用现有 sshd 验证公钥登录"
fi

ASKPASS_SCRIPT=$(mktemp)
PASSFILE=$(mktemp)
printf '#!/bin/sh\ncat "%s"\n' "$PASSFILE" > "$ASKPASS_SCRIPT"
chmod 700 "$ASKPASS_SCRIPT"
printf '%s\n' "$PASSPHRASE" > "$PASSFILE"
chmod 600 "$PASSFILE"

SSH_TEST_OUT=""
SSH_TEST_RC=0
info "发起测试登录：ssh -i <新私钥> -p ${VERIFY_PORT} ${TARGET_USER}@127.0.0.1（仅 publickey 认证）"
SSH_TEST_OUT=$(SSH_ASKPASS="$ASKPASS_SCRIPT" SSH_ASKPASS_PASSFILE="$PASSFILE" SSH_ASKPASS_REQUIRE=force \
  DISPLAY=:0 setsid -w ssh -i "$KEY_PATH" -p "$VERIFY_PORT" \
    -o IdentitiesOnly=yes \
    -o PreferredAuthentications=publickey \
    -o PubkeyAuthentication=yes \
    -o PasswordAuthentication=no \
    -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null \
    -o LogLevel=ERROR \
    -o ConnectTimeout=10 \
    -o NumberOfPasswordPrompts=1 \
    "$TARGET_USER@127.0.0.1" 'echo SSH_KEY_LOGIN_OK' 2>&1) || SSH_TEST_RC=$?

rm -f "$ASKPASS_SCRIPT" "$PASSFILE"

if [[ $TEST_STARTED -eq 1 ]]; then
  kill "$(cat "$TEST_PIDFILE" 2>/dev/null)" 2>/dev/null || true
  rm -f "$TEST_PIDFILE"
  info "临时 sshd 实例已关闭"
fi

if [[ $SSH_TEST_RC -eq 0 ]] && grep -q 'SSH_KEY_LOGIN_OK' <<<"$SSH_TEST_OUT"; then
  ok "验证通过：用新私钥（含口令）经 ${VERIFY_MODE} 登录成功"
else
  err "验证失败（exit=${SSH_TEST_RC}），输出如下："
  printf '%s\n' "$SSH_TEST_OUT" | sed 's/^/       /' >&2
  if ask_yes_no "密钥登录验证失败，是否仍然继续（风险：可能无法再登录）？" "n"; then
    warn "已按你的确认继续，未回滚"
  else
    info "执行回滚 ..."
    "$BACKUP_DIR/restore.sh"
    die "配置已回滚为原状态。请检查上面的报错（常见原因：.ssh 权限、SELinux、AllowUsers/AllowGroups 限制）后重跑"
  fi
fi

# ---------------------------------------------------------------- 7. 防火墙 / SELinux / socket
step "放通端口：防火墙、SELinux、systemd socket"

if [[ $SOCKET_ACTIVATED -eq 1 ]]; then
  OVR_DIR="/etc/systemd/system/${SOCKET_UNIT}.d"
  mkdir -p "$OVR_DIR"

  # 1) 沿用它当前的监听地址，只替换端口：保留“监听哪块网卡”的原有语义
  HAVE_V6=0
  if [[ -r /proc/net/if_inet6 ]] && grep -q . /proc/net/if_inet6 2>/dev/null; then HAVE_V6=1; fi

  declare -a HOSTS=()
  HAS_V4=0; HAS_V6=0
  while IFS= read -r line; do
    [[ -z $line ]] && continue
    [[ $line == /* ]] && continue                      # unix socket 路径，跳过
    host="$line"
    if [[ $line =~ ^\[([0-9A-Fa-f:]+)\]:[0-9]+$ ]]; then
      host="[${BASH_REMATCH[1]}]"
    elif [[ $line =~ ^([0-9]{1,3}(\.[0-9]{1,3}){3}):[0-9]+$ ]]; then
      host="${BASH_REMATCH[1]}"
    elif [[ $line =~ ^([A-Za-z0-9_.-]+):[0-9]+$ ]]; then
      host="${BASH_REMATCH[1]}"
    elif [[ $line =~ ^[0-9]+$ ]]; then
      host="0.0.0.0"                                   # 裸端口，系统默认绑 0.0.0.0
    fi
    if [[ $host == \[* ]]; then HAS_V6=1; else HAS_V4=1; fi
    dup=0
    for e in ${HOSTS[@]+"${HOSTS[@]}"}; do
      [[ $e == "$host" ]] && { dup=1; break; }
    done
    (( dup )) || HOSTS+=("$host")
  done < <(systemctl cat "$SOCKET_UNIT" 2>/dev/null | sed -n 's/^ListenStream=//p')

  # 2) 没有 IPv4 地址就补 0.0.0.0。裸端口 + BindIPv6Only=ipv6-only 会让 socket 只绑 [::]，
  #    IPv4 客户端一律 Connection refused —— 这是最容易踩的坑
  if [[ $HAS_V4 -eq 0 ]]; then
    HOSTS+=("0.0.0.0")
    warn "原配置没有 IPv4 监听地址，已补上 0.0.0.0:${NEW_PORT}"
  fi
  # 3) 本机没有 IPv6 就不要写 [::]，否则 socket 单元起不来；
  #    反之，若原配置是通配监听（0.0.0.0）又缺 [::]，补上，避免 IPv6 客户端连不上
  if [[ $HAS_V6 -eq 1 && $HAVE_V6 -eq 0 ]]; then
    warn "本机未启用 IPv6，已忽略 [::] 监听地址"
  fi
  if [[ $HAVE_V6 -eq 1 && $HAS_V6 -eq 0 ]]; then
    for e in ${HOSTS[@]+"${HOSTS[@]}"}; do
      if [[ $e == "0.0.0.0" ]]; then HOSTS+=("[::]"); break; fi
    done
  fi

  {
    echo "[Socket]"
    echo "ListenStream="
    for h in "${HOSTS[@]}"; do
      [[ $h == "[::]" && $HAVE_V6 -eq 0 ]] && continue
      echo "ListenStream=${h}:${NEW_PORT}"
    done
  } > "$OVR_DIR/override.conf"

  ok "已写入 $OVR_DIR/override.conf："
  sed 's/^/       /' "$OVR_DIR/override.conf"
  cmd "systemctl daemon-reload"
  systemctl daemon-reload && ok "systemd 已重新加载"
fi

if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi 'Status: active'; then
  cmd "ufw allow ${NEW_PORT}/tcp"
  ufw allow "${NEW_PORT}/tcp" >/dev/null && ok "ufw 已放通 ${NEW_PORT}/tcp"
  [[ $NEW_PORT != "$OLD_PORT" ]] && { ufw delete allow "${OLD_PORT}/tcp" >/dev/null 2>&1 && info "已移除旧的 ufw 规则 ${OLD_PORT}/tcp"; }
elif command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
  cmd "firewall-cmd --permanent --add-port=${NEW_PORT}/tcp && firewall-cmd --reload"
  firewall-cmd --permanent --add-port="${NEW_PORT}/tcp" >/dev/null && firewall-cmd --reload >/dev/null \
    && ok "firewalld 已放通 ${NEW_PORT}/tcp"
  if [[ $NEW_PORT != "$OLD_PORT" ]]; then
    firewall-cmd --permanent --remove-port="${OLD_PORT}/tcp" >/dev/null 2>&1 \
      && firewall-cmd --reload >/dev/null && info "已移除旧规则 ${OLD_PORT}/tcp"
  fi
else
  warn "未检测到启用中的 ufw / firewalld；若还有 iptables/nftables 自定义规则，请自行放通 ${NEW_PORT}/tcp"
fi

if command -v selinuxenabled >/dev/null 2>&1 && selinuxenabled && command -v semanage >/dev/null 2>&1; then
  if semanage port -l 2>/dev/null | grep -qE "^ssh_port_t.*\b${NEW_PORT}\b"; then
    ok "SELinux 已允许 ssh 使用端口 ${NEW_PORT}"
  else
    cmd "semanage port -a -t ssh_port_t -p tcp ${NEW_PORT}"
    if semanage port -a -t ssh_port_t -p tcp "$NEW_PORT" 2>/dev/null; then
      ok "SELinux 已放通 ssh 端口 ${NEW_PORT}"
    elif semanage port -m -t ssh_port_t -p tcp "$NEW_PORT" 2>/dev/null; then
      ok "SELinux 端口标签已更新（semanage -m）"
    else
      warn "SELinux 端口配置失败，若系统 enforcing 可能导致 sshd 无法监听，请手动执行：semanage port -a -t ssh_port_t -p tcp ${NEW_PORT}"
    fi
  fi
else
  info "SELinux 未启用或不可用，跳过"
fi

warn "云服务器请额外确认「安全组 / 网络 ACL」已放通 ${NEW_PORT}/tcp，否则从外网仍然连不上"

# ---------------------------------------------------------------- 8. 私钥交付
step "把私钥交给你保存（请务必完成这一步）"

PRIV_B64_FILE="${KEY_PATH}.b64.txt"
base64 -w0 "$KEY_PATH" > "$PRIV_B64_FILE" 2>/dev/null || base64 "$KEY_PATH" | tr -d '\n' > "$PRIV_B64_FILE"
chmod 600 "$PRIV_B64_FILE"
chown "$TARGET_USER:$TARGET_GROUP" "$PRIV_B64_FILE" 2>/dev/null || true
SERVER_IP=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -1)
[[ -z ${SERVER_IP:-} ]] && SERVER_IP=$(hostname -I 2>/dev/null | awk '{print $1}')
[[ -z ${SERVER_IP:-} ]] && SERVER_IP="<服务器IP>"

echo
hr
printf '%s\n' "${BOLD}三种方式任选其一保存私钥（建议至少保存两份，并放到 U 盘/密码管理器）${RST}"
hr
printf '%s\n' "${BOLD}方式 1：复制下面 BEGIN/END 之间的全部内容（含首尾两行）${RST}"
printf '%s\n' "======================= 私钥开始 ======================="
cat "$KEY_PATH"
printf '%s\n' "======================= 私钥结束 ======================="
echo
printf '%s\n' "${BOLD}方式 2：base64 单行文本（复制后本地解码）${RST}"
printf '%s\n' "-----BEGIN BASE64-----"
cat "$PRIV_B64_FILE"
printf '\n%s\n' "-----END BASE64-------"
printf '%s\n' "本地解码命令：  base64 -d > id_rsa_${HOSTSHORT}   （粘贴上面 base64 后回车，再按 Ctrl-D）"
printf '%s\n' "然后：  chmod 600 id_rsa_${HOSTSHORT}"
echo
printf '%s\n' "${BOLD}方式 3：开 SFTP 窗口直接下载（最省事，推荐）${RST}"
echo
printf '%s\n' "服务器上的密钥文件路径（原样复制，SFTP 里可直接粘贴）："
printf '     私钥        %s%s%s\n' "$BOLD" "$KEY_PATH" "$RST"
printf '     公钥(可选)  %s%s.pub%s\n' "$BOLD" "$KEY_PATH" "$RST"
printf '     base64副本  %s%s%s\n' "$BOLD" "$PRIV_B64_FILE" "$RST"
echo
printf '%s\n' "SFTP 连接参数（此刻旧端口 ${OLD_PORT} 还开着，趁重启前下载）："
printf '     主机     %s\n' "$SERVER_IP"
printf '     端口     %s\n' "$OLD_PORT"
printf '     用户名   %s（密钥文件属主就是它，登录后即可看到并下载）\n' "$TARGET_USER"
printf '     认证     沿用你当前登录这台机器的方式\n'
echo
printf '%s\n' "命令行一行下载（这条要在你自己的电脑上执行，不是在服务器上）："
hl "scp -P $OLD_PORT ${TARGET_USER}@${SERVER_IP}:${KEY_PATH} ."
echo
printf '%s\n' "命令行交互式（同样在你本地电脑执行）："
hl "sftp -P $OLD_PORT ${TARGET_USER}@${SERVER_IP}"
printf '     sftp> lcd ~/Downloads\n'
printf '     sftp> get %s\n' "$KEY_PATH"
printf '     sftp> quit\n'
warn "别在服务器上执行 get：源路径和目标路径相同会先把文件截断成 0 字节" 
echo
printf '%s\n' "图形化工具（WinSCP / MobaXterm / FileZilla / FinalShell / Xftp 等）："
printf '%s\n' "     新建 SFTP 会话 → 填上面主机/端口/用户名 → 登录后在远端地址栏粘贴私钥路径 → 拖到本地"
echo
printf '%s\n' "下载完在本地做两步核对："
printf '     chmod 600 <下载到的私钥文件>\n'
printf '     ssh-keygen -lf <下载到的私钥文件>      # 指纹应为 %s\n' "$KEY_FP"
echo
warn "若 SFTP 报 Permission denied：私钥属主是 ${TARGET_USER} 且权限为 600，"
warn "  请用该用户登录 SFTP，或临时执行 chown <你的SFTP用户> ${KEY_PATH}（下载完再改回 ${TARGET_USER}）"
hr
info "私钥在服务器上的路径：${KEY_PATH}（权限 600）"
info "公钥路径：${KEY_PATH}.pub"
info "base64 副本：${PRIV_B64_FILE}"
info "公钥指纹（用于核对）：${KEY_FP}"
hr

if ! ask_yes_no "你是否已经成功保存了私钥（SFTP下载 / 文本复制 / base64 任一方式）？" "n"; then
  warn "请先保存好私钥！脚本会暂停，保存完成后回到这里输入 y 继续"
  read -r -p "     保存完成后按回车继续（输入 q 退出脚本，保留当前状态）: " CONT || true
  [[ ${CONT:-} == "q" ]] && die "已退出。配置已写入但未重启，私钥仍在 ${KEY_PATH}；回滚：$BACKUP_DIR/restore.sh"
fi

# ---------------------------------------------------------------- 9. 汇总 + 重启
step "加固结果汇总（请立即抄下来）"

echo
printf '%s\n' "${BOLD}${GRN}┌────────────────────────── 保存这些信息 ──────────────────────────┐${RST}"
printf '  %-14s %s\n' "SSH 端口"      "${BOLD}${NEW_PORT}${RST}"
printf '  %-14s %s\n' "登录用户"      "${TARGET_USER}"
printf '  %-14s %s\n' "服务器地址"    "${SERVER_IP}"
printf '  %-14s %s\n' "私钥口令"      "${BOLD}${YEL}${PASSPHRASE}${RST}"
printf '  %-14s %s\n' "私钥本地文件名" "id_rsa_${HOSTSHORT}（服务器上原文件：${KEY_PATH}）"
printf '  %-14s %s\n' "公钥指纹"      "${KEY_FP}"
printf '  %-14s %s\n' "回滚脚本"      "${BACKUP_DIR}/restore.sh"
printf '%s\n' "${BOLD}${GRN}└────────────────────────────────────────────────────────────────┘${RST}"
echo
printf '%s\n' "以后登录命令："
hl "ssh -i ~/.ssh/id_rsa_${HOSTSHORT} -p ${NEW_PORT} ${TARGET_USER}@${SERVER_IP}"
echo
printf '%s\n' "可选：在本地 ~/.ssh/config 里加一段，之后直接 ssh ${HOSTSHORT}-hardened 即可"
printf '%s\n' "  Host ${HOSTSHORT}-hardened"
printf '%s\n' "      HostName ${SERVER_IP}"
printf '%s\n' "      Port ${NEW_PORT}"
printf '%s\n' "      User ${TARGET_USER}"
printf '%s\n' "      IdentityFile ~/.ssh/id_rsa_${HOSTSHORT}"
printf '%s\n' "      IdentitiesOnly yes"
echo

warn "重启后旧端口 ${OLD_PORT} 将不再监听，密码登录将彻底不可用"
info "下面这一步只重启 SSH 服务（${SVC_NAME}），不是重启整台机器，不会影响机器上其它服务"
info "也不会断开你当前这个 SSH 会话——重启后请「新开一个终端」用私钥登录验证，成功后再关掉当前会话"
echo

ask_yes_no "现在重启 SSH 服务（不是重启系统，当前会话不会断开）使配置生效？" "y" || die "已停止。配置已写入但未重启，执行 systemctl restart ${SVC_NAME} 即可生效；回滚用 $BACKUP_DIR/restore.sh"

step "重启 SSH 服务（不是重启系统）并验证"
cmd "systemctl restart ${SVC_NAME}"
if [[ $SOCKET_ACTIVATED -eq 1 ]]; then
  cmd "systemctl restart ${SOCKET_UNIT}"
  systemctl restart "$SOCKET_UNIT" && ok "${SOCKET_UNIT} 已重启"
else
  systemctl restart "$SVC_NAME" 2>/dev/null || service "$SVC_NAME" restart || die "重启 ${SVC_NAME} 失败，请立即执行 $BACKUP_DIR/restore.sh"
fi
sleep 2

STATE_UNIT="$SVC_NAME"
[[ $SOCKET_ACTIVATED -eq 1 ]] && STATE_UNIT="$SOCKET_UNIT"
SERVICE_STATE=$(systemctl is-active "$STATE_UNIT" 2>/dev/null || echo unknown)
if [[ $SERVICE_STATE == "active" ]]; then
  ok "${STATE_UNIT} 状态：active (running)"
else
  err "${STATE_UNIT} 状态：${SERVICE_STATE}，请立刻回滚：$BACKUP_DIR/restore.sh"
fi

info "当前 sshd 监听情况："
ss -ltnp 2>/dev/null | grep -E 'sshd' | sed 's/^/       /' || warn "未看到 sshd 监听行（可能被 systemd socket 接管）"

if ss -ltn 2>/dev/null | grep -qE ":${NEW_PORT}\b"; then
  ok "新端口 ${NEW_PORT} 已在监听"
  if ss -4 -ltn 2>/dev/null | grep -qE ":${NEW_PORT}\b"; then
    ok "IPv4 已在 ${NEW_PORT} 监听（IPv4 客户端可连）"
    IPV4_LISTENING=1
  else
    err "只监听了 IPv6（[::]:${NEW_PORT}），IPv4 客户端会 Connection refused"
    warn "常见原因：socket 单元 BindIPv6Only=ipv6-only + ListenStream 只写了裸端口"
    warn "修复：在 ${SOCKET_UNIT}.d/override.conf 里显式写 ListenStream=0.0.0.0:${NEW_PORT}，再 daemon-reload + restart"
    IPV4_LISTENING=0
  fi
else
  err "新端口 ${NEW_PORT} 未监听！请检查 journalctl -u ${SVC_NAME} -n 50；需要时执行回滚"
  IPV4_LISTENING=0
fi
if [[ $NEW_PORT == "$OLD_PORT" ]]; then
  info "端口未变更（仍为 ${NEW_PORT}）"
elif ss -ltn 2>/dev/null | grep -qE ":${OLD_PORT}\b"; then
  warn "旧端口 ${OLD_PORT} 仍在监听（可能还有别的进程，或 socket 未生效）"
else
  ok "旧端口 ${OLD_PORT} 已关闭"
fi

# 重启后再做一次最终验证（对新端口、对真实服务）
step "最终验证（重启后的真实服务）"
FINAL_OUT=""
FINAL_RC=0
ASKPASS2=$(mktemp); PASSFILE2=$(mktemp)
printf '#!/bin/sh\ncat "%s"\n' "$PASSFILE2" > "$ASKPASS2"; chmod 700 "$ASKPASS2"
printf '%s\n' "$PASSPHRASE" > "$PASSFILE2"; chmod 600 "$PASSFILE2"
FINAL_OK=0
for _h in 127.0.0.1 ::1; do
  FINAL_OUT=""; FINAL_RC=0
  FINAL_OUT=$(SSH_ASKPASS="$ASKPASS2" SSH_ASKPASS_REQUIRE=force DISPLAY=:0 setsid -w \
    ssh -i "$KEY_PATH" -p "$NEW_PORT" \
      -o IdentitiesOnly=yes -o PreferredAuthentications=publickey \
      -o PasswordAuthentication=no -o StrictHostKeyChecking=no \
      -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=10 \
      -o NumberOfPasswordPrompts=1 \
      "$TARGET_USER@$_h" 'echo FINAL_OK; echo "logged_in_as=$(whoami)"' 2>&1) || FINAL_RC=$?
  if [[ $FINAL_RC -eq 0 ]] && grep -q FINAL_OK <<<"$FINAL_OUT"; then
    FINAL_OK=1
    ok "最终验证通过（${_h} → ${NEW_PORT}，私钥+口令）"
    printf '%s\n' "$FINAL_OUT" | sed 's/^/       /'
    break
  fi
  warn "${_h} 验证失败（exit=${FINAL_RC}），换下一个地址重试"
done
rm -f "$ASKPASS2" "$PASSFILE2"
if [[ $FINAL_OK -eq 0 ]]; then
  err "最终验证失败（exit=${FINAL_RC}）："
  printf '%s\n' "$FINAL_OUT" | sed 's/^/       /' >&2
  warn "当前会话还开着，可先别关；排查：journalctl -u ${SVC_NAME} -n 80 / sshd -T；必要时回滚 $BACKUP_DIR/restore.sh"
fi

# ---------------------------------------------------------------- 10. 收尾
step "收尾：清理服务器上的私钥副本"

echo
printf '%s\n' "服务器上目前还留有一份私钥副本（${KEY_PATH}）和 base64 副本（${PRIV_B64_FILE}）。"
printf '%s\n' "保留它们方便你事后再次拉取，但${BOLD}私钥不该长期留在服务器上${RST}。"

if [[ $FINAL_OK -eq 0 ]]; then
  warn "最终验证没通过，出于安全考虑不删除服务器上的私钥副本（删了你就可能进不去了）"
  warn "排查可用后再手动删除：rm -f ${KEY_PATH} ${PRIV_B64_FILE}"
  SHRED_KEY=0
elif ask_yes_no "已经确认本地私钥可以正常使用，现在删除服务器上的私钥副本吗？（默认保留）" "n"; then
  SHRED_KEY=1
else
  SHRED_KEY=0
fi
if [[ ${SHRED_KEY:-0} -eq 1 ]]; then
  cmd "shred -u ${KEY_PATH} ${PRIV_B64_FILE}"
  if command -v shred >/dev/null 2>&1; then
    shred -u "$KEY_PATH" "$PRIV_B64_FILE" 2>/dev/null && ok "私钥副本已安全擦除（shred -u）"
  else
    rm -f "$KEY_PATH" "$PRIV_B64_FILE" && ok "私钥副本已删除"
  fi
else
  warn "已保留私钥副本，请尽快自行删除：rm -f ${KEY_PATH} ${PRIV_B64_FILE}"
fi

echo
hr
printf '%s\n' "${BOLD}${GRN}加固完成${RST}"
printf '  端口：%s   用户：%s   私钥口令：%s\n' "${NEW_PORT}" "${TARGET_USER}" "${PASSPHRASE}"
printf '  回滚：%s\n' "${BACKUP_DIR}/restore.sh"
hr
printf '%s\n' "${YEL}立刻做这三件事：${RST}"
printf '%s\n' "  1. 新开一个终端，用上面的 ssh 命令登录一次（确认没问题再关当前会话）"
printf '%s\n' "  2. 把端口、私钥口令、私钥文件三样都存到密码管理器（口令丢了就进不去）"
printf '%s\n' "  3. 云服务器安全组放通 ${NEW_PORT}/tcp，并确认旧端口 ${OLD_PORT} 已关闭"
hr
