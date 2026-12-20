#!/usr/bin/env bash
# =============================================================================
#  ssh_harden.sh —— 一键 SSH 安全加固（全交互式，每步明细实时打印）
#
#  实现的功能：
#    0) 可选：新建专用运维账号（建号 + 加入 sudo/wheel + 免密 sudo + 锁口令），
#       让「关掉 root 直连」之后还有明确的登录入口
#    1) 修改 SSH 端口（交互输入；直接回车 = 自动挑一个空闲随机端口）
#    2) 改为仅允许公钥登录
#    3) 禁用密码登录（含 keyboard-interactive / 空密码），并可彻底禁用密码：
#       锁定账号系统口令 + sudo 免密，使密码在任何通道都不可用
#    3.1) 登录账号不是 root 时，直接关闭 root 远程登录（PermitRootLogin no）
#    4) 每一步的执行明细、命令、结果都打印到屏幕
#    5) 生成密钥对时交互询问强度（回车默认 2048），询问私钥口令（回车随机生成）
#       生成后当场用这把密钥发起一次真实登录验证
#    6) 把私钥以“屏幕明文 + base64 + scp 命令”三种方式交给你保存
#       最后打印端口 / 口令 / 连接命令，确认后重启 sshd
#    7) 自动封禁暴力破解：同一 IP 在 N 秒内失败 M 次就用防火墙丢包（时间/次数/时长均可交互设置，
#       默认 5 分钟内失败 5 次封禁 60 分钟；白名单、在线会话、当前登录 IP 永不封）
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

ask_yn() { # $1=提示 $2=默认值 $3=非交互模式取值用的环境变量名（非交互时不占用答题文件）
  local ans v
  if [[ ${HD_NONINTERACTIVE:-0} == 1 ]]; then
    v=${!3:-$2}
    info "[非交互] $1 → ${v}"
    [[ $v =~ ^[Yy] ]]
    return
  fi
  read -r -p "     $1 [${2}]: " ans || true
  ans=${ans:-$2}
  [[ $ans =~ ^[Yy] ]]
}

# ---------------------------------------------------------------- 非交互模式
# HD_NONINTERACTIVE=1 时不再等待键盘输入，改从一个临时答题文件读，便于远程/批量执行。
# 可用环境变量：HD_TARGET_USER / HD_PORT / HD_BITS / HD_PASSPHRASE / HD_SHRED_KEY
#               HD_BAN(y/n) / HD_BAN_WINDOW_MIN / HD_BAN_THRESHOLD / HD_BAN_TIME_MIN
#               HD_SUDO_NOPASSWD / HD_LOCK_PASSWORD / HD_LOCK_ROOT_PASSWORD / HD_CLOSE_ROOT_NO_SUDO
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
    printf 'y\n'                                 # 7 已保存私钥并用旧端口验证（由执行方自行保证）
    printf 'y\n'                                 # 8 「按回车继续」占位，正常走不到
    printf 'y\n'                                 # 9 重启
    printf 'y\n'                                 # 10 外部新端口验证（由执行方自行保证）
    printf '%s\n' "${HD_BAN:-y}"                 # 11 是否安装自动封禁（空=y）
    if [[ ${HD_BAN:-y} =~ ^[Yy] ]]; then
      printf '%s\n' "${HD_BAN_WINDOW_MIN:-5}"    # 12 统计窗口（分钟）
      printf '%s\n' "${HD_BAN_THRESHOLD:-5}"     # 13 失败次数阈值
      printf '%s\n' "${HD_BAN_TIME_MIN:-60}"     # 14 封禁时长（分钟）
    fi
    printf '%s\n' "${HD_SHRED_KEY:+y}"           # 15 是否删除私钥副本（空=n）
    printf 'n\n'                                 # 16 兜底，避免 EOF 回落到默认值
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

# ---- 系统软件包更新（Debian/Ubuntu 系）
if command -v apt-get >/dev/null 2>&1; then
  step "更新系统软件包（apt update && apt upgrade -y）"
  export DEBIAN_FRONTEND=noninteractive
  cmd "apt-get update"
  if apt-get update; then
    ok "apt update 完成"
  else
    warn "apt update 失败，跳过升级，继续后续步骤"
  fi
  cmd "apt-get upgrade -y"
  if apt-get -y upgrade; then
    ok "apt upgrade 完成"
  else
    warn "apt upgrade 失败，继续后续步骤"
  fi
  unset DEBIAN_FRONTEND
else
  info "未检测到 apt-get（非 Debian/Ubuntu 系），跳过系统软件包更新"
fi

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

if grep -rqiE '^[[:space:]]*Subsystem[[:space:]]+sftp' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null; then
  ok "SFTP 子系统已启用（Subsystem sftp）"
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

# 1.1 专用运维账号：先列现有账号，再决定要不要新建（关掉 root 直连后，它就是唯一入口）
info "关掉 root 直连后，登录就靠一个普通账号，先确认用哪个"
_found_user=0
while IFS=: read -r _u _p _uid _g _c _h _sh; do
  [[ $_uid =~ ^[0-9]+$ ]] || continue
  (( 10#$_uid >= 1000 && 10#$_uid < 65534 )) || continue
  [[ $_sh == *nologin* || $_sh == */false ]] && continue
  if id -nG "$_u" 2>/dev/null | tr ' ' '\n' | grep -qwE 'sudo|wheel|admin'; then
    info "  - ${_u}（家目录 ${_h}，可 sudo）"
    [[ -z ${_first_sudo_user:-} ]] && _first_sudo_user=$_u
  else
    info "  - ${_u}（家目录 ${_h}，无 sudo 权限）"
  fi
  _found_user=1
done < /etc/passwd
(( _found_user )) || info "  （没有普通账号，只有 root）"

NEWNAME=""
USER_JUST_CREATED=0
if (( _found_user )); then _def_create=n; else _def_create=y; fi

if [[ ${HD_NONINTERACTIVE:-0} == 1 ]]; then
  if [[ -n ${HD_NEW_USER:-} ]]; then
    NEWNAME=${HD_NEW_USER}
    info "[非交互] 按 HD_NEW_USER 建号：${NEWNAME}"
  else
    info "[非交互] 未指定 HD_NEW_USER，不新建账号"
  fi
elif ask_yn "现在新建一个专用账号（只给它密钥，不给 root 直连）？" "$_def_create" HD_CREATE_USER; then
  while true; do
    IN_NEW=""
    read -r -p "     新账号用户名（小写字母开头，直接回车=ops）: " IN_NEW || true
    IN_NEW=${IN_NEW:-ops}
    if [[ ! $IN_NEW =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
      err "只允许小写字母/数字/下划线/短横线，且以字母或下划线开头"; continue
    fi
    if getent passwd "$IN_NEW" >/dev/null 2>&1; then
      err "账号 $IN_NEW 已经存在，换个名字（或选择不新建、直接用现有账号）"; continue
    fi
    NEWNAME=$IN_NEW
    break
  done
fi

if [[ -n $NEWNAME ]]; then
  if getent passwd "$NEWNAME" >/dev/null 2>&1; then
    warn "账号 ${NEWNAME} 已存在，直接使用（不改动它的口令和 sudo 配置）"
  else
    _shell=/bin/bash
    [[ -x /bin/bash ]] || _shell=/bin/sh
    _errf=$(mktemp)
    if useradd -m -s "$_shell" -c "SSH operator" "$NEWNAME" 2>"$_errf"; then
      ok "已创建账号 ${NEWNAME}"
      USER_JUST_CREATED=1
    else
      err "创建账号失败，useradd 报错："
      sed 's/^/       /' "$_errf" >&2
      rm -f "$_errf"
      die "建号失败，脚本未做其他修改"
    fi
    rm -f "$_errf"
  fi

  NEWNAME_HOME=$(getent passwd "$NEWNAME" | cut -d: -f6)
  if [[ -z ${NEWNAME_HOME:-} || ! -d $NEWNAME_HOME ]]; then
    NEWNAME_HOME=${NEWNAME_HOME:-/home/${NEWNAME}}
    warn "家目录不存在，已创建：${NEWNAME_HOME}"
    mkdir -p "$NEWNAME_HOME"
    chown "$NEWNAME:$(id -gn "$NEWNAME")" "$NEWNAME_HOME" 2>/dev/null || true
    chmod 755 "$NEWNAME_HOME" 2>/dev/null || true
  fi

  if id -nG "$NEWNAME" 2>/dev/null | tr ' ' '\n' | grep -qwE 'sudo|wheel|admin'; then
    ok "${NEWNAME} 已在 sudo/wheel 组"
  else
    for _g in sudo wheel admin; do
      if getent group "$_g" >/dev/null 2>&1; then
        if usermod -aG "$_g" "$NEWNAME" 2>/dev/null; then
          ok "已把 ${NEWNAME} 加入 ${_g} 组"
          break
        fi
      fi
    done
    id -nG "$NEWNAME" 2>/dev/null | tr ' ' '\n' | grep -qwE 'sudo|wheel|admin' \
      || warn "本机没有 sudo/wheel 组（或加入失败），提权将只依赖下面的 sudoers 文件"
  fi

  if [[ $USER_JUST_CREATED -eq 1 ]]; then
    _sf="/etc/sudoers.d/90-ssh-keyonly-${NEWNAME}"
    printf '%s ALL=(ALL:ALL) NOPASSWD: ALL\n' "$NEWNAME" >"$_sf"
    chmod 440 "$_sf"
    if visudo -cf "$_sf" >/dev/null 2>&1; then
      ok "已配置 sudo 免密：${_sf}（新账号没有口令，免密是唯一提权方式）"
    else
      rm -f "$_sf"
      warn "sudoers 语法校验失败，已删除该文件；请手动给 ${NEWNAME} 配提权，否则它管理不了机器"
    fi
    passwd -l "$NEWNAME" >/dev/null 2>&1 && ok "已锁定 ${NEWNAME} 的系统口令（useradd 默认无可用口令）"
  fi

  if command -v sudo >/dev/null 2>&1; then
    if sudo -l -U "$NEWNAME" >/dev/null 2>&1; then
      ok "提权自检通过：sudo -l -U ${NEWNAME} 能读到规则"
    else
      warn "提权自检未通过，请确认 sudo 配置：sudo -l -U ${NEWNAME}"
    fi
  fi
  info "该账号还没有公钥，紧接着就会为它生成密钥并写入 authorized_keys"
fi

# 1.1b 目标用户
if [[ -n ${TARGET_USER:-} ]]; then
  DEFAULT_USER=$TARGET_USER
elif [[ -n ${NEWNAME:-} ]]; then
  DEFAULT_USER=$NEWNAME
elif [[ -n ${SUDO_USER:-} && ${SUDO_USER} != "root" ]]; then
  DEFAULT_USER=$SUDO_USER
elif [[ -n ${_first_sudo_user:-} ]]; then
  DEFAULT_USER=$_first_sudo_user
else
  DEFAULT_USER=root
fi
if [[ -n ${NEWNAME:-} && -z ${TARGET_USER:-} ]]; then
  TARGET_USER=$NEWNAME
  info "沿用刚创建的账号 ${TARGET_USER}，跳过选择"
else
  read -r -p "     为哪个用户配置密钥登录？[${DEFAULT_USER}]: " TARGET_USER_IN || true
  TARGET_USER=${TARGET_USER_IN:-$DEFAULT_USER}
fi
getent passwd "$TARGET_USER" >/dev/null || die "用户 $TARGET_USER 不存在"
TARGET_HOME=$(getent passwd "$TARGET_USER" | cut -d: -f6)
TARGET_GROUP=$(id -gn "$TARGET_USER")
info "目标用户：${TARGET_USER}（家目录 ${TARGET_HOME}）"
# root 远程登录策略：只要登录账号不是 root，就彻底关掉 root 远程登录
if [[ $TARGET_USER == root ]]; then
  ROOT_LOGIN_VALUE=prohibit-password
  warn "目标用户是 root：无法再关闭 root 远程登录，只能是「root 仅密钥」"
else
  ROOT_LOGIN_VALUE=no
  # 关闭 root 远程登录后，必须有一个能提权的账号，否则管理权就只剩控制台了
  if id -nG "$TARGET_USER" 2>/dev/null | tr ' ' '\n' | grep -qwE 'sudo|wheel|admin'; then
    ok "${TARGET_USER} 在 sudo/wheel 组：关掉 root 远程登录后仍能提权"
  elif [[ $TARGET_USER == "$NEWNAME" && -f "/etc/sudoers.d/90-ssh-keyonly-${NEWNAME}" ]]; then
    # 刚创建的账号即使组加入失败，也已写入免密 sudoers，视为可提权，直接关 root 直连
    ok "新账号 ${TARGET_USER} 已配置免密 sudo，关闭 root 远程登录"
  else
    warn "${TARGET_USER} 不在 sudo/wheel 组，关掉 root 远程登录后，SSH 上就再也拿不到 root 权限"
    if ask_yn "仍然关闭 root 远程登录吗？（不关则保留 root 仅密钥登录）" "n" HD_CLOSE_ROOT_NO_SUDO; then
      warn "已按你的选择关闭 root 远程登录，请自行保证还有别的提权途径"
    else
      ROOT_LOGIN_VALUE=prohibit-password
      warn "已改为保留 root 仅密钥登录（PermitRootLogin prohibit-password）"
    fi
  fi
fi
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
    [[ ${HD_NONINTERACTIVE:-0} == 1 ]] && die "HD_PORT 非法：${IN_PORT}（非交互模式不重试）"
    continue
  fi
  P=$((10#$IN_PORT))
  if (( P < 1024 )); then
    warn "端口 $P 属于特权端口（<1024），虽然 root 可用，但建议用 20000 以上，避免与其他服务冲突"
  fi
  if port_in_use "$P" && [[ $P != "$OLD_PORT" ]]; then
    err "端口 $P 已被系统占用（ss 检测到监听），请换一个"
    [[ ${HD_NONINTERACTIVE:-0} == 1 ]] && die "HD_PORT 指定的端口 $P 已被占用（非交互模式不重试）"
    continue
  fi
  port_in_services "$P" && warn "端口 $P 在 /etc/services 中有登记（可能对应其他服务），请自行确认没有冲突"
  if ! port_bindable "$P"; then
    err "端口 $P 实际无法绑定（被占用），请换一个"
    [[ ${HD_NONINTERACTIVE:-0} == 1 ]] && die "HD_PORT 指定的端口 $P 无法绑定（非交互模式不重试）"
    continue
  fi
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
    if [[ ${HD_NONINTERACTIVE:-0} == 1 ]]; then
      warn "[非交互] 沿用 HD_PASSPHRASE 指定的口令（不额外消费答题文件）"
    else
      ask_yes_no "仍然使用这个口令吗？" "n" || continue
    fi
  fi
  PASSPHRASE=$P1
  break
done
info "私钥口令：$( ((PASSPHRASE_GENERATED)) && echo '已自动生成（末尾统一显示）' || echo '已按你的输入设置' )"

# 1.5 确认
echo
hr
info "即将执行（按顺序）："
info "  1) 备份 SSH 配置到 ${BOLD}/root/ssh-hardening-backup-<时间戳>${RST}"
info "  2) 为用户 ${TARGET_USER} 生成并安装 RSA ${BITS} 位密钥对（带口令）"
info "  3) 把 SSH 端口改为 ${NEW_PORT}，仅公钥登录，关闭密码与键盘交互式登录"
if [[ $ROOT_LOGIN_VALUE == no ]]; then
  info "  4) 彻底禁止 root 远程登录（PermitRootLogin no）"
else
  info "  4) root 仅允许密钥登录（因为目标用户就是 root）"
fi
info "  5) 本机临时验证新密钥可用，再放通防火墙端口"
info "  6) 把私钥交给你：保存私钥，并用【旧端口 ${OLD_PORT}】验证登录（会暂停等你确认）"
info "  7) 锁定系统口令 + 配置 sudo 免密：密码在任何通道都不可用"
info "  8) 重启 SSH：新端口 ${NEW_PORT} 生效，再提示你用【新端口】做外部验证"
info "  9) 最后安装自动封禁（防暴力破解），收尾清理"
warn "中间自动执行时不用操作；两次暂停分别是「保存私钥并用旧端口验证」和「重启后用新端口验证」"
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
# 恢复被锁定的账号口令、撤销 sudo 免密
cat >> "$BACKUP_DIR/restore.sh" <<EOF
for f in "$BACKUP_DIR"/shadow.*; do
  [ -s "\$f" ] || continue
  u=\${f##*/}; u=\${u#shadow.}
  echo "[*] 恢复账号 \$u 的口令哈希"
  usermod -p "\$(cat "\$f")" "\$u" 2>/dev/null || true
done
rm -f /etc/sudoers.d/90-ssh-keyonly-*
EOF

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
if [ -x /usr/local/sbin/ssh-ban ]; then
  echo "[*] 卸载自动封禁 ssh-ban"
  /usr/local/sbin/ssh-ban uninstall >/dev/null 2>&1 || true
fi
rm -f /etc/systemd/system/ssh-ban.service
rm -rf /etc/ssh-ban /var/lib/ssh-ban
systemctl daemon-reload 2>/dev/null || true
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
    echo "PermitRootLogin ${ROOT_LOGIN_VALUE}"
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

cmd "写入配置块（Port ${NEW_PORT} / Pubkey yes / Password no / PermitRootLogin ${ROOT_LOGIN_VALUE}）"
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
  if [[ ${HD_NONINTERACTIVE:-0} == 1 ]]; then
    warn "[非交互] 密钥登录验证失败，自动回滚（不消费答题文件）"
    "$BACKUP_DIR/restore.sh"
    die "非交互模式：验证失败已自动回滚，请排查后重跑"
  elif ask_yes_no "密钥登录验证失败，是否仍然继续（风险：可能无法再登录）？" "n"; then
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

# ---------------------------------------------------------------- 8. 私钥交付（先用旧端口保存并验证）
step "把私钥交给你保存（请务必完成这一步）"

if [[ $NEW_PORT != "$OLD_PORT" ]]; then
  echo
  printf '%s\n' "${BOLD}${RED}########################################################################${RST}"
  printf '%s\n' "${BOLD}${RED}#  【注意】两次验证用的端口不同，别连错！${RST}"
  printf '%s\n' "${BOLD}${RED}#    第 1 次（现在 · 保存私钥后）：旧端口 ${OLD_PORT}${RST}"
  printf '%s\n' "${BOLD}${RED}#    第 2 次（重启 SSH 后）      ：新端口 ${NEW_PORT}（现在还没生效，先别用）${RST}"
  printf '%s\n' "${BOLD}${RED}########################################################################${RST}"
  echo
fi
info "这是密钥环节的收尾：先保存私钥，并立刻用【旧端口 ${OLD_PORT}】验证这把私钥能登录"
warn "新端口 ${NEW_PORT} 还没生效（要等后面「重启 SSH 服务」），现在先不要用新端口测"
echo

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
echo
printf '%s\n' "${BOLD}${YEL}【第 1 次验证 · 旧端口 ${OLD_PORT}】现在用旧端口验证私钥能登录（在你自己的电脑新开终端执行）${RST}"
hl "ssh -i <本地私钥路径> -p ${OLD_PORT} ${TARGET_USER}@${SERVER_IP}"
printf '%s\n' "     能登进去 = 密钥和账号没问题；新端口 ${NEW_PORT} 等重启后再测"
echo
if ! ask_yes_no "你是否已经保存了私钥，并用【旧端口 ${OLD_PORT}】+ 用户 ${TARGET_USER} + 该私钥成功登录过一次？" "n"; then
  warn "请先保存私钥并用旧端口验证登录！脚本会暂停，完成后回到这里输入 y 继续"
  read -r -p "     保存并验证成功后按回车继续（输入 q 退出脚本，保留当前状态）: " CONT || true
  [[ ${CONT:-} == "q" ]] && die "已退出。配置已写入但未重启，私钥仍在 ${KEY_PATH}；回滚：$BACKUP_DIR/restore.sh"
fi

# ---------------------------------------------------------------- 9. 彻底禁用密码（交付私钥之后）
step "彻底禁用密码：锁定系统口令 + sudo 免密"

info "ssh 层已经只认密钥了，这一步把「系统口令」本身作废，让密码在任何通道都用不了"
info "顺序很重要：先配 sudo 免密，再锁口令，否则锁完就没法提权了"
warn "代价：私钥（含私钥口令）成为唯一凭据；私钥丢了只能走云控制台 / VNC 重置密码救援"
echo

PWD_LOCKED=0
ROOT_PWD_LOCKED=0
SUDO_NOPASSWD=0
SUDO_FILE="/etc/sudoers.d/90-ssh-keyonly-${TARGET_USER}"

# 9.1 sudo 免密（锁定口令后唯一的提权方式）
if [[ $TARGET_USER != root ]]; then
  if ! command -v sudo >/dev/null 2>&1; then
    warn "本机没装 sudo，跳过免密配置（后续锁定口令前会再检查，避免锁死提权）"
  elif [[ -f $SUDO_FILE ]] && grep -qF "$TARGET_USER ALL=(ALL:ALL) NOPASSWD: ALL" "$SUDO_FILE"; then
    ok "已存在免密 sudo：${SUDO_FILE}（建号时已写入）"
    SUDO_NOPASSWD=1
  elif ask_yn "给 ${TARGET_USER} 配置 sudo 免密（锁定口令后这是唯一的提权方式）？" "y" HD_SUDO_NOPASSWD; then
    printf '%s ALL=(ALL:ALL) NOPASSWD: ALL\n' "$TARGET_USER" > "$SUDO_FILE"
    chmod 440 "$SUDO_FILE"
    if visudo -cf "$SUDO_FILE" >/dev/null 2>&1; then
      ok "已写入 ${SUDO_FILE}（${TARGET_USER} 提权免密）"
      SUDO_NOPASSWD=1
    else
      rm -f "$SUDO_FILE"
      warn "sudoers 语法校验失败，已删除该文件，未启用免密"
      info "手动配：visudo -f ${SUDO_FILE}，加一行 ${TARGET_USER} ALL=(ALL:ALL) NOPASSWD: ALL"
    fi
  fi
else
  info "目标用户是 root，跳过 sudo 配置"
fi

# 9.2 锁定目标账号口令
if [[ $TARGET_USER != root ]] && ask_yn "锁定 ${TARGET_USER} 的系统口令（此后该账号只能用私钥登录）？" "y" HD_LOCK_PASSWORD; then
  IN_SUDO_GROUP=0
  if id -nG "$TARGET_USER" 2>/dev/null | tr ' ' '\n' | grep -qwE 'sudo|wheel|admin'; then
    IN_SUDO_GROUP=1
  fi
  if [[ $IN_SUDO_GROUP -eq 1 && $SUDO_NOPASSWD -eq 0 ]]; then
    warn "${TARGET_USER} 在 sudo 组但没配免密 sudo，锁口令会让你提权不了，已跳过锁定"
    info "想彻底禁用密码：先确认 $SUDO_FILE 生效，再执行 passwd -l ${TARGET_USER}"
  else
    CUR_HASH=$(getent shadow "$TARGET_USER" 2>/dev/null | cut -d: -f2)
    printf '%s\n' "${CUR_HASH:-}" >"${BACKUP_DIR}/shadow.${TARGET_USER}"
    chmod 600 "${BACKUP_DIR}/shadow.${TARGET_USER}"
    if passwd -l "$TARGET_USER" >/dev/null 2>&1; then
      ok "已锁定 ${TARGET_USER} 的系统口令（shadow 标记 !，密码登录与密码 sudo 全部失效）"
      PWD_LOCKED=1
    else
      warn "锁定失败，可手动执行：passwd -l ${TARGET_USER}"
    fi
  fi
fi

# 9.3 锁定 root 口令（云控制台仍可重置密码救援）
if [[ $TARGET_USER == root ]]; then
  info "目标用户是 root，口令锁定统一在下面处理"
elif [[ $ROOT_PW != 已设置密码* ]]; then
  info "root 当前没有可用密码，无需锁定"
elif ask_yn "锁定 root 的系统口令（控制台/VNC 仍可重置密码救援）？" "y" HD_LOCK_ROOT_PASSWORD; then
  CUR_ROOT_HASH=$(getent shadow root 2>/dev/null | cut -d: -f2)
  printf '%s\n' "${CUR_ROOT_HASH:-}" >"${BACKUP_DIR}/shadow.root"
  chmod 600 "${BACKUP_DIR}/shadow.root"
  if passwd -l root >/dev/null 2>&1; then
    ok "已锁定 root 系统口令"
    ROOT_PWD_LOCKED=1
  else
    warn "锁定 root 口令失败，可手动执行：passwd -l root"
  fi
fi

# 目标用户就是 root 的情况：上面 9.2 跳过了，这里按「锁 root」处理
if [[ $TARGET_USER == root ]] && ask_yn "锁定 root 的系统口令（此后 root 只能用私钥登录）？" "y" HD_LOCK_PASSWORD; then
  CUR_ROOT_HASH=$(getent shadow root 2>/dev/null | cut -d: -f2)
  printf '%s\n' "${CUR_ROOT_HASH:-}" >"${BACKUP_DIR}/shadow.root"
  chmod 600 "${BACKUP_DIR}/shadow.root"
  if passwd -l root >/dev/null 2>&1; then
    ok "已锁定 root 系统口令"
    PWD_LOCKED=1
    ROOT_PWD_LOCKED=1
  else
    warn "锁定失败，可手动执行：passwd -l root"
  fi
fi

# 9.4 锁定后立刻复验密钥登录：万一某些 PAM 配置把锁定账号也拒了，马上自动恢复口令
if [[ $PWD_LOCKED -eq 1 ]]; then
  echo
  info "锁定口令后立即复验密钥登录（走当前仍在运行的 ${SVC_NAME}，端口 ${OLD_PORT}）"
  if ! command -v ssh >/dev/null 2>&1; then
    warn "本机没有 ssh 客户端，跳过复验；重启后请务必新开终端确认能登录"
  else
    LOCKA=$(mktemp); LOCKP=$(mktemp)
    printf '#!/bin/sh\ncat "%s"\n' "$LOCKP" >"$LOCKA"
    chmod 700 "$LOCKA"
    printf '%s\n' "$PASSPHRASE" >"$LOCKP"
    chmod 600 "$LOCKP"
    LOCKCHK=0
    for _h in 127.0.0.1 ::1; do
      if SSH_ASKPASS="$LOCKA" SSH_ASKPASS_REQUIRE=force DISPLAY=:0 setsid -w \
        ssh -i "$KEY_PATH" -p "$OLD_PORT" \
          -o IdentitiesOnly=yes -o PreferredAuthentications=publickey \
          -o PasswordAuthentication=no -o StrictHostKeyChecking=no \
          -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=8 \
          -o NumberOfPasswordPrompts=1 \
          "$TARGET_USER@$_h" 'echo LOCKCHK_OK' 2>/dev/null | grep -q LOCKCHK_OK; then
        LOCKCHK=1
        break
      fi
    done
    rm -f "$LOCKA" "$LOCKP"
    if [[ $LOCKCHK -eq 1 ]]; then
      ok "密钥登录仍然正常：锁定口令没有影响公钥认证"
    else
      warn "锁定口令后密钥登录复验失败，自动恢复原口令（避免把你锁在门外）"
      _saved_hash=$(cat "${BACKUP_DIR}/shadow.${TARGET_USER}" 2>/dev/null)
      if [[ -n ${_saved_hash:-} ]]; then
        usermod -p "$_saved_hash" "$TARGET_USER" 2>/dev/null || true
      else
        warn "备份的口令哈希为空，跳过自动恢复；请手动确认 ${TARGET_USER} 的口令状态"
      fi
      PWD_LOCKED=0
      warn "已恢复 ${TARGET_USER} 的口令；SSH 仍然只用密钥（PasswordAuthentication no），密码进不来"
      warn "排查：journalctl -u ${SVC_NAME} -n 50；确认 /etc/pam.d/sshd 没有被改成 account required pam_unix 之类"
    fi
  fi
fi

echo
hr
if [[ $PWD_LOCKED -eq 1 ]]; then
  printf '%s\n' "${BOLD}${GRN}密码已彻底禁用${RST}"
  printf '  登录方式  %s 的私钥（+ 私钥口令），无任何密码通道\n' "$TARGET_USER"
  printf '  提权方式  %s\n' "$( ((SUDO_NOPASSWD)) && echo 'sudo 免密（密钥即凭据）' || echo '沿用原 sudo 配置' )"
  printf '  root      %s\n' "$( ((ROOT_PWD_LOCKED)) && echo '口令已锁 + 远程登录已禁' || echo '远程登录已禁（口令未动）' )"
  printf '  救援路径  云控制台 / VNC 重置 root 密码，或用 provider 的救援模式\n'
else
  printf '%s\n' "${YEL}系统口令未锁定${RST}：SSH 层已经只用密钥，但账号口令仍然存在"
  printf '  想彻底禁用：确认 sudo 可用后执行 passwd -l %s（root 用 passwd -l root）\n' "$TARGET_USER"
fi
hr

# ---------------------------------------------------------------- 10. 汇总 + 重启 + 最终验证
step "加固结果汇总（请立即抄下来）"

echo
printf '%s\n' "${BOLD}${GRN}┌────────────────────────── 保存这些信息 ──────────────────────────┐${RST}"
printf '  %-14s %s\n' "SSH 端口"      "${BOLD}${NEW_PORT}${RST}"
printf '  %-14s %s\n' "登录用户"      "${TARGET_USER}"
printf '  %-14s %s\n' "服务器地址"    "${SERVER_IP}"
printf '  %-14s %s\n' "私钥口令"      "${BOLD}${YEL}${PASSPHRASE}${RST}"
printf '  %-14s %s\n' "私钥本地文件名" "id_rsa_${HOSTSHORT}（服务器上原文件：${KEY_PATH}）"
printf '  %-14s %s\n' "公钥指纹"      "${KEY_FP}"
if [[ ${PWD_LOCKED:-0} -eq 1 ]]; then
  printf '  %-14s %s\n' "密码通道" "已彻底禁用（系统口令已锁，仅私钥可登录）"
else
  printf '  %-14s %s\n' "密码通道" "SSH 已禁密码，系统口令仍在（未锁定）"
fi
printf '  %-14s %s\n' "防爆破"      "待配置（重启并验证新端口后，在最后一步询问）"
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
  else
    err "只监听了 IPv6（[::]:${NEW_PORT}），IPv4 客户端会 Connection refused"
    warn "常见原因：socket 单元 BindIPv6Only=ipv6-only + ListenStream 只写了裸端口"
    warn "修复：在 ${SOCKET_UNIT}.d/override.conf 里显式写 ListenStream=0.0.0.0:${NEW_PORT}，再 daemon-reload + restart"
  fi
else
  err "新端口 ${NEW_PORT} 未监听！请检查 journalctl -u ${SVC_NAME} -n 50；需要时执行回滚"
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

echo
hr
if [[ $NEW_PORT != "$OLD_PORT" ]]; then
  printf '%s\n' "${BOLD}${RED}########################################################################${RST}"
  printf '%s\n' "${BOLD}${RED}#  【注意】第 2 次验证改用【新端口 ${NEW_PORT}】，不要再连旧端口 ${OLD_PORT}${RST}"
  printf '%s\n' "${BOLD}${RED}########################################################################${RST}"
fi
printf '%s\n' "${BOLD}${YEL}【第 2 次验证 · 新端口 ${NEW_PORT}】现在轮到你验证新端口（在你自己的电脑新开一个终端执行）${RST}"
hl "ssh -i <本地私钥路径> -p ${NEW_PORT} ${TARGET_USER}@${SERVER_IP}"
info "能登进去后再关闭当前会话；如果 Connection refused/超时，先检查云安全组是否放行 ${NEW_PORT}/tcp"
if ! ask_yes_no "已用【新端口 ${NEW_PORT} + 用户 ${TARGET_USER} + 私钥】从外部成功登录了吗？" "n"; then
  warn "先不要关闭当前会话！继续排查云安全组 / 本机防火墙 / ss -ltnp；决定放弃可回滚：$BACKUP_DIR/restore.sh"
  if [[ ${HD_NONINTERACTIVE:-0} != 1 ]]; then
    read -r -p "     验证成功后按回车继续（输入 q 退出脚本，保留当前状态）: " CONT || true
    [[ ${CONT:-} == "q" ]] && die "已退出。SSH 已切到新端口 ${NEW_PORT}；回滚：$BACKUP_DIR/restore.sh"
  fi
fi
hr

# ---------------------------------------------------------------- 11. 暴力破解自动封禁（核心加固验证通过后）
step "自动封禁暴力破解（同一 IP 在窗口内失败够次数就拉黑）"

info "核心加固已经完成并验证通过；这一步只是加装防暴力破解，不影响登录"
info "接下来几个问题直接回车用默认值即可（最后一步，装完就收尾）"
echo

BAN_ENABLED=0
BAN_WINDOW_MIN=5
BAN_THRESHOLD=5
BAN_TIME_MIN=60
BAN_BACKEND=""

warn "公网服务器每天都在被字典撞端口：换端口 + 禁密码只能挡掉一部分，剩下的靠自动封禁"
info "原理：盯着 sshd 日志统计「同一源 IP 最近 N 秒内的认证失败次数」，达标就用防火墙丢包"
info "默认策略：5 分钟内失败 5 次 → 封禁 60 分钟（全部直接回车即用默认值）"
info "已登录的会话、本机回环、你当前的登录 IP 永远不封，避免把你自己关在门外"
echo

if ask_yes_no "安装自动封禁吗？" "y"; then
  BAN_ENABLED=1
fi

if [[ $BAN_ENABLED -eq 1 ]]; then
  while true; do
    IN_W=""
    read -r -p "     统计时间窗口（单位分钟，直接回车=5）: " IN_W || true
    IN_W=${IN_W//[[:space:]]/}
    if [[ -z $IN_W ]]; then BAN_WINDOW_MIN=5; break; fi
    if [[ $IN_W =~ ^[0-9]+$ ]] && (( 10#$IN_W >= 1 && 10#$IN_W <= 1440 )); then
      BAN_WINDOW_MIN=$((10#$IN_W)); break
    fi
    err "请输入 1-1440 之间的整数（分钟）"
  done
  ok "时间窗口：${BAN_WINDOW_MIN} 分钟"

  while true; do
    IN_N=""
    read -r -p "     窗口内失败多少次就封禁（直接回车=5）: " IN_N || true
    IN_N=${IN_N//[[:space:]]/}
    if [[ -z $IN_N ]]; then BAN_THRESHOLD=5; break; fi
    if [[ $IN_N =~ ^[0-9]+$ ]] && (( 10#$IN_N >= 1 && 10#$IN_N <= 1000 )); then
      BAN_THRESHOLD=$((10#$IN_N)); break
    fi
    err "请输入 1-1000 之间的整数"
  done
  ok "触发阈值：${BAN_THRESHOLD} 次失败"

  while true; do
    IN_T=""
    read -r -p "     封禁多久（单位分钟，直接回车=60）: " IN_T || true
    IN_T=${IN_T//[[:space:]]/}
    if [[ -z $IN_T ]]; then BAN_TIME_MIN=60; break; fi
    if [[ $IN_T =~ ^[0-9]+$ ]] && (( 10#$IN_T >= 1 && 10#$IN_T <= 43200 )); then
      BAN_TIME_MIN=$((10#$IN_T)); break
    fi
    err "请输入 1-43200 之间的整数（分钟）"
  done
  ok "封禁时长：${BAN_TIME_MIN} 分钟"

  if (( BAN_THRESHOLD <= 2 )) && (( BAN_WINDOW_MIN >= 30 )); then
    warn "阈值 ${BAN_THRESHOLD} 次 / ${BAN_WINDOW_MIN} 分钟偏严：自己手抖敲错两次也可能被自己的规则挡一会儿"
  fi

  # 选后端：nftables 优先（独立表、优先级更早，与 ufw/firewalld 共存），其次 iptables，最后 firewalld
  if command -v nft >/dev/null 2>&1 && nft list tables >/dev/null 2>&1; then
    BAN_BACKEND=nft
  elif command -v iptables >/dev/null 2>&1 && iptables -w -L -n >/dev/null 2>&1; then
    BAN_BACKEND=iptables
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    BAN_BACKEND=firewalld
  fi
  if [[ -z $BAN_BACKEND ]]; then
    warn "没找到可用的封禁后端（nftables / iptables / firewalld 都不可用），本次跳过自动封禁"
    info "装一个再来：apt/dnf install nftables   （装完可以重跑本脚本，或手动执行 ssh-ban test 自检）"
    BAN_ENABLED=0
  fi
fi

if [[ $BAN_ENABLED -eq 1 ]]; then
  BAN_CONF_DIR=/etc/ssh-ban
  BAN_STATE_DIR=/var/lib/ssh-ban
  BAN_BIN=/usr/local/sbin/ssh-ban
  BAN_UNIT_PATH=/etc/systemd/system/ssh-ban.service
  BAN_WINDOW_SEC=$((BAN_WINDOW_MIN * 60))
  BAN_TIME_SEC=$((BAN_TIME_MIN * 60))

  mkdir -p "$BAN_CONF_DIR" "$BAN_STATE_DIR" || die "创建 ${BAN_CONF_DIR} 失败"
  chmod 755 "$BAN_CONF_DIR" "$BAN_STATE_DIR"

  # --- 策略配置
  cat > "${BAN_CONF_DIR}/ssh-ban.conf" <<EOF
# ssh-ban 策略配置（改完 systemctl restart ssh-ban 生效）
# 窗口（秒）/ 阈值（次）/ 封禁时长（秒）/ 监听的 SSH 端口 / 扫描间隔（秒）
WINDOW=${BAN_WINDOW_SEC}
THRESHOLD=${BAN_THRESHOLD}
BANTIME=${BAN_TIME_SEC}
SSH_PORT=${NEW_PORT}
SCAN_INTERVAL=15
EOF
  chmod 644 "${BAN_CONF_DIR}/ssh-ban.conf"
  ok "已写入策略配置 ${BAN_CONF_DIR}/ssh-ban.conf"

  # --- 白名单：回环 + 当前登录的对端 IP（绝不能被自己封掉）
  declare -a CLIENT_IPS=()
  if [[ -n ${SSH_CONNECTION:-} ]]; then
    # shellcheck disable=SC2086
    set -- ${SSH_CONNECTION}
    [[ -n ${1:-} ]] && CLIENT_IPS+=("$1")
  fi
  if [[ -n ${SSH_CLIENT:-} ]]; then
    # shellcheck disable=SC2086
    set -- ${SSH_CLIENT}
    [[ -n ${1:-} ]] && CLIENT_IPS+=("$1")
  fi
  if command -v ss >/dev/null 2>&1; then
    while IFS= read -r _peer; do
      [[ -n $_peer ]] && CLIENT_IPS+=("$_peer")
    done < <(ss -Htn state established "( sport = :${OLD_PORT} or sport = :${NEW_PORT} )" 2>/dev/null |
      awk '{print $4}' | sed -E 's/^\[?([0-9A-Fa-f:.]+)\]?:[0-9]+$/\1/' | sort -u)
  fi

  {
    echo "# ssh-ban 白名单：每行一个 IP 或 CIDR，命中的地址永远不会被封禁"
    echo "# 回环 + 安装时正在登录的客户端 IP 已自动加入"
    echo "127.0.0.1"
    echo "::1"
    [[ ${#CLIENT_IPS[@]} -gt 0 ]] && printf '%s\n' "${CLIENT_IPS[@]}" | awk '!seen[$0]++'
    echo "# 需要放行整段内网可以取消注释（注意：内网机器被入侵时也能绕过封禁）"
    echo "# 192.168.0.0/16"
    echo "# 10.0.0.0/8"
    echo "# 172.16.0.0/12"
  } > "${BAN_CONF_DIR}/whitelist.conf"
  chmod 644 "${BAN_CONF_DIR}/whitelist.conf"
  CLIENT_IPS_STR=""
  if (( ${#CLIENT_IPS[@]} > 0 )); then CLIENT_IPS_STR="${CLIENT_IPS[*]}"; fi
  ok "已写入白名单 ${BAN_CONF_DIR}/whitelist.conf（含当前登录 IP：${CLIENT_IPS_STR:-仅回环}）"

  # --- 主体程序
  cat > "$BAN_BIN" <<'SSHBAN_SCRIPT_EOF'
#!/usr/bin/env bash
# =============================================================================
#  ssh-ban —— SSH 暴力破解自动封禁（由 ssh_harden.sh 安装）
#
#  原理：周期性地统计 sshd 日志中「同一源 IP 在最近 WINDOW 秒内的认证失败次数」，
#        达到 THRESHOLD 次就用 nftables / iptables / firewalld 丢包封禁 BANTIME 秒。
#        只做丢包，不改 sshd 配置；到期自动解封；服务重启后从状态文件恢复。
#
#  用法：
#    ssh-ban status           查看策略、后端、日志源、当前封禁
#    ssh-ban list             列出被封禁的 IP 和剩余时间
#    ssh-ban check            立刻扫一次，打印窗口内各 IP 失败次数（只报告不封禁）
#    ssh-ban scan             立刻执行一次真正的封禁扫描
#    ssh-ban ban <IP> [秒]    手动封禁
#    ssh-ban unban <IP>       手动解封
#    ssh-ban unban-all        清空所有封禁
#    ssh-ban test             后端自检（用保留地址 192.0.2.1 演练封禁/解封）
#    ssh-ban uninstall        卸载本工具（停服务、删文件、清空规则）
#    ssh-ban run              守护进程（systemd 用，前台运行）
# =============================================================================
set -uo pipefail

CONF=${SSH_BAN_CONF:-/etc/ssh-ban/ssh-ban.conf}
WHITELIST_FILE=${SSH_BAN_WHITELIST:-/etc/ssh-ban/whitelist.conf}
STATE_DIR=${SSH_BAN_STATE:-/var/lib/ssh-ban}
DB=$STATE_DIR/bans.db
LOG=${SSH_BAN_LOG:-/var/log/ssh-ban.log}
BIN=${SSH_BAN_BIN:-/usr/local/sbin/ssh-ban}

# 默认策略（配置文件可覆盖）：5 分钟内 5 次失败 → 封禁 1 小时
WINDOW=300
THRESHOLD=5
BANTIME=3600
SSH_PORT=22
SCAN_INTERVAL=15
JOURNAL_SELECTOR=""

# shellcheck disable=SC1090
[[ -r $CONF ]] && . "$CONF"

mkdir -p "$STATE_DIR" 2>/dev/null || true
[[ -f $DB ]] || : > "$DB" 2>/dev/null || true

# ---------------------------------------------------------------- 基础
now() { date +%s; }

log() {
  local line
  line="$(date '+%F %T') $*"
  printf '%s\n' "$line" >>"$LOG" 2>/dev/null || true
  command -v logger >/dev/null 2>&1 && logger -t ssh-ban -- "$*" 2>/dev/null || true
}

is_v6() { [[ $1 == *:* ]]; }

human_secs() {
  local s=$1
  if (( s >= 86400 )); then printf '%d天%d小时' $((s / 86400)) $((s % 86400 / 3600))
  elif (( s >= 3600 )); then printf '%d小时%d分' $((s / 3600)) $((s % 3600 / 60))
  elif (( s >= 60 )); then printf '%d分%d秒' $((s / 60)) $((s % 60))
  else printf '%d秒' "$s"; fi
}

# ---------------------------------------------------------------- 白名单
WHITELIST=()
load_whitelist() {
  WHITELIST=(127.0.0.1 ::1)
  local l
  [[ -r $WHITELIST_FILE ]] || return 0
  local e dup
  while IFS= read -r l || [[ -n $l ]]; do
    l=${l%%#*}
    l=${l//[[:space:]]/}
    [[ -n $l ]] || continue
    dup=0
    for e in "${WHITELIST[@]}"; do [[ $e == "$l" ]] && { dup=1; break; }; done
    (( dup )) || WHITELIST+=("$l")
  done <"$WHITELIST_FILE"
}

cidr_hit() { # $1=ip $2=ip 或 CIDR
  local ip=$1 c=$2 pfx base
  [[ $c == "$ip" ]] && return 0
  [[ $c != */* ]] && return 1
  pfx=${c#*/}
  base=${c%/*}
  [[ $pfx =~ ^[0-9]+$ ]] || return 1
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$ip" "$c" <<'PY' >/dev/null 2>&1
import sys, ipaddress
try:
    a = ipaddress.ip_address(sys.argv[1].split('%')[0])
    n = ipaddress.ip_network(sys.argv[2], strict=False)
    sys.exit(0 if a in n else 1)
except Exception:
    sys.exit(1)
PY
    return $?
  fi
  # 无 python3：只处理 IPv4 前缀
  is_v6 "$ip" && { is_v6 "$base" || return 1; }
  awk -v ip="$ip" -v net="$base" -v pfx="$pfx" 'BEGIN{
    if (split(ip,a,".")!=4 || split(net,b,".")!=4) exit 1
    n=0; m=0
    for(i=1;i<=4;i++){ n=n*256+a[i]; m=m*256+b[i] }
    blk=2^(32-pfx); if (blk<1) blk=1
    exit (int(n/blk)==int(m/blk)) ? 0 : 1
  }'
}

ESTAB_PEERS=""
cache_estab() { # 当前已登录的 SSH 会话对端，绝不能封（避免把自己关在门外）
  ESTAB_PEERS=""
  command -v ss >/dev/null 2>&1 || return 0
  ESTAB_PEERS=$(ss -Htn state established "( sport = :${SSH_PORT} )" 2>/dev/null |
    awk '{print $4}' |
    sed -E 's/^\[?([0-9A-Fa-f:.]+)\]?:[0-9]+$/\1/' | sort -u) || ESTAB_PEERS=""
}

is_whitelisted() {
  local ip=$1 c
  [[ $ip == 127.* || $ip == "::1" ]] && return 0
  for c in ${WHITELIST[@]+"${WHITELIST[@]}"}; do
    cidr_hit "$ip" "$c" && return 0
  done
  [[ -n $ESTAB_PEERS ]] && grep -qxF -- "$ip" <<<"$ESTAB_PEERS" && return 0
  return 1
}

# ---------------------------------------------------------------- 封禁后端
BACKEND=""
detect_backend() {
  BACKEND=""
  if [[ -n ${SSH_BAN_BACKEND:-} ]]; then BACKEND=$SSH_BAN_BACKEND; return 0; fi
  if command -v nft >/dev/null 2>&1 && nft list tables >/dev/null 2>&1; then
    BACKEND=nft
  elif command -v iptables >/dev/null 2>&1 && iptables -w -L -n >/dev/null 2>&1; then
    BACKEND=iptables
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    BACKEND=firewalld
  fi
  [[ -n $BACKEND ]]
}

ensure_infra() {
  case $BACKEND in
    nft) nft_init ;;
    iptables) ipt_init ;;
    firewalld) return 0 ;;
    *) return 1 ;;
  esac
}

# ---- nftables：独立表 inet sshban，hook priority -200，早于 ufw/firewalld 的规则
nft_init() {
  nft list table inet sshban >/dev/null 2>&1 && return 0
  nft add table inet sshban || return 1
  nft 'add chain inet sshban input { type filter hook input priority -200 ; policy accept ; }' || return 1
  nft 'add set inet sshban banned4 { type ipv4_addr ; flags timeout ; }' || return 1
  nft 'add set inet sshban banned6 { type ipv6_addr ; flags timeout ; }' || return 1
  nft add rule inet sshban input ip saddr @banned4 counter drop || return 1
  nft add rule inet sshban input ip6 saddr @banned6 counter drop || return 1
  return 0
}
nft_set_of() { if is_v6 "$1"; then echo banned6; else echo banned4; fi; }
nft_ban() {
  local ip=$1 t=$2 s
  s=$(nft_set_of "$ip")
  nft add element inet sshban "$s" "{ $ip timeout ${t}s }" 2>/dev/null
}
nft_unban() {
  local ip=$1 s
  s=$(nft_set_of "$ip")
  nft delete element inet sshban "$s" "{ $ip }" 2>/dev/null || true
}
nft_banned() {
  local ip=$1 s
  s=$(nft_set_of "$ip")
  nft list set inet sshban "$s" 2>/dev/null | grep -qF -- "$ip"
}

# ---- iptables：自定义链 SSHBAN，挂到 INPUT 最前面
ipt_init() {
  local bin
  for bin in iptables ip6tables; do
    command -v $bin >/dev/null 2>&1 || continue
    $bin -w -n SSHBAN >/dev/null 2>&1 || $bin -w -N SSHBAN 2>/dev/null || true
    $bin -w -C INPUT -j SSHBAN >/dev/null 2>&1 || $bin -w -I INPUT 1 -j SSHBAN 2>/dev/null || true
  done
  return 0
}
ipt_bin_of() { if is_v6 "$1"; then echo ip6tables; else echo iptables; fi; }
ipt_ban() {
  local ip=$1 bin
  bin=$(ipt_bin_of "$ip")
  $bin -w -C SSHBAN -s "$ip" -j DROP >/dev/null 2>&1 && return 0
  $bin -w -I SSHBAN 1 -s "$ip" -j DROP >/dev/null 2>&1
}
ipt_unban() {
  local ip=$1 bin
  bin=$(ipt_bin_of "$ip")
  $bin -w -D SSHBAN -s "$ip" -j DROP >/dev/null 2>&1 || true
}
ipt_banned() {
  local ip=$1 bin
  bin=$(ipt_bin_of "$ip")
  $bin -w -C SSHBAN -s "$ip" -j DROP >/dev/null 2>&1
}

# ---- firewalld：rich rule（仅在既没有 nft 也没有 iptables 时用）
fw_fam() { if is_v6 "$1"; then echo ipv6; else echo ipv4; fi; }
fw_ban() {
  local ip=$1 fam
  fam=$(fw_fam "$ip")
  firewall-cmd --permanent --add-rich-rule="rule family=${fam} source address=\"${ip}\" drop" >/dev/null 2>&1 || return 1
  firewall-cmd --reload >/dev/null 2>&1
}
fw_unban() {
  local ip=$1 fam
  fam=$(fw_fam "$ip")
  firewall-cmd --permanent --remove-rich-rule="rule family=${fam} source address=\"${ip}\" drop" >/dev/null 2>&1 || true
  firewall-cmd --reload >/dev/null 2>&1 || true
}
fw_banned() {
  firewall-cmd --list-rich-rules 2>/dev/null | grep -qF "$1"
}

backend_ban() {
  case $BACKEND in
    nft) nft_ban "$1" "$2" ;;
    iptables) ipt_ban "$1" ;;
    firewalld) fw_ban "$1" ;;
    *) return 1 ;;
  esac
}
backend_unban() {
  case $BACKEND in
    nft) nft_unban "$1" ;;
    iptables) ipt_unban "$1" ;;
    firewalld) fw_unban "$1" ;;
    *) return 1 ;;
  esac
}
backend_banned() {
  case $BACKEND in
    nft) nft_banned "$1" ;;
    iptables) ipt_banned "$1" ;;
    firewalld) fw_banned "$1" ;;
    *) return 1 ;;
  esac
}

# ---------------------------------------------------------------- 状态文件
db_has() { [[ -s $DB ]] && awk -v ip="$1" '$1==ip{f=1} END{exit !f}' "$DB" 2>/dev/null; }
db_put() {
  local ip=$1 exp=$2 t
  t=$(mktemp) || return 1
  awk -v ip="$ip" '$1!=ip' "$DB" 2>/dev/null >"$t"
  printf '%s\t%s\n' "$ip" "$exp" >>"$t"
  mv "$t" "$DB"
  chmod 600 "$DB" 2>/dev/null || true
}
db_del() {
  local ip=$1 t
  t=$(mktemp) || return 1
  awk -v ip="$ip" '$1!=ip' "$DB" 2>/dev/null >"$t"
  mv "$t" "$DB"
  chmod 600 "$DB" 2>/dev/null || true
}
db_count() { [[ -s $DB ]] && awk 'NF{c++} END{print c+0}' "$DB" || echo 0; }

# ---------------------------------------------------------------- 日志解析
# 只统计「认证失败」行；Accepted 会清零该 IP 的计数（合法用户手抖几次不会被误封）
# 不统计 Invalid user / maximum attempts 行，避免同一次尝试被重复计数
parse_log() {
  awk '
    function grab(   s, ip) {
      ip = ""
      if (match($0, /from [0-9A-Fa-f:.]+ port [0-9]+/)) {
        s = substr($0, RSTART, RLENGTH)
        sub(/^from /, "", s); sub(/ port .*/, "", s); ip = s
      } else if (match($0, /rhost=[0-9A-Fa-f:.]+/)) {
        s = substr($0, RSTART, RLENGTH)
        sub(/^rhost=/, "", s); ip = s
      }
      return ip
    }
    /Accepted (password|publickey|keyboard-interactive)/ {
      ip = grab(); if (ip != "") cnt[ip] = 0; next
    }
    /Failed (password|publickey|keyboard-interactive)/ {
      ip = grab()
      if (ip != "" && ip != "127.0.0.1" && ip != "::1") cnt[ip]++
      next
    }
    END { for (k in cnt) printf "%s\t%d\n", k, cnt[k] }
  '
}

journal_selector() {
  [[ -n $JOURNAL_SELECTOR ]] && return 0
  command -v journalctl >/dev/null 2>&1 || return 1
  journalctl -q -n 0 --no-pager >/dev/null 2>&1 || return 1
  if [[ -n $(journalctl -q -t sshd -o cat --no-pager -n 50 2>/dev/null | head -1) ]]; then
    JOURNAL_SELECTOR="-t sshd"
  elif [[ -n $(journalctl -q _COMM=sshd -o cat --no-pager -n 50 2>/dev/null | head -1) ]]; then
    JOURNAL_SELECTOR="_COMM=sshd"
  else
    JOURNAL_SELECTOR="-t sshd"   # 还没产生过日志，按标准 ident 取
  fi
  return 0
}

log_source() {
  if [[ -n ${SSH_BAN_LOGFILE:-} ]]; then echo "文件 ${SSH_BAN_LOGFILE}（手动指定）"
  elif journal_selector; then echo "journald (${JOURNAL_SELECTOR})"
  else echo "文件 auth.log（journald 不可用）"; fi
}

# syslog 时间戳（如 "Dec 16 18:00:00"）不带年份：按当前年解析，
# 若比现在晚超过 2 天则视为上一年（跨年场景）；无法解析时间戳的行保留
filter_window() { # stdin → 只保留最近 WINDOW 秒内的行
  local cutoff
  cutoff=$(( $(now) - WINDOW ))
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$cutoff" 3<&0 <<'PY'
import sys, re, datetime, os
cutoff = float(sys.argv[1])
now = datetime.datetime.now()
mon = {m: i + 1 for i, m in enumerate(
    ['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'])}
pat = re.compile(r'^([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2})\s')
for line in os.fdopen(3):
    m = pat.match(line)
    if not m or m.group(1) not in mon:
        sys.stdout.write(line); continue
    mo, d, H, M, S = m.groups()
    try:
        t = datetime.datetime(now.year, mon[mo], int(d), int(H), int(M), int(S))
    except ValueError:
        sys.stdout.write(line); continue
    if (t - now).total_seconds() > 2 * 86400:
        try:
            t = t.replace(year=now.year - 1)
        except ValueError:
            pass
    if t.timestamp() >= cutoff:
        sys.stdout.write(line)
PY
  else
    # 无 python3：awk 按月/日/时近似比较（跨年按 365 天回绕，闰年边界至多 1 天误差）
    awk -v cut="$(date -d "@$cutoff" '+%b %e %T' 2>/dev/null)" \
        -v nw="$(date -d "@$(now)" '+%b %e %T' 2>/dev/null)" '
      function mon2n(m) { return int((index("JanFebMarAprMayJunJulAugSepOctNovDec", m) + 2) / 3) }
      function epc(mo, d, tm,   t) { split(tm, t, ":"); return ((mon2n(mo) * 31 + d) * 86400) + t[1] * 3600 + t[2] * 60 + t[3] }
      BEGIN {
        have = (cut != "" && nw != "")
        if (have) {
          split(nw, a, " "); vn = epc(a[1], a[2], a[3])
          split(cut, b, " "); vc = epc(b[1], b[2], b[3])
          if (vc > vn + 172800) vc -= 365 * 86400
        }
      }
      {
        if (!have) { print; next }
        if ($1 ~ /^[A-Z][a-z][a-z]$/ && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) {
          v = epc($1, $2, $3)
          if (v > vn + 172800) v -= 365 * 86400
          if (v >= vc) print
        } else print
      }
    '
  fi
}

collect_failures() { # 输出 "IP<TAB>窗口内失败次数"
  local since f
  if [[ -n ${SSH_BAN_LOGFILE:-} ]]; then
    tail -n "${SSH_BAN_TAIL:-4000}" "$SSH_BAN_LOGFILE" 2>/dev/null | filter_window | parse_log
    return 0
  fi
  if journal_selector; then
    since=$(( $(now) - WINDOW ))
    # shellcheck disable=SC2086
    journalctl -q $JOURNAL_SELECTOR --since "@$since" -o cat --no-pager 2>/dev/null | parse_log
    return 0
  fi
  for f in /var/log/auth.log /var/log/secure /var/log/messages; do
    [[ -r $f ]] && { tail -n 4000 "$f" | filter_window | parse_log; return 0; }
  done
  return 0
}

# ---------------------------------------------------------------- 封禁 / 解封
ban_one() { # $1=IP $2=失败次数
  local ip=$1 n=${2:-0} exp t
  exp=$(( $(now) + BANTIME ))
  if ! backend_ban "$ip" "$BANTIME"; then
    log "ERROR 封禁 $ip 失败（后端 ${BACKEND}）"
    return 1
  fi
  db_put "$ip" "$exp"
  log "BAN $ip 失败 ${n} 次 / ${WINDOW}s → 封禁 $(human_secs "$BANTIME")（至 $(date -d "@$exp" '+%F %T' 2>/dev/null || echo "$exp")）"
  return 0
}

unban_one() { # $1=IP $2=原因
  local ip=$1 why=${2:-manual}
  backend_unban "$ip"
  db_del "$ip"
  log "UNBAN $ip（${why}）"
}

expire_bans() {
  local ip exp ts
  ts=$(now)
  [[ -s $DB ]] || return 0
  while IFS=$'\t' read -r ip exp; do
    [[ -z ${ip:-} ]] && continue
    [[ $exp =~ ^[0-9]+$ ]] || continue
    (( exp <= ts )) && unban_one "$ip" "到期自动解封"
  done < <(cat "$DB")
}

restore_db() { # 服务重启/机器重启后把仍在有效期内的封禁重新下发
  local ip exp ts
  ts=$(now)
  [[ -s $DB ]] || return 0
  while IFS=$'\t' read -r ip exp; do
    [[ -z ${ip:-} ]] && continue
    [[ $exp =~ ^[0-9]+$ ]] || continue
    if (( exp <= ts )); then
      db_del "$ip"
    else
      backend_ban "$ip" $(( exp - ts ))
    fi
  done < <(cat "$DB")
}

scan_once() {
  local ip n found=0
  detect_backend || return 1
  ensure_infra || { log "ERROR 初始化封禁规则失败（后端 ${BACKEND}）"; return 1; }
  load_whitelist
  cache_estab
  while IFS=$'\t' read -r ip n; do
    [[ -z ${ip:-} ]] && continue
    [[ $n =~ ^[0-9]+$ ]] || continue
    (( n < THRESHOLD )) && continue
    if is_whitelisted "$ip"; then
      log "SKIP $ip（${n} 次失败，但命中白名单/在线会话）"
      continue
    fi
    db_has "$ip" && continue
    ban_one "$ip" "$n" && found=1
  done < <(collect_failures)
  expire_bans
  return 0
}

# ---------------------------------------------------------------- 子命令
cmd_status() {
  detect_backend || true
  load_whitelist
  echo "ssh-ban 状态"
  echo "  策略        同一 IP 在 $(human_secs "$WINDOW") 内失败 ${THRESHOLD} 次 → 封禁 $(human_secs "$BANTIME")"
  echo "  扫描间隔    ${SCAN_INTERVAL}s"
  echo "  SSH 端口    ${SSH_PORT}"
  echo "  封禁后端    ${BACKEND:-未找到（nftables / iptables / firewalld 都不可用）}"
  echo "  日志源      $(log_source)"
  echo "  当前封禁    $(db_count) 个 IP"
  if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files ssh-ban.service >/dev/null 2>&1; then
    local act en
    act=$(systemctl is-active ssh-ban.service 2>/dev/null); [[ -n $act ]] || act=unknown
    en=$(systemctl is-enabled ssh-ban.service 2>/dev/null); [[ -n $en ]] || en=unknown
    echo "  服务状态    ${act} / ${en}"
  fi
  echo "  白名单      ${WHITELIST[*]:-无}"
  echo "  状态文件    ${DB}"
  echo "  日志        ${LOG}"
}

cmd_list() {
  local n ts ip exp left
  n=$(db_count)
  if [[ $n -eq 0 ]]; then echo "当前没有被封禁的 IP。"; return 0; fi
  ts=$(now)
  printf '%-42s %-12s %s\n' "IP" "剩余" "解封时间"
  while IFS=$'\t' read -r ip exp; do
    [[ -z ${ip:-} ]] && continue
    left=$(( exp - ts )); (( left < 0 )) && left=0
    printf '%-42s %-12s %s\n' "$ip" "$(human_secs "$left")" "$(date -d "@$exp" '+%F %T' 2>/dev/null || echo "$exp")"
  done < <(sort -k2n "$DB")
}

cmd_check() {
  local ip n total=0
  load_whitelist
  cache_estab
  echo "日志源：$(log_source)"
  echo "窗口：最近 $(human_secs "$WINDOW")，阈值：${THRESHOLD} 次"
  echo
  printf '%-42s %-8s %s\n' "IP" "失败次数" "判定"
  while IFS=$'\t' read -r ip n; do
    [[ -z ${ip:-} ]] && continue
    if (( n >= THRESHOLD )); then
      if db_has "$ip"; then printf '%-42s %-8s %s\n' "$ip" "$n" "已封禁"
      elif is_whitelisted "$ip"; then printf '%-42s %-8s %s\n' "$ip" "$n" "达标，但命中白名单"
      else printf '%-42s %-8s %s\n' "$ip" "$n" "达标 → 下一次扫描会封禁"
      fi
    else
      printf '%-42s %-8s %s\n' "$ip" "$n" "未达标"
    fi
    total=$((total + n))
  done < <(collect_failures | sort -t$'\t' -k2nr)
  [[ $total -eq 0 ]] && echo "（窗口内没有可统计的认证失败记录）"
  return 0
}

cmd_ban() {
  local ip=${1:-} t=${2:-$BANTIME}
  [[ -z $ip ]] && { echo "用法：ssh-ban ban <IP> [秒]"; return 1; }
  [[ $t =~ ^[0-9]+$ ]] || t=$BANTIME
  detect_backend || { echo "未找到可用的封禁后端"; return 1; }
  ensure_infra || { echo "初始化规则失败"; return 1; }
  if backend_ban "$ip" "$t"; then
    db_put "$ip" $(( $(now) + t ))
    log "BAN $ip（手动，$(human_secs "$t")）"
    echo "已封禁 $ip，时长 $(human_secs "$t")"
  else
    echo "封禁失败：$ip"
    return 1
  fi
}

cmd_unban() {
  local ip=${1:-}
  [[ -z $ip ]] && { echo "用法：ssh-ban unban <IP>"; return 1; }
  detect_backend || true
  unban_one "$ip" "手动解封"
  echo "已解封 $ip"
}

cmd_unban_all() {
  local ip exp n0
  detect_backend || true
  n0=$(db_count)
  if [[ -s $DB ]]; then
    while IFS=$'\t' read -r ip exp; do
      [[ -n ${ip:-} ]] && backend_unban "$ip"
    done < <(cat "$DB")
  fi
  : >"$DB"
  log "UNBAN-ALL 清空全部封禁"
  echo "已清空所有封禁（本次解除 ${n0} 条记录）"
}

cmd_test() {
  local ip=192.0.2.1
  detect_backend || { echo "[失败] 未找到可用的封禁后端（nftables / iptables / firewalld）"; return 1; }
  echo "后端：${BACKEND}"
  ensure_infra || { echo "[失败] 初始化规则失败（需要 root）"; return 1; }
  echo "  规则表就绪"
  if ! backend_ban "$ip" 10; then echo "[失败] 封禁动作执行失败"; return 1; fi
  if backend_banned "$ip"; then
    echo "  封禁 192.0.2.1 → 成功，内核里已能看到规则"
  else
    echo "  [警告] 封禁命令成功，但在内核规则里看不到（可能被上层策略覆盖）"
  fi
  backend_unban "$ip"
  if backend_banned "$ip"; then
    echo "  [警告] 解封后规则仍在，请手动检查"
    return 1
  fi
  echo "  解封 → 成功"
  echo "[通过] 封禁链路可用（测试地址 192.0.2.1 已恢复）"
}

cmd_uninstall() {
  echo "卸载 ssh-ban ..."
  command -v systemctl >/dev/null 2>&1 && {
    systemctl disable --now ssh-ban.service >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/ssh-ban.service
    systemctl daemon-reload >/dev/null 2>&1 || true
  }
  cmd_unban_all >/dev/null 2>&1 || true
  if command -v nft >/dev/null 2>&1; then nft delete table inet sshban >/dev/null 2>&1 || true; fi
  if command -v iptables >/dev/null 2>&1; then
    iptables -w -D INPUT -j SSHBAN >/dev/null 2>&1 || true
    iptables -w -F SSHBAN >/dev/null 2>&1 || true
    iptables -w -X SSHBAN >/dev/null 2>&1 || true
    ip6tables -w -D INPUT -j SSHBAN >/dev/null 2>&1 || true
    ip6tables -w -F SSHBAN >/dev/null 2>&1 || true
    ip6tables -w -X SSHBAN >/dev/null 2>&1 || true
  fi
  rm -f "$BIN"
  echo "已卸载服务与规则。配置文件保留在 /etc/ssh-ban（要彻底清理：rm -rf /etc/ssh-ban /var/lib/ssh-ban ${LOG}）"
}

cmd_run() {
  trap 'log "退出"; exit 0' TERM INT
  detect_backend || { log "ERROR 未找到可用的封禁后端，服务退出"; exit 1; }
  ensure_infra || log "WARN 初始化规则失败，稍后重试"
  restore_db
  log "启动：窗口 ${WINDOW}s / 阈值 ${THRESHOLD} 次 / 封禁 ${BANTIME}s / 后端 ${BACKEND} / 日志源 $(log_source)"
  while true; do
    scan_once || true
    sleep "${SCAN_INTERVAL:-15}"
  done
}

usage() {
  cat <<'U'
ssh-ban —— SSH 暴力破解自动封禁

  ssh-ban status           查看策略、后端、日志源、当前封禁
  ssh-ban list             列出被封禁的 IP 和剩余时间
  ssh-ban check            立刻扫一次，打印窗口内各 IP 失败次数（只报告不封禁）
  ssh-ban scan             立刻执行一次真正的封禁扫描
  ssh-ban ban <IP> [秒]    手动封禁
  ssh-ban unban <IP>       手动解封
  ssh-ban unban-all        清空所有封禁
  ssh-ban test             后端自检（用保留地址 192.0.2.1 演练封禁/解封）
  ssh-ban uninstall        卸载（停服务、删文件、清空规则）
  ssh-ban run              守护进程（systemd 用）
U
}

case ${1:-status} in
  run) cmd_run ;;
  status) cmd_status ;;
  list) cmd_list ;;
  check) cmd_check ;;
  ban) shift; cmd_ban "$@" ;;
  unban) shift; cmd_unban "$@" ;;
  unban-all | flush) cmd_unban_all ;;
  scan) scan_once; echo "扫描完成，当前封禁 $(db_count) 个 IP" ;;
  test) cmd_test ;;
  uninstall) cmd_uninstall ;;
  help | -h | --help) usage ;;
  *) echo "未知子命令：$1（试 ssh-ban help）"; exit 1 ;;
esac
SSHBAN_SCRIPT_EOF
  chmod 755 "$BAN_BIN"
  ok "已安装 $BAN_BIN"

  # --- systemd 服务
  cat > "$BAN_UNIT_PATH" <<EOF
[Unit]
Description=SSH brute-force auto ban (ssh-ban)
Documentation=file://${BAN_CONF_DIR}/ssh-ban.conf
After=network.target

[Service]
Type=simple
ExecStart=${BAN_BIN} run
Restart=always
RestartSec=5
Nice=10

[Install]
WantedBy=multi-user.target
EOF
  chmod 644 "$BAN_UNIT_PATH"
  cmd "systemctl daemon-reload && systemctl enable --now ssh-ban.service"
  systemctl daemon-reload 2>/dev/null || true
  if systemctl enable --now ssh-ban.service >/dev/null 2>&1; then
    ok "服务已启动并设为开机自启：ssh-ban.service"
  else
    warn "systemd 启动失败，尝试前台自检后手动排查：${BAN_BIN} status / journalctl -u ssh-ban -n 50"
  fi
  sleep 2
  if systemctl is-active --quiet ssh-ban.service 2>/dev/null; then
    ok "ssh-ban 运行中（backend=${BAN_BACKEND}）"
  else
    warn "ssh-ban 未处于 active 状态，看日志：journalctl -u ssh-ban -n 50 --no-pager"
  fi

  # --- 自检：拿保留地址 192.0.2.1 演练一次封禁/解封，确认防火墙链路通
  echo
  info "自检封禁链路（用文档保留地址 192.0.2.1 演练，不会影响真实流量）"
  if "$BAN_BIN" test; then
    ok "封禁链路自检通过"
  else
    warn "封禁链路自检未通过，自动封禁可能不生效，请按上面提示排查（日志 /var/log/ssh-ban.log）"
  fi

  # --- 日志源检查：看不到 sshd 日志就封不了人
  if command -v journalctl >/dev/null 2>&1 && [[ -n $(journalctl -q -t sshd -o cat --no-pager -n 50 2>/dev/null | head -1) ]]; then
    ok "日志源可用：journald（-t sshd）"
  elif [[ -r /var/log/auth.log || -r /var/log/secure ]]; then
    ok "日志源可用：$([[ -r /var/log/auth.log ]] && echo /var/log/auth.log || echo /var/log/secure)"
  elif command -v journalctl >/dev/null 2>&1 && journalctl -q -n 0 --no-pager >/dev/null 2>&1; then
    ok "日志源可用：journald（目前还没有 sshd 记录，登录几次后就会开始统计）"
  else
    warn "找不到 sshd 日志来源，自动封禁可能统计不到失败记录"
    warn "排查看：journalctl -t sshd -n 20；或确认 /etc/ssh/sshd_config 里 SyslogFacility AUTH 未被改动"
  fi

  echo
  hr
  printf '%s\n' "${BOLD}自动封禁已就绪${RST}"
  printf '  策略      %s 分钟内失败 %s 次 → 封禁 %s 分钟\n' "$BAN_WINDOW_MIN" "$BAN_THRESHOLD" "$BAN_TIME_MIN"
  printf '  后端      %s（直接丢包，连 TCP 握手都进不来）\n' "$BAN_BACKEND"
  printf '  作用范围  该 IP 的全部流量（不止 SSH 端口）\n'
  printf '  白名单    %s（当前登录 IP 已加入）\n' "${BAN_CONF_DIR}/whitelist.conf"
  printf '  常用命令  ssh-ban status | ssh-ban list | ssh-ban check | ssh-ban unban <IP> | ssh-ban unban-all\n'
  printf '  实时日志  tail -f /var/log/ssh-ban.log   或   journalctl -u ssh-ban -f\n'
  hr
fi

# ---------------------------------------------------------------- 12. 收尾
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
if [[ ${PWD_LOCKED:-0} -eq 1 ]]; then
  printf '%s\n' "     密码已彻底禁用：私钥 + 私钥口令是唯一凭据，务必存两份（U盘 / 密码管理器）"
  printf '%s\n' "     私钥全丢时只能走云控制台 / VNC 重置 root 密码救援"
fi
printf '%s\n' "  3. 云服务器安全组放通 ${NEW_PORT}/tcp，并确认旧端口 ${OLD_PORT} 已关闭"
if [[ ${BAN_ENABLED:-0} -eq 1 ]]; then
  printf '%s\n' "  4. 自动封禁已开启：ssh-ban list 看谁在撞端口，ssh-ban status 看策略"
fi
hr
