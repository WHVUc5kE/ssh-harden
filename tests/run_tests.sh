#!/usr/bin/env bash
# =============================================================================
#  ssh-harden 回归测试
#  用法：bash tests/run_tests.sh   （在仓库根目录执行）
#  说明：
#    - 从 ssh_harden.sh 提取真实代码段运行，不改动本机系统
#    - iptables / ip6tables / nft / systemctl / rm / usermod 等全部用 stub，
#      绝不触碰真实防火墙、服务与账号
#    - 覆盖：非交互答题对齐 / 日志时间窗口 / 空哈希恢复 / check 白名单 / 卸载残留
# =============================================================================
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
MAIN="$ROOT/ssh_harden.sh"
TMP=$(mktemp -d /tmp/ssh-harden-tests.XXXXXX)
trap 'rm -rf "$TMP"' EXIT
PASS=0; FAIL=0

say()  { printf '%s\n' "$*"; }
ok()   { PASS=$((PASS+1)); printf '  [PASS] %s\n' "$*"; }
bad()  { FAIL=$((FAIL+1)); printf '  [FAIL] %s\n' "$*"; }

# 提取主脚本中两个标记之间的真实代码（含起始行，不含结束行）
extract() { sed -n "/$1/,/$2/p" "$MAIN" | sed '$d'; }
# 提取主脚本中两个标记之间的真实代码（首尾都含）
extract_inc() { sed -n "/$1/,/$2/p" "$MAIN"; }
# 提取嵌入式 ssh-ban 脚本全文（heredoc 行有缩进，不锚定行首）
extract_ban() { sed -n '/cat > "\$BAN_BIN" <<.SSHBAN_SCRIPT_EOF./,/^SSHBAN_SCRIPT_EOF$/p' "$MAIN" | sed '1d;$d'; }

# ---------------------------------------------------------------------------
say "== T1 非交互模式：条件性提问不得错位消费答题文件 =="

# T1a 弱口令确认在 NI 模式不应额外读一行 stdin
# stdin 模拟答题文件：口令x2 / 确认继续=y / 安装封禁=y / 后续标记
extract '^# 1.4 私钥口令' '^info "私钥口令：' > "$TMP/pass_loop.sh"
{
  echo 'err(){ :; }; warn(){ :; }; ok(){ :; }'
  echo 'ask_yes_no(){ local a; read -r a || true; [[ ${a:-n} == y ]]; }'
  cat "$TMP/pass_loop.sh"
  echo 'read -r c1 || c1=EOF; read -r c2 || c2=EOF; printf "CONFIRM=%s BAN=%s\n" "$c1" "$c2"'
} > "$TMP/t1a.sh"
HD_NONINTERACTIVE=1 bash "$TMP/t1a.sh" <<< $'abc123\nabc123\ny\ny\nMARKER' > "$TMP/t1a.out" 2>&1 || true
if grep -q 'CONFIRM=y BAN=y' "$TMP/t1a.out"; then
  ok "T1a 弱口令确认未错位消费 stdin"
else
  bad "T1a 弱口令确认错位消费了 stdin（$(grep -o 'CONFIRM=.*' "$TMP/t1a.out" | head -1)）"
fi

# T1b 步骤6验证失败分支：NI 模式应自动回滚，不读 stdin
extract_inc 'err "验证失败（exit=' 'die "配置已回滚为原状态' > "$TMP/t1b_block.sh"
{
  echo 'err(){ :; }; warn(){ :; }; info(){ :; }; ok(){ :; }'
  echo 'die(){ echo "DIE:$*"; }'
  echo 'ask_yes_no(){ local a; read -r a || true; [[ ${a:-n} == y ]]; }'
  echo 'BACKUP_DIR="'"$TMP"'/bk"; SSH_TEST_OUT=testout; SSH_TEST_RC=1'
  echo 'mkdir -p "$BACKUP_DIR"'
  echo 'printf "#!/bin/sh\necho RESTORED\n" > "$BACKUP_DIR/restore.sh"; chmod +x "$BACKUP_DIR/restore.sh"'
  cat "$TMP/t1b_block.sh"
  echo 'fi'
  echo 'read -r next || next=EOF; printf "NEXT=%s\n" "$next"'
} > "$TMP/t1b.sh"
HD_NONINTERACTIVE=1 bash "$TMP/t1b.sh" <<< $'y\nMARKER' > "$TMP/t1b.out" 2>&1 || true
# 修复后 NI 分支不读 stdin：'y' 应原样留在 stdin（NEXT=y），而不是被 ask_yes_no 吃掉
if grep -q 'RESTORED' "$TMP/t1b.out" && grep -q 'DIE:' "$TMP/t1b.out" && grep -q 'NEXT=y' "$TMP/t1b.out"; then
  ok "T1b 验证失败：NI 自动回滚且不错位消费 stdin"
else
  bad "T1b 验证失败分支在 NI 模式行为不符（$(tr '\n' ' ' < "$TMP/t1b.out" | head -c 200)）"
fi

# T1c 非法 HD_PORT 在 NI 模式应立即终止，而不是循环吞掉后续答案
extract_inc '^NEW_PORT=""' '^done$' > "$TMP/port_loop.sh"
extract_inc '^random_port()' '^}$' > "$TMP/randport.sh"
{
  echo 'err(){ echo "ERR:$*" >&2; }; warn(){ :; }; ok(){ :; }; info(){ :; }'
  echo 'die(){ echo "DIE:$*"; exit 1; }'
  echo 'port_available(){ return 0; }'
  echo 'port_in_use(){ return 1; }; port_in_services(){ return 1; }; port_bindable(){ return 0; }'
  echo 'OLD_PORT=22'
  cat "$TMP/randport.sh"
  cat "$TMP/port_loop.sh"
  echo 'read -r next || next=EOF; printf "NEXT=%s\n" "$next"'
} > "$TMP/t1c.sh"
HD_NONINTERACTIVE=1 HD_PORT=abc bash "$TMP/t1c.sh" <<< $'y\nMARKER' > "$TMP/t1c.out" 2>&1
rc=$?
if [[ $rc -ne 0 ]] && grep -q 'DIE:' "$TMP/t1c.out"; then
  ok "T1c 非法 HD_PORT 在 NI 模式立即终止"
else
  bad "T1c 非法 HD_PORT 未正确终止（rc=$rc，$(tr '\n' ' ' < "$TMP/t1c.out" | head -c 200)）"
fi

# ---------------------------------------------------------------------------
say "== T2 日志回退模式：只统计时间窗口内的失败 =="

extract_ban > "$TMP/ssh-ban"
chmod +x "$TMP/ssh-ban"
CONF="$TMP/ban.conf"
printf 'WINDOW=300\nTHRESHOLD=5\nBANTIME=3600\nSSH_PORT=22\nSCAN_INTERVAL=15\n' > "$CONF"
BANENV=(SSH_BAN_CONF="$CONF" SSH_BAN_STATE="$TMP/state" SSH_BAN_LOG="$TMP/ban.log")

# T2a 窗口外（2 小时前）的失败不应计入
OLD_TS=$(date -d '@'$(( $(date +%s) - 7200 )) '+%b %e %T')
NOW_TS=$(date '+%b %e %T')
printf '%s host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\n' "$OLD_TS" > "$TMP/auth.log"
printf '%s host sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2\n' "$NOW_TS" >> "$TMP/auth.log"
env "${BANENV[@]}" SSH_BAN_LOGFILE="$TMP/auth.log" bash "$TMP/ssh-ban" check > "$TMP/t2a.out" 2>&1 || true
if grep -qE '203\.0\.113\.9[[:space:]]+1[[:space:]]' "$TMP/t2a.out" && ! grep -qE '203\.0\.113\.9[[:space:]]+2[[:space:]]' "$TMP/t2a.out"; then
  ok "T2a 窗口外失败被过滤（计数=1）"
else
  bad "T2a 窗口外失败被计入（$(grep '203.0.113.9' "$TMP/t2a.out" | head -1)）"
fi

# T2b 窗口内的失败正常计入
: > "$TMP/auth2.log"
for _ in 1 2 3; do
  printf '%s host sshd[1]: Failed password for root from 203.0.113.10 port 22 ssh2\n' "$NOW_TS" >> "$TMP/auth2.log"
done
env "${BANENV[@]}" SSH_BAN_LOGFILE="$TMP/auth2.log" bash "$TMP/ssh-ban" check > "$TMP/t2b.out" 2>&1 || true
if grep -qE '203\.0\.113\.10[[:space:]]+3[[:space:]]' "$TMP/t2b.out"; then
  ok "T2b 窗口内失败正常计数（计数=3）"
else
  bad "T2b 窗口内计数错误（$(grep '203.0.113.10' "$TMP/t2b.out" | head -1)）"
fi

# ---------------------------------------------------------------------------
say "== T3 口令恢复：空哈希不得写入 shadow =="

# T3a 9.4 复验失败自动恢复分支：空哈希应跳过 usermod
extract 'warn "锁定口令后密钥登录复验失败' '已恢复 ${TARGET_USER} 的口令' > "$TMP/t3a_block.sh"
{
  echo 'warn(){ :; }; info(){ :; }; ok(){ :; }'
  echo 'BACKUP_DIR="'"$TMP"'/bk3"; TARGET_USER=u1'
  echo 'mkdir -p "$BACKUP_DIR"; : > "$BACKUP_DIR/shadow.u1"'
  echo 'usermod(){ printf "USERMOD:%s\n" "$*" >> "$USERMOD_LOG"; }'
  echo 'export USERMOD_LOG="'"$TMP"'/usermod3a.log"'
  cat "$TMP/t3a_block.sh"
} > "$TMP/t3a.sh"
: > "$TMP/usermod3a.log"
bash "$TMP/t3a.sh" >/dev/null 2>&1 || true
if grep -q 'USERMOD:' "$TMP/usermod3a.log"; then
  bad "T3a 空哈希仍执行了 usermod -p（$(cat "$TMP/usermod3a.log")）"
else
  ok "T3a 空哈希跳过 usermod（未写入空密码）"
fi

# T3b restore.sh 模板中的 shadow 恢复循环：空文件应跳过、正常哈希正常恢复
sed -n '/^for f in "\$BACKUP_DIR"\/shadow\.\*/,/^done$/p' "$MAIN" | sed 's/\\\$/$/g' > "$TMP/restore_loop.sh"
{
  echo 'BACKUP_DIR="'"$TMP"'/bk3b"'
  echo 'mkdir -p "$BACKUP_DIR"; : > "$BACKUP_DIR/shadow.empty"'
  echo 'printf "%s\n" '\''$6$xyz$hash'\'' > "$BACKUP_DIR/shadow.good"'
  echo 'usermod(){ printf "USERMOD:%s\n" "$*" >> "$USERMOD_LOG"; }'
  echo 'export USERMOD_LOG="'"$TMP"'/usermod3b.log"'
  cat "$TMP/restore_loop.sh"
} > "$TMP/t3b.sh"
: > "$TMP/usermod3b.log"
bash "$TMP/t3b.sh" >/dev/null 2>&1 || true
if grep -q 'empty' "$TMP/usermod3b.log"; then
  bad "T3b 空哈希仍执行了 usermod -p（$(cat "$TMP/usermod3b.log")）"
elif grep -qF 'USERMOD:-p $6$xyz$hash good' "$TMP/usermod3b.log"; then
  ok "T3b restore 循环：空文件跳过、正常哈希正常恢复"
else
  bad "T3b restore 循环行为不符（$(cat "$TMP/usermod3b.log")）"
fi

# ---------------------------------------------------------------------------
say "== T4 ssh-ban check：白名单 IP 应显示命中白名单 =="

printf '198.51.100.7\n' > "$TMP/whitelist.conf"
: > "$TMP/auth3.log"
for _ in 1 2 3 4 5; do
  printf '%s host sshd[1]: Failed password for root from 198.51.100.7 port 22 ssh2\n' "$NOW_TS" >> "$TMP/auth3.log"
done
env "${BANENV[@]}" SSH_BAN_WHITELIST="$TMP/whitelist.conf" SSH_BAN_LOGFILE="$TMP/auth3.log" bash "$TMP/ssh-ban" check > "$TMP/t4.out" 2>&1 || true
if grep -q '198.51.100.7.*命中白名单' "$TMP/t4.out" && ! grep -q '198.51.100.7.*会封禁' "$TMP/t4.out"; then
  ok "T4 check 正确显示白名单命中"
else
  bad "T4 check 未加载白名单（$(grep '198.51.100.7' "$TMP/t4.out" | head -1)）"
fi

# ---------------------------------------------------------------------------
say "== T5 卸载：ip6tables 链必须清空且 iptables 清空不重复 =="

STUBDIR="$TMP/stubs"
mkdir -p "$STUBDIR"
for c in iptables ip6tables nft systemctl rm; do
  printf '#!/bin/sh\necho "%s $*" >> "$STUB_LOG"\nexit 0\n' "$c" > "$STUBDIR/$c"
  chmod +x "$STUBDIR/$c"
done
printf '#!/bin/sh\nexit 1\n' > "$STUBDIR/firewall-cmd"
chmod +x "$STUBDIR/firewall-cmd"
STUB_LOG="$TMP/t5.log"
: > "$STUB_LOG"
PATH="$STUBDIR:$PATH" STUB_LOG="$STUB_LOG" env "${BANENV[@]}" SSH_BAN_BIN="$TMP/ssh-ban-copy" bash "$TMP/ssh-ban" uninstall > "$TMP/t5.out" 2>&1 || true
n_flush4=$(grep -c 'iptables -w -F SSHBAN' "$STUB_LOG" || true)
n_flush6=$(grep -c 'ip6tables -w -F SSHBAN' "$STUB_LOG" || true)
n_del6=$(grep -c 'ip6tables -w -D INPUT -j SSHBAN' "$STUB_LOG" || true)
if [[ $n_flush6 -ge 1 && $n_del6 -ge 1 && $n_flush4 -eq 1 ]]; then
  ok "T5 ip6tables 链已清空、iptables 清空恰好一次"
else
  bad "T5 卸载残留/重复（flush4=$n_flush4 flush6=$n_flush6 del6=$n_del6）"
fi

# ---------------------------------------------------------------------------
say ""
say "结果：PASS=$PASS FAIL=$FAIL"
[[ $FAIL -eq 0 ]]