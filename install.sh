#!/usr/bin/env bash
# =============================================================================
#  ssh-harden 一键安装器
#  用途：在任意 VPS 上拉取 ssh_harden.sh 并直接执行
#  用法：curl -fsSL <install.sh 地址> | sudo bash
#  可选环境变量：
#      GITHUB_TOKEN          仓库为私有时的访问令牌（public 仓库不用设）
#      HD_BRANCH             指定分支，默认 main
#      INSTALL_DRY_RUN=1     只下载校验，不执行加固脚本
#      INSTALL_ALLOW_MISMATCH=1  哈希不一致时只告警不中止（自己改脚本没同步常量时用）
#      INSTALL_EXPECT_SHA256 用外部指定的期望哈希覆盖内置常量
# =============================================================================

set -uo pipefail

REPO="WHVUc5kE/ssh-harden"
BRANCH="${HD_BRANCH:-main}"
SCRIPT="ssh_harden.sh"

# 已发布 ssh_harden.sh 的 sha256；每次改动脚本都要同步（用 ./bump-sha256.sh 自动更新）
EXPECTED_SHA256="f43e0c9aa23e436a78c04d06b5098a6b0d009269908d83f10fb398f9c1738bc0"
RAW_BASE="https://raw.githubusercontent.com/${REPO}/${BRANCH}"
API_BASE="https://api.github.com/repos/${REPO}/contents"

RST=$'\033[0m'; BOLD=$'\033[1m'; CYA=$'\033[36m'; GRN=$'\033[32m'; YEL=$'\033[33m'; RED=$'\033[31m'
[[ -t 1 ]] || { RST=; BOLD=; CYA=; GRN=; YEL=; RED=; }

say()  { printf '%s\n' "$*"; }
hl()   { printf '     %s%s%s\n' "${BOLD}${CYA}" "$*" "${RST}"; }
err()  { printf '%s %s\n' "${RED}[错误]${RST}" "$*" >&2; }

# ---- 必须有 root
if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  say "${YEL}[注意]${RST} 该脚本需要 root 权限。"
  if [[ ! -r $0 ]]; then
    # 通过管道执行（curl | bash）时 $0 不可读，无法自我提权
    err "当前是以管道方式用普通用户执行，请改成："
    hl "curl -fsSL ${RAW_BASE}/install.sh | sudo bash"
    exit 1
  fi
  if command -v sudo >/dev/null 2>&1; then
    say "正在用 sudo 重新执行..."
    exec sudo -E bash "$0" "$@"
  else
    err "没有 sudo，请用 root 登录后执行"; exit 1
  fi
fi

# ---- 依赖检查
for c in curl mktemp; do
  command -v "$c" >/dev/null 2>&1 || { err "缺少命令：$c（请先安装）"; exit 1; }
done

TMPDIR_X=$(mktemp -d /tmp/ssh-harden.XXXXXX)
trap 'rm -rf "$TMPDIR_X"' EXIT
OUT="$TMPDIR_X/$SCRIPT"

say "${BOLD}ssh-harden 安装器${RST}  →  ${REPO}@${BRANCH}"
say "临时目录：$TMPDIR_X"

# ---- 下载（三种通道依次尝试）
fetch_ok=0
if [[ -n ${GITHUB_TOKEN:-} ]]; then
  say "使用 GITHUB_TOKEN 通过 API 下载（私有仓库）"
  if curl -fsSL -H "Authorization: token ${GITHUB_TOKEN}" \
       -H "Accept: application/vnd.github.raw" \
       "$API_BASE/$SCRIPT?ref=$BRANCH" -o "$OUT" 2>/dev/null && [[ -s $OUT ]]; then
    fetch_ok=1
  fi
fi

if [[ $fetch_ok -eq 0 ]]; then
  say "从 raw.githubusercontent.com 下载（需要仓库为 public）"
  if curl -fsSL --retry 2 --connect-timeout 10 "$RAW_BASE/$SCRIPT" -o "$OUT" 2>/dev/null && [[ -s $OUT ]]; then
    fetch_ok=1
  fi
fi

if [[ $fetch_ok -eq 0 ]] && command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
  say "使用已登录的 gh 凭据下载"
  if gh api -H "Accept: application/vnd.github.raw" \
       "repos/${REPO}/contents/${SCRIPT}?ref=${BRANCH}" > "$OUT" 2>/dev/null && [[ -s $OUT ]]; then
    fetch_ok=1
  fi
fi

if [[ $fetch_ok -eq 0 ]] && command -v git >/dev/null 2>&1; then
  say "回退到 git clone"
  if GIT_TERMINAL_PROMPT=0 git clone -q --depth 1 -b "$BRANCH" \
       "https://github.com/${REPO}.git" "$TMPDIR_X/repo" 2>/dev/null; then
    cp "$TMPDIR_X/repo/$SCRIPT" "$OUT" && [[ -s $OUT ]] && fetch_ok=1
  fi
fi

if [[ $fetch_ok -eq 0 ]]; then
  err "下载失败。若仓库是私有的，请先 export GITHUB_TOKEN=ghp_xxx 再执行，或把仓库改为 public"
  exit 1
fi

# ---- 完整性校验
sha256_of() {
  local f=$1
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$f" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$f" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$f" | awk '{print $NF}'
  fi
}

GOT_SHA=$(sha256_of "$OUT" || true)
WANT_SHA="${INSTALL_EXPECT_SHA256:-$EXPECTED_SHA256}"

if [[ -z ${GOT_SHA:-} ]]; then
  say "${YEL}[注意]${RST} 本机没有 sha256sum/shasum/openssl，跳过哈希校验，只做语法检查"
elif [[ -z ${WANT_SHA:-} ]]; then
  say "${YEL}[注意]${RST} 未内置期望哈希，跳过比对。本次下载 sha256：${GOT_SHA}"
elif [[ ${GOT_SHA} == "${WANT_SHA}" ]]; then
  say "${GRN}[ OK ]${RST} sha256 与发布值一致：${GOT_SHA}"
else
  err "sha256 与发布值不一致，可能被篡改、被 CDN 截断，或仓库已更新但常量没同步"
  say "     期望：${WANT_SHA}"
  say "     实际：${GOT_SHA}"
  if [[ ${INSTALL_ALLOW_MISMATCH:-0} == 1 ]]; then
    say "${YEL}[注意]${RST} INSTALL_ALLOW_MISMATCH=1：仅告警，继续执行（风险自负）"
  else
    say "     确认是自己改过脚本、只是忘了更新 install.sh 里的常量，可这样绕过："
    hl "curl -fsSL ${RAW_BASE}/install.sh | sudo INSTALL_ALLOW_MISMATCH=1 bash"
    rm -f "$OUT"
    exit 1
  fi
fi

if ! bash -n "$OUT" 2>/dev/null; then
  err "下载到的脚本语法错误，可能被截断或篡改，已停止"
  rm -f "$OUT"
  exit 1
fi
chmod +x "$OUT"
say "${GRN}[ OK ]${RST} 已下载并校验：$(wc -l < "$OUT" | tr -d ' ') 行，$(wc -c < "$OUT" | tr -d ' ') 字节"

say ""
say "即将执行 SSH 加固脚本。它会先问端口、密钥强度、私钥口令，"
say "并在重启前提示你下载私钥。建议另开一个终端做好下载准备。"
say ""
say "想先审阅代码，可先中断并用编辑器查看，或直接看："
hl "curl -fsSL ${RAW_BASE}/${SCRIPT} | less"
say ""

if [[ ${INSTALL_DRY_RUN:-0} == 1 ]]; then
  say "${GRN}[ OK ]${RST} dry-run：下载与校验通过，未执行加固脚本"
  exit 0
fi

# ---- 交互式执行：把 stdin 接到真实终端，避免 curl|bash 导致问答失效
if [[ -t 0 ]]; then
  exec bash "$OUT" "$@"
elif [[ -c /dev/tty ]] && (exec 3</dev/tty) 2>/dev/null; then
  exec bash "$OUT" "$@" < /dev/tty
else
  err "当前没有可用的终端（stdin 不是 tty）。请改用："
  hl "sudo bash -c \"\$(curl -fsSL ${RAW_BASE}/install.sh)\""
  exit 1
fi
