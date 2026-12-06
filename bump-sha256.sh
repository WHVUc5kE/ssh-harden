#!/usr/bin/env bash
# =============================================================================
#  bump-sha256.sh —— 把 install.sh 里的 EXPECTED_SHA256 更新为当前 ssh_harden.sh 的哈希
#
#  发版流程：
#      vim ssh_harden.sh          # 改脚本
#      ./bump-sha256.sh           # 同步哈希（会打印旧值 → 新值）
#      ./bump-sha256.sh --check   # 只检查是否同步（提交前 / CI 用，不同步则退出码 1）
#      git commit -am "..." && git push
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"

[[ -f ssh_harden.sh ]] || { echo "找不到 ssh_harden.sh"; exit 1; }
[[ -f install.sh ]] || { echo "找不到 install.sh"; exit 1; }

if command -v sha256sum >/dev/null 2>&1; then
  SUM=$(sha256sum ssh_harden.sh | awk '{print $1}')
elif command -v shasum >/dev/null 2>&1; then
  SUM=$(shasum -a 256 ssh_harden.sh | awk '{print $1}')
else
  echo "需要 sha256sum 或 shasum"; exit 1
fi

OLD=$(grep -E '^EXPECTED_SHA256=' install.sh | head -1 | sed -E 's/^EXPECTED_SHA256="?([^"]*)"?/\1/')

if [[ ${1:-} == "--check" ]]; then
  if [[ $OLD == "$SUM" ]]; then
    echo "哈希一致：$SUM"
    exit 0
  fi
  echo "哈希未同步！"
  echo "  install.sh 里：${OLD:-<空>}"
  echo "  ssh_harden.sh：$SUM"
  echo "提交前请跑 ./bump-sha256.sh"
  exit 1
fi

if [[ $OLD == "$SUM" ]]; then
  echo "已是最新：$SUM"
  exit 0
fi

# 用 awk 重写该行，避免 sed -i 在 macOS / GNU 上的差异
TMP=$(mktemp)
awk -v sum="$SUM" '
  /^EXPECTED_SHA256=/ && !done { printf "EXPECTED_SHA256=\"%s\"\n", sum; done=1; next }
  { print }
' install.sh >"$TMP"
cat "$TMP" >install.sh
rm -f "$TMP"

echo "旧：${OLD:-<空>}"
echo "新：${SUM}"
echo "已更新 install.sh 的 EXPECTED_SHA256（记得一起提交）"
