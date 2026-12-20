# ssh_harden.sh

一键 SSH 安全加固脚本（Linux / systemd），已在 Ubuntu 26.10 实体机上端到端验证。

## 功能

0. **可选新建专用运维账号**：建号 + 加入 `sudo`/`wheel` + 免密 sudo（`visudo` 校验）+ 锁口令，让「关掉 root 直连」之后还有明确的登录入口
1. 修改 SSH 端口（交互输入，回车则自动挑一个未被占用、不在 /etc/services、未在保留列表的合法端口）
2. 改为仅公钥登录（`PubkeyAuthentication yes` + `AuthenticationMethods publickey`）
3. 禁用密码登录（同时关闭 `KbdInteractiveAuthentication`）；登录账号不是 root 时直接 `PermitRootLogin no`
4. 每一步执行明细在屏幕打印（步骤号 + 命令 + 结果）
5. 密钥强度交互（默认 2048），私钥口令交互（回车则随机生成 28 位）
6. 生成后立刻用该密钥做真实登录验证，不通过自动回滚
7. 密钥交付三种方式：屏幕明文、base64 副本、SFTP / scp 下载（会打印文件路径）
8. **自动封禁暴力破解**：同一 IP 在 N 秒内失败 M 次就用防火墙丢包，默认 5 分钟内 5 次封 60 分钟（时间/次数/时长交互可改）
9. **彻底禁用密码**：锁定账号系统口令 + sudo 免密，让密码在任何通道都不可用；锁完立刻复验密钥登录，失败自动恢复口令
10. 结束时打印端口、口令、指纹、回滚脚本路径，确认后重启 **SSH 服务**（不是重启整机，当前会话不会断开）

## 自动封禁（ssh-ban）

安装时问三个数：统计窗口（默认 5 分钟）、失败次数阈值（默认 5）、封禁时长（默认 60 分钟）。

- 数据源：`journalctl -t sshd`，无 journald 时回退 `/var/log/auth.log`、`/var/log/secure`
- 只统计真正的认证失败行，`Invalid user` 等重复行不重复计数；同 IP 一旦登录成功即清零
- 后端按可用性选：nftables（独立表 `inet sshban`，优先级早于 ufw/firewalld）→ iptables（`SSHBAN` 链挂 INPUT 首位）→ firewalld rich rule
- 防自锁：回环、安装时的登录 IP、当前处于 established 的 SSH 会话对端一律不封
- 到期自动解封，重启后从 `/var/lib/ssh-ban/bans.db` 恢复
- 安装时用保留地址 `192.0.2.1` 真实演练一次封禁/解封，链路不通当场提示

装完可用的命令：

```bash
ssh-ban status          # 策略 / 后端 / 日志源 / 当前封禁
ssh-ban list            # 谁被封了、还剩多久
ssh-ban check           # 立刻扫一次，只报告失败次数
ssh-ban unban 1.2.3.4   # 手动解封
ssh-ban unban-all       # 清空
ssh-ban test            # 后端自检
```

封的是该 IP 的全部流量（不止 SSH 端口）；若该 IP 是共用出口 NAT，请改用白名单或只封端口。

## 彻底禁用密码

只关密码登录时，账号口令仍然存在（其他 PAM 服务仍可能用到）。要「密码彻底失效」，脚本会：

1. 先写 `/etc/sudoers.d/90-ssh-keyonly-<用户>`（`NOPASSWD: ALL`，`visudo -cf` 校验）
2. 再 `passwd -l` 锁定该账号口令（shadow 标记 `!`），可选同样锁定 root
3. 锁完立刻用私钥对当前运行中的服务复验一次登录；万一本机 PAM 把锁定账号也拒了，自动把原口令哈希写回

代价：**私钥 + 私钥口令成为唯一凭据**，私钥全丢只能走云控制台 / VNC 重置密码救援。

## 主机自适应

- 自动识别 Debian/Ubuntu、RHEL/CentOS/Rocky/Alma、openEuler 等 systemd 发行版
- 自动判断端口由 `ssh.service` 还是 `ssh.socket` 持有（遍历 `ssh.socket` / `sshd.socket`，并兜底查 `Sockets=`）
  - socket 模式下按**原有监听地址**改写 `ListenStream`，只换端口：`0.0.0.0:22`、`[::]:22`、裸端口、指定网卡 IP 都能正确继承
  - 原配置缺 IPv4 时自动补 `0.0.0.0:<port>`（裸端口 + `BindIPv6Only=ipv6-only` 会导致 IPv4 全部 Connection refused，这是最常见的坑）
  - 本机没启用 IPv6 则不写 `[::]`
- 处理 `sshd_config.d/` 里的冲突指令，写高优先级 drop-in `00-ssh-hardening.conf`
- 有 `Match` 段时把配置块插到 `Match` 之前
- 处理 SELinux（`semanage port` / 端口标签）、ufw、firewalld
- 重启后单独校验 IPv4 是否真的在监听，再对新端口做一次真实登录验证

## 一键安装（在任意linux主机上）

```bash
curl -fsSL https://raw.githubusercontent.com/WHVUc5kE/ssh-harden/main/install.sh | sudo bash
```

安装器会：下载脚本 → `bash -n` 校验 → 打印 sha256 → 把 stdin 接回真实终端后执行
（避免 `curl | bash` 让脚本的交互问答读到 EOF）。

- 仓库为私有时的等价写法：`GITHUB_TOKEN=ghp_xxx curl -fsSL ... | sudo bash`
- 只下载不执行：加 `INSTALL_DRY_RUN=1`
- 安装器会打印下载到的 sha256，需要核对时可与仓库里的 `ssh_harden.sh` 对比
- 先看代码：`curl -fsSL .../main/ssh_harden.sh | less`

## 用法

```bash
sudo bash ssh_harden.sh
```

必须 root（脚本会检查并给出提权命令）。非 root 登录用户（如 sudo 用户）默认作为密钥目标用户，私钥生成在其 home 下并 `chown` 给该用户，方便 SFTP 直接下载。

只有 root 的机器上，第一步可以直接建号：给个用户名（默认 `ops`），脚本会建家目录、加 sudo 组、配免密 sudo、锁口令，然后把该账号设为后续目标用户。

## 执行流程（什么时候需要你操作）

1. 预检 → 收参数 → 备份 → 生成并安装密钥 → 写 sshd 配置 → 本机临时验证 → 放通防火墙（自动执行）
2. **暂停 1：保存私钥并用旧端口验证** —— 按屏幕给出的命令，在你自己电脑上用「旧端口 + 目标用户 + 私钥」登录一次；此时新端口还未生效
3. 锁定系统口令 / 配置 sudo 免密 → 打印汇总 → 重启 SSH（新端口生效）
4. **暂停 2：验证新端口** —— 在你自己的电脑新开终端，用「新端口 + 目标用户 + 私钥」登录；连不上先检查云安全组
5. 配置自动封禁（最后一步，直接回车用默认值即可）→ 清理服务器上的私钥副本

若新旧端口不同，两次验证暂停处都会用红色横幅标明「第 1 次用旧端口 / 第 2 次用新端口」，避免连错。

## 回滚

每次执行都会备份到 `/root/ssh-hardening-backup-<时间戳>/`，出问题直接：

```bash
sudo bash /root/ssh-hardening-backup-<时间戳>/restore.sh
```

回滚会恢复 `sshd_config`、`sshd_config.d`，恢复被锁定的账号口令哈希，删除 `sudoers.d` 免密文件，卸载 `ssh-ban` 并清空防火墙规则，最后重启对应单元。

## 非交互模式

```bash
sudo HD_NONINTERACTIVE=1 HD_PORT=22222 HD_BITS=4096 HD_PASSPHRASE='yourpass' bash ssh_harden.sh
```

用于批量/自动化执行，答题文件用 `mktemp` 生成并在退出时清理。

非交互模式下不做条件性追问，避免答题错位：弱口令直接沿用并告警；密钥登录验证失败自动回滚并退出；`HD_PORT` 非法或被占用时立即报错退出。

常用开关：

| 变量 | 作用 | 默认 |
| --- | --- | --- |
| `HD_NEW_USER` | 新建该名字的账号并使用它 | 空（不建号） |
| `HD_BAN` / `HD_BAN_WINDOW_MIN` / `HD_BAN_THRESHOLD` / `HD_BAN_TIME_MIN` | 是否装自动封禁及策略 | `y` / 5 / 5 / 60 |
| `HD_SUDO_NOPASSWD` / `HD_LOCK_PASSWORD` / `HD_LOCK_ROOT_PASSWORD` | 免密 sudo、锁账号口令、锁 root 口令 | `y` |
| `HD_CLOSE_ROOT_NO_SUDO` | 目标用户没有 sudo 权限时是否仍关 root 登录 | `n` |

## 回归测试

```bash
bash tests/run_tests.sh
```

从 `ssh_harden.sh` 提取真实代码段运行，防火墙 / 服务 / 账号操作全部用 stub 隔离，不改动本机系统。覆盖：非交互答题对齐、日志时间窗口过滤、空哈希恢复保护、`ssh-ban check` 白名单、卸载规则清理。

## 注意

- 重启前务必先把私钥下载到本地，密码登录关闭后没有私钥就进不去了
- 不要在服务器上执行 `sftp get` 到源文件同一路径，会先把文件截断成 0 字节
- 记得在云厂商安全组放通新端口
- 启用「密码彻底禁用」后，私钥至少存两份（U 盘 + 密码管理器），并确认自己进得去云控制台
