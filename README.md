# ssh_harden.sh

一键 SSH 安全加固脚本（Linux / systemd），已在 Ubuntu 26.10 实体机上端到端验证。

## 功能

1. 修改 SSH 端口（交互输入，回车则自动挑一个未被占用、不在 /etc/services、未在保留列表的合法端口）
2. 改为仅公钥登录（`PubkeyAuthentication yes` + `AuthenticationMethods publickey`）
3. 禁用密码登录（同时关闭 `KbdInteractiveAuthentication`）
4. 每一步执行明细在屏幕打印（步骤号 + 命令 + 结果）
5. 密钥强度交互（默认 2048），私钥口令交互（回车则随机生成 28 位）
6. 生成后立刻用该密钥做真实登录验证，不通过自动回滚
7. 密钥交付三种方式：屏幕明文、base64 副本、SFTP / scp 下载（会打印文件路径）
8. 结束时打印端口、口令、指纹、回滚脚本路径，确认后重启 **SSH 服务**（不是重启整机，当前会话不会断开）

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
- 先看代码：`curl -fsSL .../main/ssh_harden.sh | less`


## 用法

```bash
sudo bash ssh_harden.sh
```

必须 root（脚本会检查并给出提权命令）。非 root 登录用户（如 sudo 用户）默认作为密钥目标用户，私钥生成在其 home 下并 `chown` 给该用户，方便 SFTP 直接下载。

## 回滚

每次执行都会备份到 `/root/ssh-hardening-backup-<时间戳>/`，出问题直接：

```bash
sudo bash /root/ssh-hardening-backup-<时间戳>/restore.sh
```

回滚会恢复 `sshd_config`、`sshd_config.d`，删除 socket 覆盖并重启对应单元。

## 非交互模式

```bash
sudo HD_NONINTERACTIVE=1 HD_PORT=22222 HD_BITS=4096 HD_PASSPHRASE='yourpass' bash ssh_harden.sh
```

用于批量/自动化执行，答题文件用 `mktemp` 生成并在退出时清理。

## 注意

- 重启前务必先把私钥下载到本地，密码登录关闭后没有私钥就进不去了
- 不要在服务器上执行 `sftp get` 到源文件同一路径，会先把文件截断成 0 字节
- 记得在云厂商安全组放通新端口
