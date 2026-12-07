# 故障排查

[返回使用说明](../README.zh-CN.md#使用方法)

| 项目 | 内容 |
|---|---|
| 文档版本 | v1.4（2026-12-07） |
| 适用版本 | 按 vps-hardening v0.2.2 的实现编写；master 上需求 D108 的修改见下节开头 |
| 状态 | 操作指引；各项验证边界见对应小节，不替代发布验收 |

## sshd.include：主配置中的 Include 位于受管选项之后

> **按取值判定（需求 D108）。** master 上的预检已改为按取值判定，将随 `v0.2.2` 之后的版本发布。`Include` 之前的受管选项取值都与本工具片段相同时（例如下面这种配置），`sshd.include` 通过并列出这些行，不需要调整；只有取值不同（例如 `PasswordAuthentication yes`）或有 `Match` 时才不符合。本节的处理适用于 `v0.2.2` 及更早的版本，以及取值不同的情形。

### 现象与原因

在尚未执行加固的新 VPS 上，`vps-hardening preflight` 报告：

```text
[FAIL] sshd.include  /etc/ssh/sshd_config 中，Include /etc/ssh/sshd_config.d/*.conf 之前已经设置了受管选项或 Match，本工具的片段无法生效
```

一种已遇到的配置顺序如下，顶部注释为镜像配置中的原文：

```text
# cloud-init-hardening-top (sshd first-match-wins; keep at top)
PasswordAuthentication no
PermitRootLogin prohibit-password
PubkeyAuthentication yes
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
UseDNS no

# 其他注释……
Include /etc/ssh/sshd_config.d/*.conf
```

这些认证值本身不代表配置错误。问题是 OpenSSH 对这些选项采用先读取的值，主文件前面的值会先于本工具的 `00-vps-hardening.conf` 生效。首个触发项是 `PasswordAuthentication`，后面的 `PermitRootLogin`、`PubkeyAuthentication`、`KbdInteractiveAuthentication` 也分别违反本工具的顺序要求。只注释第一行不足以解决问题。[OpenSSH 配置规则（Debian 13）](https://manpages.debian.org/trixie/openssh-server/sshd_config.5.en.html)、[项目检查实现](../lib/vps-hardening/preflight.sh)、[受管选项定义](../lib/vps-hardening/common.sh)

处理目标是把现有 `Include` 移到这些选项之前，同时保持当前配置求值结果不变。移动后，目录中已有的其他片段也会先于主文件中的选项生效，所以必须比较调整前后的完整配置，不能只凭语法检查或文件名判断安全。

### 适用条件

以下自动命令仅用于本节这种顺序问题：

- 使用 `v0.2.2` 及更早的版本；或者 `Include` 之前有取值与本工具片段不同的受管选项，需求 D108 之后的版本只在这种情况下因顺序报告 `sshd.include` 不符合。
- 已安装 vps-hardening，尚未执行过 `apply`，且没有状态或待确认记录；即使以前已完整回滚，有状态记录时也需人工处理。
- `sshd.dropin-order`、`sshd.match` 已通过；配置中没有生效的 `Match` 块。该错误也可能由缺失 Include 或 Match 引起，这些情况不使用本命令。
- 主文件中恰好有一行标准写法 `Include /etc/ssh/sshd_config.d/*.conf`。命令允许行首空白和尾部注释；带引号、多路径或其他写法停止后人工检查，不代表 OpenSSH 不支持它们。
- 保留当前 root 密钥 SSH 会话，确认服务商控制台可用；执行期间不要同时编辑主文件或片段，也不要运行其他加固操作。

已经成功 `apply`、`confirm` 的主机无需再次调整；日常核对使用 `vps-hardening verify`。

### 可直接复制执行的命令

整段粘贴到 **VPS 的 root Bash 终端**，不要在本机 PowerShell 中执行。命令在独立 Bash 进程中运行，检查失败会退出该进程，不会主动退出当前 SSH shell。

操作顺序为：备份并核对副本 → 生成候选文件 → `sshd -t` 校验 → 比较完整的 `sshd -T` 输出 → 一致才替换主文件 → 再次校验并运行 `preflight`。它不会重载或重启 SSH，也不会执行 `apply`。

以下使用无额外参数的 `preflight`。若原先指定了 `--panel-port`、`--open` 或 `--confirm-timeout`，应在代码末尾的 `vps-hardening preflight` 行保留原参数，并在后续 `apply` 中使用相同参数。

```bash
bash <<'BASH'
set -Eeuo pipefail
umask 077
die() { printf '停止：%s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die '请在 root 终端执行。'
command -v vps-hardening >/dev/null || die '请先安装 vps-hardening。'
[[ ! -e /var/lib/vps-hardening/state && ! -e /var/lib/vps-hardening/pending ]] ||
  die '检测到加固状态记录；本命令仅用于尚未应用加固的新主机。'

cfg=/etc/ssh/sshd_config
[[ -f "$cfg" && ! -L "$cfg" ]] || die '主配置不是普通文件，或是符号链接，请人工检查。'
work=$(mktemp -d /root/sshd-order.XXXXXX)
printf '备份与检查结果保存在：%s\n' "$work"
cp -p -- "$cfg" "$work/original"
cmp -s -- "$cfg" "$work/original"
cp -p -- "$cfg" "$work/candidate"

awk '
  {
    line[NR] = $0
    if (tolower($1) == "include" &&
        $2 == "/etc/ssh/sshd_config.d/*.conf" &&
        (NF == 2 || $3 ~ /^#/)) {
      count++
      pos = NR
    }
  }
  END {
    if (count != 1) {
      print "停止：需要恰好一行标准 Include，未修改主配置。" > "/dev/stderr"
      exit 1
    }
    print line[pos]
    for (i = 1; i <= NR; i++)
      if (i != pos) print line[i]
  }
' "$work/original" > "$work/candidate"

/usr/sbin/sshd -t -f "$work/candidate"
/usr/sbin/sshd -T -f "$cfg" > "$work/before"
/usr/sbin/sshd -T -f "$work/candidate" > "$work/after"
diff -u "$work/before" "$work/after" ||
  die '配置求值存在差异或比较失败；正式文件未修改，请检查上方输出。'
cmp -s -- "$cfg" "$work/original" ||
  die '检查期间主配置被其他操作修改，已停止。'

restore_needed=0
finish() {
  rc=$?
  trap - EXIT
  if (( restore_needed )); then
    printf '检查未完成，正在恢复本次修改前的主配置。\n' >&2
    if cp -p -- "$work/original" "$cfg" &&
       cmp -s -- "$work/original" "$cfg" &&
       /usr/sbin/sshd -t; then
      printf '已恢复主配置；备份和检查结果仍保留。\n' >&2
    else
      printf '自动恢复未通过检查！请保留当前会话，使用上述备份处理。\n' >&2
    fi
  fi
  exit "$rc"
}
trap finish EXIT
restore_needed=1
cp -p -- "$work/candidate" "$cfg"
/usr/sbin/sshd -t
vps-hardening preflight
restore_needed=0
printf '\n完成：Include 顺序已调整，生效配置求值一致，preflight 通过。\n'
printf '未重载 SSH，未执行 apply。备份目录：%s\n' "$work"
BASH
```

### 如何判断结果

| 结果 | 主文件状态与下一步 |
|---|---|
| 输出完成提示，preflight 没有不符合项 | 主文件已替换，候选配置与修改前的完整求值结果一致；可以进入正常应用流程 |
| Include 缺失、重复或不是本命令识别的标准写法 | 不替换主文件，人工核对 Include 和 Match |
| 候选语法检查失败，或 before/after 出现差异 | 不替换主文件；查看错误或差异以及现有片段内容，不要跳过比较 |
| 替换后语法检查或 preflight 返回非零 | 退出处理尝试恢复原文件；以“已恢复主配置”提示为准，继续处理原始失败原因 |
| 提示自动恢复未通过检查 | 保留当前会话，使用控制台或备份人工处理，不要继续 apply |

`sshd -T` 输出是从磁盘配置重新求得的结果，不证明当前守护进程已加载该配置，也不能替代新 SSH 连接验收。本流程要求没有 Match 块；有 Match 时，仅比较不带连接参数的输出不足以证明所有来源的行为一致。[sshd 的测试参数说明](https://manpages.debian.org/trixie/openssh-server/sshd.8.en.html)

备份目录为每次独立创建的 `/root/sshd-order.XXXXXX`（末尾由系统随机生成，以实际输出为准），其中保存：

- `original`：修改前的主文件；
- `candidate`：调整后的候选文件；
- `before`、`after`：配置求值输出；早期失败时可能尚未生成。

若出现如 `passwordauthentication no` 变为 `yes` 的差异，说明已有片段改变了优先级。先检查 `/etc/ssh/sshd_config.d/` 的实际内容，再决定如何保留原认证策略，不应直接删除镜像配置或接受差异。

### 应用、确认与验证

预检通过后，在原会话中执行：

```bash
vps-hardening apply
```

保留原会话，另开一个终端，通过已核实的公网 SSH 入口，以 root 的密钥建立新连接。在确认时限内（默认 10 分钟）于**新会话**执行：

```bash
vps-hardening confirm
vps-hardening verify
```

`apply` 输出“等待确认”不等于已经确认。超过时限且不确定是否已经恢复时，先用 `vps-hardening status` 核对状态。详见 [README 使用方法](../README.zh-CN.md#使用方法)。

### 手工恢复本次调整

仅在**尚未执行 apply、未重载 SSH，且此后没有其他配置修改**时，才使用下面的文件恢复。将路径替换为本次命令实际输出的备份目录：

```bash
backup=/root/sshd-order.XXXXXX
test -f "$backup/original" &&
/usr/sbin/sshd -t -f "$backup/original" &&
cp -p -- "$backup/original" /etc/ssh/sshd_config &&
cmp -s -- "$backup/original" /etc/ssh/sshd_config &&
/usr/sbin/sshd -t
```

退出处理不能保证在断电、系统崩溃或进程被强制杀死时运行；这些情况需使用保留的备份人工检查。本命令的备份只涵盖主文件，不恢复片段或整个加固操作。执行 `apply` 后，按项目的确认或恢复流程处理；工具恢复到的是 apply 前的状态，通常已经包含此次调整后的 Include 顺序。

备份默认保留；确认不再用于恢复或排查后，由管理员决定清理。

### 已有验证与限制

#### 真实 VPS：手工调整与加固验证

2026-12-05，一台全新的 Debian 13 x86_64 VPS 使用 v0.2.2 时遇到上述配置顺序：

- 用户提供的日志显示：手工移动 Include 后，配置比较退出码为 0；`preflight` 为 25 项通过、0 项不符合，随后 `apply` 完成并进入待确认。
- 用户反馈已在另外的 SSH 窗口成功执行 `confirm`；随后提供的 `verify` 输出也确认状态为“已应用”，确认时间为 `2026-12-05T07:14:44Z`（新加坡时间 15:14:44）。
- `verify` 为 **43 项通过、0 项不符合、0 项警告、0 项跳过**，覆盖 SSH 入口及认证、UFW、Fail2ban、自动安全更新和当前适用的边界检查；当时尚未安装 3X-UI。该输出证明本次工具验证通过，不代表已完成后续安装、重启后复核或外部 IPv6 连通性验收。
- 上述真实主机证据来自手工候选文件流程，不是本节整段自动命令的真实执行记录。自动命令另有以下两层证据：本地替身测试，以及 GitHub Actions 中 Debian 13 虚拟机的真实 OpenSSH 和预检验证；后者仍不等于真实 VPS 上的完整加固或新配置登录验收。

该案例不证明这家服务商的所有镜像都会出现此问题，也不扩大工具支持的平台范围。

#### 本地隔离环境：自动命令控制流验证

2026-12-05，在 Windows 本机的 Git Bash 5.2.37 中验证了整段自动命令的控制流。被测输入为提交 [`4e55301`](https://github.com/alieismy/vps-hardening/commit/4e553018023885543989fd855398aea4cc1125b5) 中本文件的完整 `bash <<'BASH'` 代码块，提取文本的 SHA-256 为 `fba5ee18b9e25f1a3ef2dc07d5e553dda2ed4786a28388c0ee08de6550f3c485`。本次只补充证据，没有改变该代码块。

本机没有可用的 WSL、容器或 QEMU，因此使用独立临时目录和命令替身：将绝对文件路径映射到测试目录，以测试变量代替 root 身份检查，并用确定性替身提供 `sshd -t`、`sshd -T` 和 `vps-hardening preflight` 的结果。原命令的条件判断、执行顺序、退出处理和恢复逻辑保持不变；实际执行 Bash 子进程、`set -e`、`EXIT` trap、`awk`、`mktemp`、`cp`、`cmp` 和 `diff`。`cp` 的包装器记录写入事件后调用真实 `cp`。测试没有连接或修改真实 VPS。

**6 个正常或故障场景均符合断言：**

| 场景 | 退出码 | 测试主文件写入次数 | preflight 调用次数 | 已观察结果 |
|---|---:|---:|---:|---|
| 配置一致，预检成功 | 0 | 1 | 1 | 保留新配置，原始备份完整 |
| 配置求值不一致 | 1 | 0 | 0 | 输出差异并停止，主文件未被写入 |
| 替换后预检失败 | 1 | 2 | 1 | 预检读到新配置，随后原文件逐字节恢复 |
| 替换后预检返回内部错误 | 3 | 2 | 1 | 原文件恢复，保留失败退出码 3 |
| 候选语法检查失败（注入） | 42 | 0 | 0 | 不替换主文件 |
| 替换后语法检查失败（注入） | 43 | 2 | 0 | 恢复原文件，并调用校验检查恢复后的文件 |

写入 2 次表示一次替换、一次恢复。退出码 42、43 是测试替身选用的注入值，不是 OpenSSH 的错误码契约。断言核对了退出码、写入和调用轨迹、备份内容、最终文件字节及 SHA-256、恢复后的校验调用和提示；失败场景还检查没有错误地输出成功提示。

另有 **2 项反向对照均被检出**：仅在独立测试副本中绕过配置比较时，测试检出不一致配置仍被写入并继续执行预检；禁用恢复分支时，测试检出预检失败后仍残留候选配置。原文档命令未作这些修改。

**证据边界：**这轮验证证明的是经过环境适配的完整控制流在这些确定性场景中的行为。`sshd` 使用替身，因此没有验证真实 OpenSSH 配置解析、Include 优先级或主机密钥检查；`preflight` 使用替身，因此没有运行完整 Linux 主机预检。Git Bash 下的复制与内容比较也不能证明 Linux 权限、属主或其他文件元数据的恢复。服务加载、新 SSH 连接、断电、强制终止和并发修改均未在本轮验证。

本地替身测试脚本、逐项断言、原始输出、写入轨迹及文件副本保留在本地隔离测试材料中，未纳入仓库；本节公开的是结果摘要和被测命令标识。本地替身结果本身不证明 Linux 运行行为；后续原生 Debian 13 验证见下节，其范围不能追溯扩大为本节所有故障场景都已在 Linux 上验证。

#### GitHub Actions：Debian 13 与真实 OpenSSH 验证

2026-12-05，[Actions 运行 47501394059](https://github.com/alieismy/vps-hardening/actions/runs/47501394059) 在测试提交 [`4578280`](https://github.com/alieismy/vps-hardening/commit/4578280892c37ff5e11f55511b96000fa786ec8e) 上成功完成。复用仓库固定摘要校验的 Debian 13 官方镜像及 QEMU 框架，在 GitHub 托管 runner 上启动一次性 amd64 客体，使用 KVM、2 vCPU、2 GiB 内存。实际软件包为 openssh-server `1:10.0p1-7+deb13u4`、Bash `5.2.37-2+b10`、coreutils `9.7-3`、systemd `257.13-1~deb13u1`。

测试直接提取并执行本文件完整的 `bash <<'BASH'` 代码块，未改写路径、root 检查、条件或恢复逻辑。下载证据后已核对代码块逐字节一致，SHA-256 与上述本地测试相同。`sshd` 使用 Debian 软件包的真实二进制；`cp` 包装器只记录调用后执行 `/bin/cp`，`preflight` 包装器记录它读到的主配置后执行仓库真实入口，不伪造结果。失败由客体中的实际配置产生。

**3 个原生场景均通过：**

| 场景 | 实际配置与触发方式 | 退出码 | 主文件写入次数 | 已观察结果 |
|---|---|---:|---:|---|
| 配置求值不一致 | 主文件前置 `PasswordAuthentication no`，片段为 `yes`；移动 Include 后真实 `sshd -T` 输出变化 | 1 | 0 | 输出差异并停止，内容及修改时间不变，未调用 preflight |
| 替换后真实预检失败 | 配置求值一致，但客体 PAM session 栈移除 `pam_loginuid.so` | 1 | 2 | 唯一 FAIL 为 `sshd.loginuid`；预检读到新配置，随后原文件逐字节恢复 |
| 成功对照 | 配置求值一致，PAM 配置正常 | 0 | 1 | 真实预检通过，保留调整后的配置 |

恢复场景核对原文件的字节、SHA-256、权限 `0640`、属主与属组 `root:root`、修改时间，全部与修改前一致；恢复后的文件通过真实 `sshd -t` 校验。成功对照的预检为 **22 项通过、0 项不符合、0 项警告、1 项跳过**；跳过项是 `new-host.nft`，因为测试镜像未安装 `nft`，不能据此声称该镜像的 nf_tables 检查也通过。各场景的原始备份均已核对。

**复现与证据：**[专用 workflow](../.github/workflows/sshd-include.yml) 调用 [VM 入口](../tests/ssh_include_vm.py)，由 [客体测试](../tests/guest/ssh_include.py) 构造上述场景。在装有 QEMU、qemu-utils、cloud-image-utils 和 SSH 客户端的独立 Linux runner 上，从仓库根目录运行 `python3 tests/ssh_include_vm.py`；框架要求 `.tmp/vm` 尚不存在，避免覆盖已有测试材料。Actions 的 `sshd-include-debian13-evidence` 制品保留 14 天，包含被测提交、镜像摘要、环境版本、逐项断言、完整代码块、真实配置求值、命令输出、备份和复制轨迹；本次制品已另行下载保留。制品过期后，可用固定测试提交重跑，但软件包仓库内容可能变化，应重新记录实际版本。

**隔离与未验证边界：**全部 SSH 测试连接均指向 runner 的 `127.0.0.1`，经 QEMU 转发到临时客体；没有连接或修改真实 VPS，测试结束后关闭客体。此轮已提供整段自动命令在真实 Debian 13 环境下执行的证据，但只覆盖表中 3 个场景；本地替身测试中的其他错误注入和反向对照没有在本轮原生环境重复。未运行 `apply`、`confirm` 或 `verify`，未重载 sshd；结束后的新 root SSH 连接是在原测试配置恢复后建立的，只证明测试传输仍可用，不证明调整后配置的服务加载或登录验收。断电、强制终止、并发修改、ACL/扩展属性、其他发行版或架构均未验证，真实 VPS 上的整段自动命令执行仍无证据。

#### master 合并后：静态检查与全部 VM 测试的最终结果

2026-12-07 核对 [PR #65](https://github.com/alieismy/vps-hardening/pull/65) 合并后的 `master` 提交 [`09fb8d1`](https://github.com/alieismy/vps-hardening/commit/09fb8d1be0d07586f87e241f9f4199a386fd7c20)，确认以下两个工作流均已完成并成功：

| 检查 | 最终结果 | 证据 |
|---|---|---|
| 静态检查 | `success`；覆盖语法、换行、密钥模式、SSH 端点与状态兼容性、确认与恢复顺序及 ShellCheck | [运行 47506552375](https://github.com/alieismy/vps-hardening/actions/runs/47506552375) |
| 常规 VM 测试 | 第 2 次尝试后汇总为 **30 项成功、0 项失败**，没有等待中的作业 | [运行 47506552351](https://github.com/alieismy/vps-hardening/actions/runs/47506552351) |

**首次失败与排查：**VM 工作流首次运行有 29 项通过，`non22 hardened ubuntu2404 amd64` 失败于 `VT-51` 的 `listen-all` 场景。该场景故意把面板监听地址改为非回环地址；`verify` 正确报告唯一不符合项 `boundary.panel-listen` 并返回 1，这是测试预期。真正导致作业失败的是随后比较前后快照的断言：`/etc/fwupd/fwupd.conf` 权限从 `0644` 变为 `0640`，触发 `state changed between drift-before and drift-after`。[首次失败作业](https://github.com/alieismy/vps-hardening/actions/runs/47506552351/job/145632027194)

下载归档并比较完整快照后，确认唯一差异为上述文件权限，文件内容哈希、加固配置和规则未变化；客体启动日志同时显示 `fwupd-refresh.timer` 已启动。这些证据支持后台固件更新服务干扰快照比较的解释，但归档没有直接记录执行权限变更的进程，因此**根因尚未完全确认**，不能据此认定为已证实的 fwupd 缺陷，也不能认定为 `vps-hardening verify` 修改了该文件。

随后仅重跑这一个失败作业，使用同一提交，未修改代码、未放宽快照断言。重跑于 **2026-12-05 20:09:45（新加坡时间，UTC 为 12:09:45）**完成，实际非 22 端口 SSH 测试及证据上传步骤均成功。[单项重跑作业](https://github.com/alieismy/vps-hardening/actions/runs/47506552351/job/145662979016) 最终 30 项成功由首次通过的 29 项与这次重跑通过的 1 项组成，不表示 30 项都执行了第二遍。本次排查没有修改产品代码或测试断言。

**证据边界：**这些结果证明上述合并提交的静态检查及常规 VM 测试最终通过；一次重跑通过不证明偶发快照干扰已被消除。常规 VM 测试与上一节的自动命令专项测试是不同的验证范围，不能用本节结果扩大整段自动命令的已验证场景，也不替代真实 VPS 验收。全部操作限于仓库、GitHub Actions 及隔离客体，没有连接或修改真实 VPS；前述自动命令的未验证边界继续保留。
