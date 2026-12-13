# ZXEN G100P-N3T2（天翼宽带政企网关）完整折腾实战：固化 Root Telnet + 恢复原生 Web 端口转发 + 开机自动挂载

> [!IMPORTANT]
> **安全与免责声明**
> 1. 本项目所有方案均遵循**不刷机、不修改只读根分区（`/dev/root`）**原则，且附带一键无痕还原命令。操作前请务必从光猫 Web 后台导出并妥善保管原始 `config.bin` 备份。
> 2. 仓库仅包含自行编写的开源脚本与教程，**不包含**第三方闭源工具（请前往恩山无线论坛原帖获取），也不包含任何个人光猫配置文件、密钥或密码。

---

## 仓库目录结构

```text
.
├── README.md                      # 本实战教程
├── requirements.txt               # Python 依赖（pycryptodome）
├── scripts/
│   ├── patch_root_telnet.py       # config.bin 离线解密 / 修改 TelnetCfg / 重加密与校验工具
│   └── mount_fwpm_web.sh          # 光猫开机自动挂载通用版 FWPM Web 页面的 LXC Hook 脚本
├── tools/
│   └── ZTE_FWPM_Manager.py        # 桌面端 Tkinter 版 ZTE FWPM 端口转发管理器（已修正 0/1/2 协议号）
├── .gitignore
└── LICENSE
```

---

## 一、设备环境与最终成果

| 项目 | 信息 |
| :--- | :--- |
| 设备型号 | `ZXEN G100P-N3T2`（天翼宽带政企网关，界面显示 `G100P-N3T2-XE`） |
| 固件版本 | `V2.0.0P6N15`（BusyBox `v1.17.2`，编译时间 `2025-06-06`） |
| 根文件系统 | `/dev/root` 为只读 `jffs2 (ro)`；`/userconfig`、`/opt/upt/apps` 为可读写分区 |
| 示例网关地址 | `192.168.1.1`（按你光猫实际管理 IP 替换） |

### 解决的 4 个核心痛点
1. 常规工具或临时 Telnet 执行 `sendcmd 1 DB set/save` 修改 `TelnetCfg` 重启后回滚；
2. 导出 `config.bin` 用 `zxcfg v1.2` 解包报 `Cipher len error!`；
3. 固化后重启发现默认 `root / 12345` 与软件新算的临时密码均无法登录（`SepMode=0` 与 `InitSecLvl=0` 陷阱）；
4. 政企版 Web 后台「网络配置 → 高级选项 → NAT」强制要求填写固定外部 IP 范围（输入 `0.0.0.0` 报错），动态 PPPoE 宽带无法直接配置端口转发。

### 整体攻破路线图

```mermaid
flowchart TD
    A["1. 获取临时 Telnet<br/>(ZTE Telnet 小助手 / ZTElnet26)"] --> B["2. 导出原始 config.bin<br/>与 /tagparam/paramtag"]
    B --> C["3. patch_root_telnet.py 解密<br/>AES-CBC + zlib 分块"]
    C --> D["4. 修改 TelnetCfg 关键项<br/>Lan_Enable=1 / InitSecLvl=3<br/>同步修改 TS_* 与 TSLan_*"]
    D --> E["5. 重压缩、重加密并回解校验 CRC<br/>Web 后台导回重启"]
    E --> F["6. 获得永久 root Telnet<br/>uid=0(root)"]
    F --> G["7. 排查 /home/httpd/<br/>发现固件自带 app_virtual_conf_t.gch"]
    G --> H["8. mount -o bind 借壳挂载<br/>替换 NAT 菜单的政企版页面"]
    H --> I["9. 配置 ManagementPlugin 的<br/>lxc.hook.pre-start 实现开机自启"]
```

---

## 二、第一阶段：获取临时 Telnet 与导出关键材料

### 1. 第三方临时使能工具参考（请从原帖获取）
- 图形版：`ZTE Telnet 小助手 V3.1.5.a`（恩山无线论坛 `thread-8476080-1-1.html`，作者 `HavingFun`）
- 命令行版：`ZTElnet26`（适配 2025 年 9 月后新算法，恩山无线论坛 `thread-8491760-1-1.html`，作者 `HavingFun`）

命令行版调用示例：
```powershell
.\ZTElnet26-windows-amd64.exe -i 192.168.1.1 -p 80 -u telecomadmin -pw '<你的超级管理员密码>' -m <电脑直连网卡MAC>
```

> [!TIP]
> 电脑需**网线直连光猫**，`-m` 填写当前直连网卡的 MAC；部分电信光猫 Web 端口为 `8080`。固化完成后若再使用图形版小助手，务必勾选右上角 **「配置模式」**，不要再点「使能」。

### 2. 导出原版配置与密钥材料
1. 用 `telecomadmin` 登录光猫 Web 后台，在「设备管理 / 系统管理 → 配置文件备份」中导出 `config.bin`，先单独留一份原始备份 `config_backup_orig.bin`。
2. 登录后从光猫读取 `/tagparam/paramtag`，提取其中用于派生的 32 字节密钥材料（ASCII 字符串）。

---

## 三、第二阶段：破解 `config.bin` 并固化完整 `root` Telnet

### 1. `config.bin` 结构与 `zxcfg` 报错原因
`ZXEN G100P-N3T2` 导出的 `config.bin`（XML 版本 4）结构如下：
- **偏移 `0` ~ `127`（128 字节）**：文件总头，偏移 `72` 处为小端 `<I` 载荷总长度；
- **偏移 `128` ~ `214`（87 字节）**：设备型号头（`ZXEN G100P-N3T2`）与加密头；
- **偏移 `215` 起**：外层 **AES-256-CBC** 分块加密流，每块明文上限 `0x10000`（64 KB），块头为 **12 字节大端 `>III`**（`plain_len, cipher_len, have_next_blk`），每块独立 PKCS#7 填充加密：
  - `key = SHA256(MD5(k0 + b'\x00').hexdigest()[:31])`
  - `iv  = SHA256(b'667b02a85c61c786def4521b060265e8'[:31])[:16]`
- **解密后的内层流**：60 字节流头（魔数 `0x01020304`，分块大小 `0x10000`，含压缩数据 CRC32 与头 CRC32）+ 若干 **12 字节大端头 `>III`** + `zlib` 压缩块。

### 2. 两个最容易踩的坑（已彻底定位）

> [!WARNING]
> **坑 1：只改 `Lan_Enable=1` 登录后是受限 Shell（`Access Denied`）**
> 原配置中 `InitSecLvl="0"`、`Max_Con_Num="1"`、`ExitTime="5"`。必须将 **`InitSecLvl` 改为 `3`** 才能拿到完整的 BusyBox `uid=0(root)` Shell，并建议将 `Max_Con_Num` 与 `ExitTime` 改为 `999`。

> [!WARNING]
> **坑 2：`SepMode=0` 时，光猫校验的是 `TS_UName / TS_UPwd` 而不是 `TSLan_*`！**
> 原始 `TelnetCfg` 中 `<DM name="SepMode" val="0"/>` 表示不分离 WAN/LAN 侧账号，此时 `telnetd` 实际读取的是 `TS_UName / TS_UPwd`。如果只修改了 `TSLan_UName / TSLan_UPwd` 为 `root / 12345`，就会导致：
> - 因为 `Lan_Enable=1` 已常驻监听 23 端口，软件重新算出的临时随机密码不再覆盖；
> - 用 `root / 12345` 登录报 `Access denied`；
> - 实际生效的仍是原 `TS_UName / TS_UPwd`。
> 本仓库提供的 [`scripts/patch_root_telnet.py`](scripts/patch_root_telnet.py) 会**同步修改 `TS_*` 与 `TSLan_*`**，彻底规避此坑。

### 3. 使用脚本生成固化配置

```bash
pip install -r requirements.txt

# 仅解密查看现有 TelnetCfg
python scripts/patch_root_telnet.py \
  -i config.bin \
  -k "<你的32字节paramtag密钥材料>" \
  --decrypt-only

# 生成固化 root Telnet 的配置（自动完成回解与 CRC 校验）
python scripts/patch_root_telnet.py \
  -i config.bin \
  -o config_root_telnet.bin \
  -k "<你的32字节paramtag密钥材料>" \
  --user root \
  --password "<你自定义的强密码>"
```

在光猫 Web 后台通过「配置恢复」导入 `config_root_telnet.bin` 并等待重启，随后用 Telnet 登录验证：
```sh
id
# uid=0(root) gid=0(root)

sendcmd 1 DB p TelnetCfg
```

---

## 四、第三阶段：在光猫 Web 后台启用原生通用版端口转发（`FWPM`）

### 1. 原理
政企版「网络配置 → 高级选项 → NAT」调用的是 `/home/httpd/app_virtual_conf_t_zq.gch`（强制校验非全 0 固定外部 IP 范围）。但固件内依然保留了完整的通用版虚拟主机页面：
- `/home/httpd/app_virtual_conf_t.gch`
- `/home/httpd/app_virtual_conf_js.gch`
- `/home/httpd/fw_pm_gch.gch`（直接操作标准 `FWPM` 表，协议 `0=TCP`、`1=UDP`、`2=TCP AND UDP`）

由于 `httpd` 在启动时缓存 `/home/httpd/dmenu.conf`，但每次访问页面都会动态读取 `.gch` 文件，因此可以直接用 `mount -o bind` 将通用版挂载到已放行的 `NAT` 页面路径上（不写闪存、无需重启 `httpd`）：

```sh
mount -o bind /home/httpd/app_virtual_conf_t.gch /home/httpd/app_virtual_conf_t_zq.gch
```

回到浏览器重新点击 **「网络配置 → 高级选项 → NAT」**，勾选表格最下方空白行右侧的复选框 `☐` 解锁输入框，即可直接配置动态宽带端口转发并保存持久化。

---

## 五、第四阶段：基于 LXC Pre-Start Hook 实现开机自动挂载（零刷机）

排查启动链后确认：
- `/dev/root` 为只读 `jffs2 (ro)`，坚决不改只读系统分区；
- `/userconfig/setMac.sh` 每次开机都会被 `/etc/init.d/rcS` 覆盖；
- `/etc/lxc_container/lxcctrl.sh` 开机以 `root` 启动 `/opt/upt/apps/DOCKER_INFO/ManagementPlugin` 且**不会覆盖其 `config`**，利用 LXC 原生的 `lxc.hook.pre-start` 即可在宿主机 `root` 命名空间安全执行自动挂载。

### 1. 部署步骤（在光猫 `/ #` 执行）

```sh
# 1) 创建防重复挂载脚本（也可直接从本仓库 scripts/mount_fwpm_web.sh 复制）
cat << 'EOF' > /userconfig/mount_fwpm_web.sh
#!/bin/sh
PATH=/sbin:/usr/sbin:/bin:/usr/bin
SRC=/home/httpd/app_virtual_conf_t.gch
DST=/home/httpd/app_virtual_conf_t_zq.gch
if [ -f "$SRC" ] && [ -f "$DST" ]; then
    grep -q "app_virtual_conf_t_zq.gch" /proc/mounts || mount -o bind "$SRC" "$DST" 2>/dev/null
fi
exit 0
EOF
chmod 755 /userconfig/mount_fwpm_web.sh

# 2) 本地自测
umount /home/httpd/app_virtual_conf_t_zq.gch 2>/dev/null
/userconfig/mount_fwpm_web.sh && grep "app_virtual_conf_t_zq.gch" /proc/mounts

# 3) 备份并追加 LXC Hook，落盘重启
CFG=/opt/upt/apps/DOCKER_INFO/ManagementPlugin/config
[ -f "${CFG}.bak" ] || cp -p "$CFG" "${CFG}.bak"
grep -q "mount_fwpm_web.sh" "$CFG" || echo "lxc.hook.pre-start = /userconfig/mount_fwpm_web.sh" >> "$CFG"
sync
reboot
```

重启约 1 分钟后验证：
```sh
grep "app_virtual_conf_t_zq.gch" /proc/mounts
ps | grep ManagementPlugin
```

### 2. 一键无痕还原
```sh
cp -f /opt/upt/apps/DOCKER_INFO/ManagementPlugin/config.bak /opt/upt/apps/DOCKER_INFO/ManagementPlugin/config
rm -f /userconfig/mount_fwpm_web.sh
umount /home/httpd/app_virtual_conf_t_zq.gch 2>/dev/null
sync
```

---

## 六、桌面端 `FWPM` 端口转发管理器（可选工具）

仓库中的 [`tools/ZTE_FWPM_Manager.py`](tools/ZTE_FWPM_Manager.py) 是一个基于 Python 标准库 `tkinter` 的跨平台桌面端端口转发管理器（无需第三方依赖）：
- 修复了 Python 3 后台线程异常回调闭包吞错问题；
- 支持 RFC 854 Telnet IAC 协商、断线/改密自动重连与 `Access Denied` 检测；
- 协议号严格对齐光猫原厂定义：`0=TCP`、`1=UDP`、`2=TCP AND UDP`。

运行方式：
```bash
python tools/ZTE_FWPM_Manager.py
```

---

## 七、安全检查清单
- [x] `TelnetCfg` 中 `Wan_Enable="0"`，绝不对公网开放 23 端口；
- [x] 已永久留存原始 `config.bin` 与 `ManagementPlugin/config.bak`；
- [x] 全程零改写只读根分区；
- [x] 分享日志或截图前已彻底移除密钥、超管密码、宽带密码及 MAC 信息。
