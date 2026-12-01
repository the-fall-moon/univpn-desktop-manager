# UniVPN Desktop Manager

Windows 多实例 UniVPN 桌面管理器。每个连接使用独立的 Docker Compose 项目、WireGuard 密钥和目标路由。主窗口展示连接状态、VPN 网关、目标 IP 或 CIDR、SSH 探针及本机隧道地址。

## 安装

在 Windows x64 上准备带 Tcl/Tk 的 Python 3.13 或更新版本，以及使用 WSL 2 Linux 容器后端的 Docker Desktop。终端应能运行 `docker info` 和 `docker compose version`。首次创建实例时，启动器会核验 Windows WireGuard，并在需要时请求管理员授权安装。

```powershell
git clone https://github.com/the-fall-moon/univpn-desktop-manager.git
cd univpn-desktop-manager
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\setup.ps1 -DesktopShortcuts
.\start-manager.cmd
```

安装器会在仓库内创建 `.venv`；省略 `-DesktopShortcuts` 即可跳过创建桌面快捷方式。使用指定 Python 时，可向安装器传入 `-Python "C:\path\to\python.exe"`。请将克隆目录保存在固定位置，桌面快捷方式和已安装的 WireGuard 服务会引用此目录。

## 建立第一个连接

1. 在主窗口点击 **新建连接**，填写实例名、网关地址及端口、允许访问的目标 IP 或 CIDR，以及范围内一台真实 SSH 服务的 IP 和端口。单个主机默认使用其 22 端口。
2. 仅在独立核对网关证书后填写可选的 SHA-256 指纹。留空时使用正常证书校验。
3. 选中实例并点击 **连接**。按终端提示输入 VPN 账号、密码及短信验证码，并确认首次创建专属网卡的授权请求。
4. 需要记住账号密码时，在 **登录设置** 中保存。管理器使用当前 Windows 用户的凭据管理器，并把凭据绑定到实例、网关和证书设置。下次连接会尝试使用已存凭据，网关要求短信认证时仍需在终端输入当次验证码。

## 日常使用

| 操作 | 行为 |
| --- | --- |
| 编辑 | 修改网关、目标、SSH 探针或证书指纹。确认后释放该实例的连接，保留密钥，重新连接后使用新配置。 |
| 停止 | 停止选中实例的容器。专属网卡和路由保留，目标流量可能仍指向该入口。 |
| 重新连接 | 对已失败且要求重启的认证，确认后重启该实例并发起一次新尝试。 |
| 删除 | 释放专属网卡及 Compose 项目，将配置和密钥移至本地 `archived-profiles/`，清除该实例保存的登录凭据。 |
| 重启后连接 | 在管理器中按需连接，或用 **UniVPN - Connect Labs** 快捷方式依次连接名为 `lab1`、`lab2` 的已有实例。 |

若看到 `native_authentication_failed`，表示厂商引擎在认证完成前结束了尝试。该状态本身无法判定密码是否错误。只有网关返回待短信验证状态后，终端才会要求输入验证码。

## 源码与本地数据

| 文件 | 用途 |
| --- | --- |
| `vpn-manager.pyw` | Tkinter 界面、连接管理和登录设置 |
| `vpn_backend.py` | 实例生命周期、Docker 状态及 Windows 路由 |
| `vpn_credentials.py`、`vpn_login_bridge.py` | Windows 凭据读写及向本机容器交接登录请求 |
| `full/univpn/` | Full 版 Windows 配置生成、WireGuard 配置和互动登录 |
| `connect-labs.ps1` | 顺序连接两个预设名称的实例 |

每个新克隆从空实例列表开始。运行时的 `full/univpn/private/` 和 `archived-profiles/` 包含专属密钥，已列入 Git 忽略规则。请妥善保管其备份。同一台电脑的多个检出共享 Docker 项目名及 Windows 服务名，在不同检出中创建实例时应使用不同名称。

## 上游与许可证

Windows 启动器源于 JavaZeroo 的 UniVPN Docker Gateway，配套运行镜像为 `javazero/univpn-docker-gateway:0.4.0-full`。本仓库于 2026-12-01 整理，增加桌面管理器，并修改了上游启动器的日志压缩设置、可选凭据登录及认证错误提示。厂商运行组件由上游流程获取，适用其各自许可。[上游项目](https://github.com/JavaZeroo/univpn-docker-gateway) · [GPL v3 许可证](LICENSE)
