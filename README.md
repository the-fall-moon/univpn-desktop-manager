# UniVPN Desktop 2

在 Windows 上管理多个 UniVPN 连接。每条连接使用独立网卡和目标路由，浏览器、SSH 等应用可直接使用目标 IP。主界面显示登录状态、转发状态、网关和目标网段。

**[下载 Windows x64 安装包](https://github.com/the-fall-moon/univpn-desktop-manager/releases/download/v2.0.0-preview.5/UniVPN-Desktop-2.0.0-preview.5-x64-Setup.exe)** · [校验文件](https://github.com/the-fall-moon/univpn-desktop-manager/releases/download/v2.0.0-preview.5/UniVPN-Desktop-2.0.0-preview.5-x64-Setup.exe.sha256) · [发行说明](https://github.com/the-fall-moon/univpn-desktop-manager/releases/tag/v2.0.0-preview.5) · [安装和使用说明](windows/README.md)

适用于 Windows 10 / 11 x64，安装包自带桌面运行时、原生网络引擎和 Wintun。无需另装 Docker、WSL、Python、WireGuard 或官方 UniVPN 客户端。启动管理器时需要管理员授权。安装程序和自研程序未进行商业代码签名，Wintun DLL 使用官方签名版本。

## 使用

1. 安装后打开桌面上的 **UniVPN Desktop 2**。普通入口不会自动登录。
2. 点击「新建连接」，填写网关和目标 IPv4 地址或网段。使用系统信任链或经独立核实的证书指纹。「检查网关」可在登录前检查证书和协议。
3. 点击「连接」。未保存账号密码时会弹出「VPN 登录」，已保存时会跳过这一步。网关要求短信验证时才会弹出「短信验证」。临时输入的账号密码不会自动保存，验证码仅用于本次认证。要记住账号密码，请使用「登录设置」。
4. 认证和隧道启动成功后即可判定已登录。Windows 路由就绪后显示已连接，不要求特定业务主机在线。手动停止或失败后不会自动重拨。

「自动绕过系统代理」按在线连接合并和撤回目标例外，保留原有条目。切换开关立即同步，平时每 60 秒同步一次。最小化到托盘后可单击图标还原，或右键选择「打开管理器」。退出管理器会保留隧道，下一次打开时恢复代理同步。

## 版本与迁移

- **v2.0.0-preview.5** 本次更新沿用原版下载地址和文件名。请重新下载并比对最新校验值，安装后退出旧管理器并保留连接，再从桌面打开新版。
- 安装时只在桌面创建「UniVPN Desktop 2」快捷方式。新建和编辑连接、登录设置、账号密码及短信验证窗口均在当前管理器上方居中打开。连接失败会单独弹窗显示原因。
- [网关证书核对窗口](windows/README.md#新电脑提示证书签发机构不受信任)新增「采用此指纹」。通过可信渠道核对完整 SHA-256 后可直接确认，也可粘贴指纹比对。两种方式都要复检成功才会保存。
- v1 与 Legacy 的短信登录均已在特定网关验证。已在 Windows 11 x64 上验证两条隧道同时在线、目标路由分流和独立代理例外。不同固件及终端合规策略仍需分别验证。
- **[Docker 兼容版分支](https://github.com/the-fall-moon/univpn-desktop-manager/tree/dev/docker-backup)** 保留原有 Docker Gateway 与 WireGuard 部署。使用 `git clone --branch dev/docker-backup --single-branch https://github.com/the-fall-moon/univpn-desktop-manager.git` 获取该版本。请勿同时启用新旧版中目标冲突的连接。
- 原生管理器中按 **Ctrl+I** 可从原安装根目录或 `full\univpn\private` 导入配置。导入不会覆盖同名实例、复制 WireGuard 私钥或启动连接。请妥善保管旧版的配置与密钥。

## 从源码构建

本仓库的 `main` 分支只保留原生 Windows 版本和旧配置导入功能。要核对已发布安装包的构建源码，请查看对应的 [v2.0.0-preview.5 标签](https://github.com/the-fall-moon/univpn-desktop-manager/tree/v2.0.0-preview.5)。

使用 Windows x64、PowerShell 7、CPython 3.12 或更新版本（含 Tk）、Go 1.26 或更新版本和 NSIS 3.13。在仓库根目录运行以下命令。

```powershell
python -m venv .venv-win
.\.venv-win\Scripts\python.exe -m pip install -r .\windows\requirements-build.txt
pwsh -NoProfile -File .\windows\build.ps1 -Python .\.venv-win\Scripts\python.exe
```

构建脚本验证 Wintun 的摘要和发布者，运行 Python、Go 测试及打包自检，在 `dist/` 生成安装程序与 SHA-256 清单。可用 `-MakeNSIS` 指定编译器路径，`-WintunZip` 指向官方 0.14.1 压缩包。

真实网卡测试需在管理员终端进入 `windows/engine`，运行 `go test -c -o UniVPN-Adapter-Test.exe .`，将已验证的官方 x64 `wintun.dll` 放在测试程序旁。设置 `$env:UVPN_TEST_WINTUN='1'` 后运行 `.\UniVPN-Adapter-Test.exe '-test.run=^TestTwoLocalAdapters$' '-test.v'`。该测试只使用两条临时文档地址路由，退出时释放网卡。

## 来源与许可

本项目为独立实现，未经厂商背书。原桌面管理器基于 [UniVPN Docker Gateway](https://github.com/JavaZeroo/univpn-docker-gateway) 发展。自研代码采用 [GPL v3](LICENSE)。原生引擎和第三方组件的来源见[使用说明](windows/README.md#来源)及[第三方许可](windows/licenses/)。安装包也包含运行时和驱动许可。
