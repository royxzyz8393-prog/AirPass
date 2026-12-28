# AirPass

极速、极简的 Windows 原生多协议 Wi-Fi 与门户认证助手（Rust + Tauri v2），体积仅 ~6 MB（绿色压缩包 ~2.5 MB）。

| 浅色模式 | 深色模式 |
| :---: | :---: |
| ![AirPass Light](docs/airpass-light.png) | ![AirPass Dark](docs/airpass-dark.png) |

## 核心特性

- **自适应界面与原生质感**：
  - **小窗极简 / 宽屏双栏**：默认小窗保持精巧单栏；最大化或宽屏（≥ `1000px`）自动切为双栏工作台——网络页左侧常驻当前网络、IPv4/网关一键复制、安全类型、网卡、守护状态、最近动态与贴底排障工具卡（导出诊断 / 查看日志 / 系统 Wi-Fi），右侧全高展示附近网络列表；设置页自动排布为左右等高双卡与跨两列「高级」卡片。
  - **原生窗口材质与外观浮层**：侧边栏底部收束为单行外观浮层，支持 **自动 / 浅色 / 深色** 外观、**纯色 / Windows 11 Mica 柔和磨砂 / Acrylic 液态毛玻璃** 三种原生材质（基于 Tauri v2 内置 `set_effects`），以及 **macOS 左上角三点 / Windows 右上角线框按钮** 风格切换。
  - **细腻交互反馈**：macOS 原生风 Wi-Fi 列表（`已连接` / `已知网络` / `其他网络` 分组，静止态仅留锁图标与信号 `%`，悬停或聚焦显现操作与 `•••` 菜单，忽略网络配备就近 Popconfirm）、滑块 Morph 分段控件、300ms/500ms 防闪烁骨架屏与锁宽 Spinner，以及柔和 `:focus-visible` 键盘焦点环。
- **系统托盘**：点击主窗口的 × 或按 Alt+F4、Ctrl+Q 可将窗口隐藏到托盘。左键点击托盘图标可显示或隐藏窗口，悬停可查看当前网络名称。右键菜单可显示窗口或断开 Wi-Fi。要退出桌面程序，请右键点击托盘图标，选择「退出 AirPass」。
- **原生 Win32 Wi-Fi 管理**
  - 通过 `WlanRegisterNotification` 监听无线事件。窗口可见时每 60 秒刷新状态，概览页每 30 秒主动扫描。扫描到的中文 SSID 按原始字节写入 Windows 配置。
  - 支持 WPA / WPA2 / WPA3、隐藏网络、断开、忽略和按网络设置自动连接。新密钥先通过 `WlanConnect` 临时配置尝试连接，确认关联后由 Windows 加密保存。不会因连接超时删除已有配置，也不会自动覆盖同名配置。
  - Win32 `GetAdaptersInfo` 毫秒级获取当前 IPv4 地址与默认网关（点击顶部主卡片展开并一键复制 IP）。
- **多协议 Captive Portal 静默认证和诊断**。按 SSID 缓存已成功使用的协议。遇到验证码、滑块或未适配门户时，可手动在浏览器或内置窗口打开认证页。诊断导出记录探测结果、跳转链和表单结构，不包含网页源码。分享前请预览并检查网址和其他个人信息。
  - **深澜 Srun 3K / 4K**（`get_challenge` + `xencode` + 自定义 Base64 + HMAC-MD5 + SHA-1）
  - **锐捷 Ruijie ePortal**（支持 `pageInfo` 动态 RSA 加密）
  - **Dr.COM / 哆点**（支持双层 AES 与明文策略集）
  - **华为 Agile Controller / iMaster NCE Portal**
  - **华三 H3C iNode / IMC Portal**
  - **爱快 iKuai WebAuth**
  - **公共 Wi-Fi 免密放行**（酒店 / 机场 / 咖啡厅同意条款页，严格同源校验且绝不提交用户密码）
  - **通用 HTML 表单与自定义接口**
- **安全与隐私加固**：
  - 按 Wi-Fi 名称（SSID）选取门户账号。连接失败、SSID 为空或切换到未配置的网络时，不使用其他档案的账号。
  - 密码通过 Windows DPAPI（`CRYPTPROTECT_UI_FORBIDDEN`）绑定本机用户加密存储，明文输入与 DPAPI 输出缓冲统一使用 `zeroize` / `Zeroizing` 安全清零。
  - 默认强制 TLS 证书校验（仅支持显式白名单 `tls_insecure_hosts`），Tauri WebView 采用无 `unsafe-inline` 严格 CSP。
- **零打扰体验**：默认手动连接、不开机自启；开启后台守护时采用事件驱动休眠，连接其它网络自动静默待机、不抢网、不死循环重试。

## 快速使用（Windows 10 / 11）

1. 从 [Releases](../../releases) 选择安装版 `AirPass-*-setup.exe` 或便携版 `AirPass-*-win64.zip`，下载同一版本的 `SHA256SUMS.txt`，用 PowerShell 的 `Get-FileHash 文件名` 核对 SHA-256。
2. 运行安装程序，或将 ZIP 解压后双击 `AirPass.exe`。从旧版 ZIP 迁移时，请先关闭旧版的开机启动和自动连接，从托盘退出。如果旧守护仍驻留，请注销并重新登录 Windows，然后安装并按需开启这两项。
3. 在设置中为各 Wi-Fi 分别保存账号。第一个保存的网络默认为后台目标，新增档案不会切换目标。可在「后台目标网络」中切换，后台一次只管理一个网络。
4. 如果读取配置失败，请先保留数据目录中的 `config.json` 和 `config.json.bak`。确认备份有效后，可退出应用与后台守护，用备份恢复主配置。

## 软件更新与回退

联网后默认每天检查一次 GitHub 正式版，可在「软件更新」关闭或手动检查。便携版会提示前往下载。安装版需要确认后才会更新并重启，下载或签名验证失败会取消操作。

安装版会在升级前下载并验证当前版本的安装包。升级后，在「软件更新」中选择「回退」即可离线恢复上一个版本。只替换程序，保留当前网络配置。首次手动安装没有回退包。

如果新版无法打开，默认回退包位于 `%LOCALAPPDATA%\CampusNet\updates\<新版版本号>\previous-setup.exe`。手动运行前请与上一版发布页的 SHA-256 核对。若文件缺失或不匹配，请从该发布页重新下载安装包。

## 从源码构建

需要 Windows 10/11、Rust 和 Microsoft Edge WebView2 运行时。建议使用与 CI 一致的 MSVC 工具链。部分 WinLibs GNU 工具链会注入额外的默认清单，引起 `.rsrc merge failure` 链接警告。

```bat
scripts\build.bat
```

或使用 Cargo：

```bash
cd src-tauri
cargo test --locked
cargo build --release --locked
python ../scripts/probe_checks.py target/release/airpass.exe
```

最后一行用 Python 3 标准库和本地 HTTP 服务验证 8 个联网场景，无需校园账号。普通 Cargo 构建为便携版。

## 发布签名安装包

首次发布前，按 [Tauri 更新器文档](https://v2.tauri.app/plugin/updater/) 在仓库外生成签名密钥并安全备份。将公钥内容保存为 GitHub Actions 变量 `AIRPASS_UPDATER_PUBKEY`，私钥内容和密码分别保存为密钥 `TAURI_SIGNING_PRIVATE_KEY` 和 `TAURI_SIGNING_PRIVATE_KEY_PASSWORD`。后续版本沿用同一密钥对。更新签名与 Windows Authenticode 代码签名相互独立。

推送与 Cargo 和 Tauri 版本一致的新 `v*` 标签后，GitHub Actions 会测试并发布 ZIP、安装包、签名、`latest.json` 和 `SHA256SUMS.txt`。缺少签名配置时发布会失败。预发布版本不参与自动检查。请勿移动已发布的标签或删除旧版安装包和清单，升级时需要它们来创建回退包。

## 开源许可

本项目基于 [MIT License](LICENSE) 开源。
