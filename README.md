# AirPass

极速、极简的 Windows 原生多协议 Wi-Fi 与门户认证助手（Rust + Tauri v2），体积仅 ~5.8 MB（绿色压缩包 ~2.4 MB）。

## 核心特性

- **原生 Wi-Fi 管理**：基于 Windows `wlanapi.dll` 硬件级主动扫描（支持中文 SSID）、WPA / WPA2 / WPA3 密码直连（`WlanSetProfile` 内存写入，密码不落盘）、隐藏网络加入、一键断开与忽略网络。
- **多协议 Captive Portal 静默认证**：全程纯 HTTP 后台静默完成，不弹认证网页窗口：
  - **深澜 Srun 3K / 4K**（`get_challenge` + `xencode` + 自定义 Base64 + HMAC-MD5 + SHA-1）
  - **锐捷 Ruijie ePortal**（支持 `pageInfo` 动态 RSA 加密）
  - **Dr.COM / 哆点**（支持双层 AES 与明文策略集）
  - **公共 Wi-Fi 免密放行**（酒店 / 机场 / 咖啡厅同意条款页，严格同源校验且绝不提交用户密码）
  - **通用 HTML 表单与自定义接口**
- **按 Wi-Fi 隔离凭据与安全加固**：
  - 按 SSID 独立保存认证档案，连接其它 Wi-Fi 时绝不泄露已有账号密码。
  - 密码仅通过 Windows DPAPI（`CRYPTPROTECT_UI_FORBIDDEN`）加密存储于本机用户配置目录，内存中以 `Zeroizing` 自动清零。
  - 默认强制 TLS 证书校验（仅支持显式白名单 `tls_insecure_hosts`），Tauri WebView 采用无 `unsafe-inline` 的严格 CSP。
- **零打扰体验**：默认手动连接、不开机自启；启用后台守护时，连接其它网络自动静默待机、不抢网、不死循环重试。
- **极简 Apple 风格界面**：仅保留「网络」「设置」两页，支持自动 / 浅色 / 深色外观切换。

## 快速使用（Windows 10 / 11）

1. 前往本仓库 [Releases](../../releases) 下载 `AirPass-4.0.0-win64.zip` 并解压（保留同目录下的 `WebView2Loader.dll`）。
2. 双击 `AirPass.exe` 运行，或双击 `创建桌面快捷方式.bat` 在桌面生成图标。
3. 首次运行若出现 Windows SmartScreen 提示，点击 **「更多信息」→「仍要运行」** 即可。

## 从源码构建

前置环境：Windows 10/11、Rust（GNU 或 MSVC 工具链）、系统自带 Microsoft Edge WebView2 运行时。

```bat
build_v4.bat
```

或使用 Cargo：

```bash
cd src-tauri
cargo test
cargo build --release
```

## 开源许可

本项目基于 [MIT License](LICENSE) 开源。
