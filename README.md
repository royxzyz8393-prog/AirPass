# AirPass

极速、极简的 Windows 原生多协议 Wi-Fi 与门户认证助手（Rust + Tauri v2），体积仅 ~6 MB（绿色压缩包 ~2.5 MB）。

| 浅色模式 | 深色模式 |
| :---: | :---: |
| ![AirPass Light](docs/airpass-light.png) | ![AirPass Dark](docs/airpass-dark.png) |

## 核心特性

- **系统托盘秒呼出**：左键托盘图标瞬间显隐窗口，右键支持「显示 / 断开 Wi-Fi / 退出」，托盘悬停实时展示当前网络名称。
- **纯原生 Win32 Wi-Fi 管理（零子进程、零轮询）**：
  - `WlanScan` 硬件级主动扫描（完整支持中文 SSID）、`WlanConnect` 纯原生直连、`WlanRegisterNotification` 0 ms 实时事件推送。
  - 陌生加密 Wi-Fi 弹出 macOS 风格磨砂密码框（支持 WPA / WPA2 / WPA3，`WlanSetProfile` 内存直写、密码不落盘，支持隐藏网络加入、一键断开、忽略与单网络「自动连接」开关）。
  - Win32 `GetAdaptersInfo` 毫秒级获取当前 IPv4 地址与默认网关（点击顶部主卡片展开并一键复制 IP）。
- **多协议 Captive Portal 静默认证 + 协议命中缓存 + 兜底排障**：全程纯 HTTP 静默完成、不弹认证网页窗口，已命中的 SSID 下次跳过指纹探测直打接口；若遇验证码、滑块或未适配门户，支持一键在系统浏览器或内置窗口打开认证页，并可导出自动脱敏（抹除账号、密码、Cookie、Token）的诊断信息以便排查与适配：
  - **深澜 Srun 3K / 4K**（`get_challenge` + `xencode` + 自定义 Base64 + HMAC-MD5 + SHA-1）
  - **锐捷 Ruijie ePortal**（支持 `pageInfo` 动态 RSA 加密）
  - **Dr.COM / 哆点**（支持双层 AES 与明文策略集）
  - **华为 Agile Controller / iMaster NCE Portal**
  - **华三 H3C iNode / IMC Portal**
  - **爱快 iKuai WebAuth**
  - **公共 Wi-Fi 免密放行**（酒店 / 机场 / 咖啡厅同意条款页，严格同源校验且绝不提交用户密码）
  - **通用 HTML 表单与自定义接口**
- **安全与隐私加固**：
  - 按 Wi-Fi 名称（SSID）独立隔离凭据，连接其它网络绝不泄露已有账号密码。
  - 密码通过 Windows DPAPI（`CRYPTPROTECT_UI_FORBIDDEN`）绑定本机用户加密存储，明文输入与 DPAPI 输出缓冲统一使用 `zeroize` / `Zeroizing` 安全清零。
  - 默认强制 TLS 证书校验（仅支持显式白名单 `tls_insecure_hosts`），Tauri WebView 采用无 `unsafe-inline` 严格 CSP。
- **零打扰体验**：默认手动连接、不开机自启；开启后台守护时采用事件驱动休眠，连接其它网络自动静默待机、不抢网、不死循环重试。

## 快速使用（Windows 10 / 11）

1. 前往本仓库 [Releases](../../releases) 下载最新的 `AirPass-*-win64.zip` 并解压。
2. 双击 `AirPass.exe` 运行，或双击 `创建桌面快捷方式.bat` 在桌面生成图标。
3. 首次运行若出现 Windows SmartScreen 提示，点击 **「更多信息」→「仍要运行」** 即可。

## 从源码构建

前置环境：Windows 10/11、Rust（MSVC 或 GNU 工具链）、系统自带 Microsoft Edge WebView2 运行时。

```bat
scripts\build.bat
```

或使用 Cargo：

```bash
cd src-tauri
cargo test
cargo build --release
```

推送 `v*` 标签将自动触发 GitHub Actions 云端测试、编译打包并发布 Release 与 `SHA256SUMS.txt`。

## 开源许可

本项目基于 [MIT License](LICENSE) 开源。
