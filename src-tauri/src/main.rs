//! CampusNet V4 单二进制入口：支持 GUI 桌面模式与零弹窗后台守护/CLI 模式。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use campusnet_lib::{auth, autostart, checker, config};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!("AirPass {}", config::APP_VERSION);
        return;
    }

    if args.iter().any(|a| a == "--daemon") {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("初始化 Tokio 运行时失败");
        let code = rt.block_on(autostart::run_daemon_loop());
        std::process::exit(code);
    }

    if args.iter().any(|a| a == "--check") {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("初始化 Tokio 运行时失败");
        let cfg = config::Config::load().unwrap_or_default();
        let res = rt.block_on(checker::check_online(&cfg, Some(5)));
        println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
        std::process::exit(if res.online { 0 } else { 1 });
    }

    if args.iter().any(|a| a == "--once") {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("初始化 Tokio 运行时失败");
        let cfg = config::Config::load().unwrap_or_default();
        let res = rt.block_on(auth::run_login(&cfg, &|text, _| println!("{text}")));
        println!("{}", serde_json::to_string_pretty(&res).unwrap_or_default());
        std::process::exit(if res.ok { 0 } else { 1 });
    }

    campusnet_lib::run_gui();
}
