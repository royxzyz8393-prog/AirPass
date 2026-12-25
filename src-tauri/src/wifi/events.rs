//! 原生 `WlanRegisterNotification` 无线事件实时监听器（0 ms 唤醒，零轮询功耗）。

/// 注册原生 `WlanRegisterNotification` 监听器，0 毫秒实时响应 Wi-Fi 连接/断开/扫描/配置变更。
/// 句柄随进程生命周期常驻，零轮询 CPU 占用。
pub fn spawn_wlan_watcher<F>(on_event: F)
where
    F: Fn(&'static str) + Send + Sync + 'static,
{
    #[cfg(windows)]
    {
        use std::ffi::c_void;
        use std::ptr;
        use windows_sys::Win32::NetworkManagement::WiFi::{
            wlan_notification_acm_connection_complete, wlan_notification_acm_disconnected,
            wlan_notification_acm_network_available, wlan_notification_acm_profile_change,
            wlan_notification_acm_scan_complete, WlanOpenHandle, WlanRegisterNotification,
            L2_NOTIFICATION_DATA, WLAN_NOTIFICATION_SOURCE_ACM,
        };

        type CallbackBox = Box<dyn Fn(&'static str) + Send + Sync>;

        unsafe extern "system" fn wlan_cb(data: *mut L2_NOTIFICATION_DATA, ctx: *mut c_void) {
            if data.is_null() || ctx.is_null() {
                return;
            }
            let notif = &*data;
            if notif.NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM {
                return;
            }
            let code = notif.NotificationCode as i32;
            let kind = if code == wlan_notification_acm_connection_complete {
                "connected"
            } else if code == wlan_notification_acm_disconnected {
                "disconnected"
            } else if code == wlan_notification_acm_scan_complete
                || code == wlan_notification_acm_network_available
            {
                "scan"
            } else if code == wlan_notification_acm_profile_change {
                "profile"
            } else {
                return;
            };
            let cb = &*(ctx as *const CallbackBox);
            cb(kind);
        }

        std::thread::spawn(move || unsafe {
            let mut negotiated: u32 = 0;
            let mut handle = ptr::null_mut();
            if WlanOpenHandle(2, ptr::null(), &mut negotiated, &mut handle) != 0 {
                return;
            }
            let boxed: Box<CallbackBox> = Box::new(Box::new(on_event));
            let ctx = Box::into_raw(boxed) as *const c_void;
            let mut prev: u32 = 0;
            let rc = WlanRegisterNotification(
                handle,
                WLAN_NOTIFICATION_SOURCE_ACM,
                1,
                Some(wlan_cb),
                ctx,
                ptr::null(),
                &mut prev,
            );
            if rc != 0 {
                let _ = Box::from_raw(ctx as *mut CallbackBox);
                return;
            }
            // 保持句柄与回调上下文存活至进程退出（OS 线程休眠，0% CPU）
            loop {
                std::thread::park();
            }
        });
    }
    #[cfg(not(windows))]
    {
        let _ = on_event;
    }
}
