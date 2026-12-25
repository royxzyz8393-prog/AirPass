@echo off
chcp 65001 >nul
setlocal
set "TARGET=%~dp0AirPass.exe"
if not exist "%TARGET%" (
    echo [错误] 未找到 AirPass.exe，请先完整解压压缩包。
    pause
    exit /b 1
)
powershell -NoProfile -Command "$ws = New-Object -ComObject WScript.Shell; $sc = $ws.CreateShortcut([Environment]::GetFolderPath('Desktop') + '\AirPass.lnk'); $sc.TargetPath = '%TARGET%'; $sc.WorkingDirectory = '%~dp0'; $sc.Description = 'AirPass 网络助手'; $sc.Save()"
if %ERRORLEVEL%==0 (
    echo [完成] 已在桌面创建 AirPass 快捷方式。
) else (
    echo [失败] 创建快捷方式失败。
)
timeout /t 2 >nul
