@echo off
chcp 65001 >nul
setlocal
for %%I in ("%~dp0..") do set "ROOT=%%~fI"

echo ============================================================
echo   AirPass (Rust + Tauri v2) Release Build
echo ============================================================

for /d %%D in ("%LOCALAPPDATA%\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT*") do (
    if exist "%%D\mingw64\bin\gcc.exe" set "MINGW_BIN=%%D\mingw64\bin"
)
if defined MINGW_BIN set "PATH=%USERPROFILE%\.cargo\bin;%MINGW_BIN%;%PATH%"
if not defined MINGW_BIN set "PATH=%USERPROFILE%\.cargo\bin;%PATH%"

pushd "%ROOT%\src-tauri"
cargo build --release
set "ERR=%ERRORLEVEL%"
popd

if not "%ERR%"=="0" (
    echo [ERROR] Build failed with code %ERR%.
    exit /b %ERR%
)
mkdir "%ROOT%\dist\AirPass" 2>nul
copy /Y "%ROOT%\src-tauri\target\release\airpass.exe" "%ROOT%\dist\AirPass\AirPass.exe" >nul
for /r "%ROOT%\src-tauri\target\release\build" %%F in (WebView2Loader.dll) do (
    echo %%F | findstr /I "x64" >nul && copy /Y "%%F" "%ROOT%\dist\AirPass\WebView2Loader.dll" >nul
)
echo.
echo [OK] Native portable app built:
echo      %ROOT%\dist\AirPass\AirPass.exe
exit /b 0
