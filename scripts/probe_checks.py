"""在 Windows 上复测 AirPass 联网判定。只需 Python 标准库。

运行 python probe_checks.py 已从源码构建的airpass.exe路径
脚本使用临时配置和本机回环服务器，只调用 --check，不切换 Wi-Fi。
退出码 0 表示所有场景通过，1 表示有场景失败。
"""
import json
import os
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        status, body = {
            "/real204": (204, b""),
            "/login": (200, b"<html><form>Sign in</form></html>"),
            "/redirect": (302, b""),
            "/ok": (200, b"Microsoft Connect Test"),
            "/unavailable": (503, b""),
        }[self.path]
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/login")
        if status == 200:
            self.send_header("Content-Type", "text/html" if self.path == "/login" else "text/plain")
        if status != 204:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def check(exe, origin):
    cases = [
        ("204 control", [("/real204", 204, "")], "online"),
        ("200 text control", [("/ok", 0, "Microsoft Connect Test")], "online"),
        ("302 control", [("/redirect", 204, "")], "redirect"),
        ("HTML text control", [("/login", 0, "Microsoft Connect Test")], "hijack"),
        ("503 control", [("/unavailable", 204, "")], "http-error"),
        ("200 login instead of 204", [("/login", 204, "")], "hijack"),
        ("3 probes, all login pages", [("/login", 0, "Microsoft Connect Test"),
                                         ("/login", 204, ""), ("/login", 0, "Success")], "hijack"),
        ("2 redirects + 200 login", [("/redirect", 0, "Microsoft Connect Test"),
                                       ("/login", 204, ""), ("/redirect", 0, "Success")], "redirect"),
    ]
    failures = 0
    with tempfile.TemporaryDirectory(prefix="airpass-check-") as tmp:
        env = dict(os.environ, AIRPASS_DATA_DIR=tmp, CAMPUSNET_DATA_DIR=tmp)
        print(f"Testing {exe}")
        for name, endpoints, expected in cases:
            targets = [dict(url=origin + path, expect_status=code, expect_text=text)
                       for path, code, text in endpoints]
            Path(tmp, "config.json").write_text(json.dumps({"check_urls": targets}), encoding="utf8")
            p = subprocess.run([str(exe), "--check"], env=env, capture_output=True,
                               cwd=tmp, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW)
            assert p.returncode in (0, 1), (p.returncode, p.stderr)
            result = json.loads(p.stdout)
            assert (p.returncode == 0) == result["online"]
            ok = result["kind"] == expected and result["online"] == (expected == "online")
            failures += not ok
            print("PASS" if ok else "FAIL", name, "expected=", expected,
                  "actual=", result["kind"], "exit=", p.returncode)
    return failures


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("python probe_checks.py path/to/airpass.exe [other-build.exe]")
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}"
            failures = sum(check(Path(p).resolve(strict=True), url) for p in sys.argv[1:])
        finally:
            server.shutdown()
        print(f"Failed checks: {failures}")
        sys.exit(1 if failures else 0)
