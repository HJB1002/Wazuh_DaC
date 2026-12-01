#!/usr/bin/env python3
"""Kiểm tra rule Wazuh được thêm/sửa trong Pull Request bằng log mẫu (logtest).

Quy trình:
  1. Tìm rule mới hoặc đã sửa so với nhánh base.
  2. Với mỗi file ruleset thay đổi, tìm file log: test/log/<tên_file>_test_log.log
       - Không có file log                      -> cảnh báo, bỏ qua.
       - Có file log nhưng không có dòng log
         nào gắn với rule đã đổi                -> cảnh báo, bỏ qua.
  3. Nếu còn rule cần kiểm tra: dựng một Wazuh manager tạm bằng Docker, nạp rules/
     của PR vào, gửi log mẫu qua API /logtest. Đạt khi có ít nhất một dòng log
     kích hoạt đúng rule id đã gắn thẻ. Không đạt -> exit 1.

Định dạng file log (xem hướng dẫn):
    # rule: 100900
    <dòng log 1>
    <dòng log 2>
    # rule: 100901
    <dòng log 3>
Thẻ "# rule: <id>" áp dụng cho mọi dòng log phía dưới nó cho đến thẻ kế tiếp.
"""

import base64
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET

BASE_REF = os.environ.get("BASE_REF", "main")
BASE = f"origin/{BASE_REF}"
RULES_DIR = "rules/"
LOG_DIR = "test/log"
LOG_SUFFIX = "_test_log.log"
IN_ACTIONS = os.environ.get("GITHUB_ACTIONS") == "true"

# --- Cấu hình Wazuh tạm ---------------------------------------------------
IMAGE = os.environ.get("WAZUH_IMAGE", "wazuh/wazuh-manager:4.12.0")
CONTAINER = os.environ.get("LOGTEST_CONTAINER", f"wazuh-logtest-{os.getpid()}")
API_USER = "wazuh-wui"
API_PASS = "MyS3cr37P450r.*-"  # mặc định của image; container chỉ mở ở 127.0.0.1
STARTUP_TIMEOUT = int(os.environ.get("LOGTEST_STARTUP_TIMEOUT", "240"))

# Giống cách nhập log vào /var/ossec/bin/wazuh-logtest: chỉ cần dòng log.
# API bắt buộc có hai trường này nên đặt giá trị cố định ở đây.
LOG_FORMAT = "syslog"
LOCATION = "stdin"

# Thư mục trong repo -> thư mục trong container (chỉ chép nếu thư mục tồn tại)
COPY_MAP = [
    ("rules", "/var/ossec/etc/rules"),
    ("decoders", "/var/ossec/etc/decoders"),
]

TAG_RE = re.compile(r"^#\s*rule\s*:\s*(\d+(?:\s*,\s*\d+)*)\s*$", re.I)

# API của Wazuh dùng chứng chỉ tự ký
SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE


class ApiError(Exception):
    def __init__(self, message, code=None):
        super().__init__(message)
        self.code = code


# --- Git / phân tích rule (sao chép từ check_rule_components.py) -----------
def git(*args):
    return subprocess.run(
        ["git", *args], capture_output=True, text=True, encoding="utf-8", check=True
    ).stdout


def get_changed_rule_files():
    """File .xml trong rules/ được thêm hoặc sửa (bỏ qua file bị xoá)."""
    out = git(
        "diff", "--name-only", "--no-renames", "--diff-filter=AM", "-z",
        f"{BASE}...HEAD",
    )
    return [p for p in out.split("\0") if p.startswith(RULES_DIR) and p.endswith(".xml")]


def split_preamble(content):
    content = content.lstrip("\ufeff")
    m = re.match(r"^\s*<\?xml[^>]*\?>", content)
    return content[m.end():] if m else content


def parse_rules(content):
    root = ET.fromstring(f"<root>{split_preamble(content)}</root>")
    return root.findall(".//rule")


def canonical(elem):
    attrs = "".join(f' {k}="{v}"' for k, v in sorted(elem.attrib.items()))
    inner = "".join(canonical(c) for c in elem)
    return f"<{elem.tag}{attrs}>{(elem.text or '').strip()}{inner}</{elem.tag}>"


def rules_in_base(path):
    try:
        return {canonical(r) for r in parse_rules(git("show", f"{BASE}:{path}"))}
    except (subprocess.CalledProcessError, ET.ParseError):
        return set()


def changed_rule_ids(path):
    """Danh sách id của các rule mới hoặc có nội dung khác so với nhánh base."""
    with open(path, encoding="utf-8-sig") as f:
        rules = parse_rules(f.read())
    base = rules_in_base(path)
    ids = []
    for rule in rules:
        rid = (rule.get("id") or "").strip()
        if rid and rid not in ids and canonical(rule) not in base:
            ids.append(rid)
    return ids


# --- File log mẫu ----------------------------------------------------------
def log_path_for(rule_file):
    stem = os.path.splitext(os.path.basename(rule_file))[0]
    return os.path.join(LOG_DIR, f"{stem}{LOG_SUFFIX}")


def parse_log_file(path):
    """Trả về dict {rule_id: [các dòng log]}. Dòng log trước thẻ đầu tiên bị bỏ qua."""
    samples, current = {}, []
    with open(path, encoding="utf-8-sig") as f:
        for raw in f:
            line = raw.rstrip("\r\n")
            if not line.strip():
                continue
            if line.lstrip().startswith("#"):
                m = TAG_RE.match(line.strip())
                if m:
                    current = [x.strip() for x in m.group(1).split(",")]
                continue
            for rid in current:
                samples.setdefault(rid, []).append(line)
    return samples


# --- Báo cáo ---------------------------------------------------------------
def emit(level, path, msg):
    """level: 'error' hoặc 'warning'. Trên GitHub Actions kèm annotation gắn file."""
    label = "LỖI" if level == "error" else "CẢNH BÁO"
    text = f"[{label}] " + " | ".join(filter(None, [path, msg]))
    text = text.replace("\r", " ").replace("\n", " ")
    if IN_ACTIONS:
        props = f" file={path}" if path else ""
        print(f"::{level}{props}::{text.replace('%', '%25')}")
    else:
        print(f"  {text}")


# --- Docker ----------------------------------------------------------------
def docker(*args, check=True):
    p = subprocess.run(
        ["docker", *args], capture_output=True, text=True,
        encoding="utf-8", errors="replace",
    )
    if check and p.returncode != 0:
        raise RuntimeError(f"docker {args[0]} thất bại: {(p.stderr or p.stdout).strip()}")
    return p


def start_container():
    """Chạy Wazuh manager tạm, trả về cổng API trên 127.0.0.1."""
    docker("rm", "-f", CONTAINER, check=False)
    docker(
        "run", "-d", "--name", CONTAINER,
        "-p", "127.0.0.1::55000",  # cổng ngẫu nhiên, không đụng Wazuh khác trên máy
        "-e", f"API_USERNAME={API_USER}",
        "-e", f"API_PASSWORD={API_PASS}",
        # Không có indexer: chỉ để tiến trình khởi tạo của image không phàn nàn
        "-e", "INDEXER_URL=https://127.0.0.1:9200",
        "-e", "INDEXER_USERNAME=admin",
        "-e", "INDEXER_PASSWORD=admin",
        "-e", "FILEBEAT_SSL_VERIFICATION_MODE=none",
        IMAGE,
    )
    out = docker("port", CONTAINER, "55000/tcp").stdout.strip().splitlines()[0]
    return int(out.rsplit(":", 1)[1])


def copy_ruleset():
    for src, dst in COPY_MAP:
        if not os.path.isdir(src):
            continue
        docker("cp", f"{src}/.", f"{CONTAINER}:{dst}/")
        docker("exec", "-u", "root", CONTAINER, "chown", "-R", "wazuh:wazuh", dst)
        docker("exec", "-u", "root", CONTAINER, "chmod", "-R", "u+rwX,g+rwX,o-rwx", dst)
        print(f"  Đã nạp {src}/ vào container ({dst})")


# --- Wazuh API -------------------------------------------------------------
class WazuhApi:
    def __init__(self, port):
        self.base = f"https://127.0.0.1:{port}"
        self.jwt = None

    def _request(self, method, path, body=None, headers=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        hdrs = {"Content-Type": "application/json"} if body is not None else {}
        hdrs.update(headers or {})
        req = urllib.request.Request(self.base + path, data=data, method=method, headers=hdrs)
        try:
            with urllib.request.urlopen(req, context=SSL_CTX, timeout=30) as resp:
                return resp.read().decode("utf-8")
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:500]
            raise ApiError(f"HTTP {e.code}: {detail}", code=e.code)

    def login(self):
        cred = base64.b64encode(f"{API_USER}:{API_PASS}".encode()).decode()
        self.jwt = self._request(
            "POST", "/security/user/authenticate?raw=true",
            headers={"Authorization": f"Basic {cred}"},
        ).strip()

    def _authed(self, method, path, body=None):
        for attempt in (1, 2):
            try:
                return self._request(
                    method, path, body, {"Authorization": f"Bearer {self.jwt}"}
                )
            except ApiError as e:
                if e.code == 401 and attempt == 1:  # token hết hạn
                    self.login()
                    continue
                raise

    def logtest(self, event, token=None):
        body = {"event": event, "log_format": LOG_FORMAT, "location": LOCATION}
        if token:
            body["token"] = token
        resp = json.loads(self._authed("PUT", "/logtest", body))
        if resp.get("error", 0) != 0:
            raise ApiError(f"logtest trả về lỗi: {json.dumps(resp)[:500]}")
        return resp["data"]

    def delete_session(self, token):
        try:
            self._authed("DELETE", f"/logtest/sessions/{token}")
        except ApiError:
            pass  # phiên sẽ tự đóng sau session_timeout


def wait_until_ready(api):
    deadline = time.time() + STARTUP_TIMEOUT
    last = "chưa có phản hồi"
    while time.time() < deadline:
        state = docker(
            "inspect", "-f", "{{.State.Running}}", CONTAINER, check=False
        ).stdout.strip()
        if state != "true":
            raise RuntimeError("container Wazuh đã dừng trong lúc khởi động")
        try:
            api.login()
            token = api.logtest("ready check")["token"]
            api.delete_session(token)
            return
        except (ApiError, OSError, ValueError, KeyError) as e:
            last = str(e)
        time.sleep(5)
    raise RuntimeError(f"Wazuh chưa sẵn sàng sau {STARTUP_TIMEOUT}s (lỗi cuối: {last})")


def test_rule(api, rule_id, lines):
    """Gửi các dòng log trong cùng một phiên. Trả về (đạt?, rule id khớp của từng dòng)."""
    token, matched = None, []
    try:
        for line in lines:
            data = api.logtest(line, token)
            token = data.get("token", token)
            rule = (data.get("output") or {}).get("rule") or {}
            got = str(rule.get("id", ""))
            matched.append(got)
            if got == rule_id:
                return True, matched
        return False, matched
    finally:
        if token:
            api.delete_session(token)


# --- Chương trình chính ----------------------------------------------------
def main():
    os.chdir(git("rev-parse", "--show-toplevel").strip())

    files = get_changed_rule_files()
    if not files:
        print("Không có file rule nào được thêm/sửa.")
        return 0

    failed = False
    tests = []  # (file rule, rule id, các dòng log, file log)

    for path in files:
        print(f"\nĐang kiểm tra: {path}")
        try:
            rule_ids = changed_rule_ids(path)
        except (OSError, UnicodeDecodeError, ET.ParseError) as e:
            emit("error", path, f"không đọc/phân tích được file: {e}")
            failed = True
            continue

        if not rule_ids:
            print("  Không có rule nào thay đổi.")
            continue

        log_file = log_path_for(path)
        if not os.path.isfile(log_file):
            emit("warning", path,
                 f"chưa có file log kiểm thử ({log_file}), bỏ qua kiểm tra theo log")
            continue

        samples = parse_log_file(log_file)
        for rid in rule_ids:
            if samples.get(rid):
                tests.append((path, rid, samples[rid], log_file))
            else:
                emit("warning", path,
                     f"Rule ID {rid} | không có dòng log nào gắn với rule này trong "
                     f"{log_file}, bỏ qua")

    if not tests:
        print("\nKhông có rule nào cần kiểm tra theo log.")
        return 1 if failed else 0

    print(f"\nChuẩn bị kiểm tra {len(tests)} rule bằng Wazuh {IMAGE} ...")
    try:
        port = start_container()
        api = WazuhApi(port)
        wait_until_ready(api)
        copy_ruleset()

        for path, rid, lines, log_file in tests:
            ok, matched = test_rule(api, rid, lines)
            if ok:
                print(f"  [OK] {path} | Rule ID {rid} ({len(lines)} dòng log mẫu)")
            else:
                failed = True
                detail = "; ".join(
                    f"log #{i}: " + (f"rule {m}" if m else "không khớp rule nào")
                    for i, m in enumerate(matched, 1)
                )
                emit("error", path,
                     f"Rule ID {rid} | log mẫu trong {log_file} không kích hoạt rule này "
                     f"({detail})")
    except (RuntimeError, ApiError, OSError, ValueError, KeyError) as e:
        failed = True
        emit("error", None, f"không chạy được kiểm tra logtest: {e}")
        logs = docker("logs", "--tail", "40", CONTAINER, check=False)
        print("--- 40 dòng log cuối của container ---")
        print((logs.stdout + logs.stderr).strip())
    finally:
        docker("rm", "-f", CONTAINER, check=False)

    if failed:
        print("\nKẾT QUẢ: THẤT BẠI. Xem các dòng [LỖI] ở trên.")
        return 1
    print("\nKẾT QUẢ: Tất cả rule được kiểm tra đều kích hoạt đúng bằng log mẫu.")
    return 0


if __name__ == "__main__":
    sys.exit(main())