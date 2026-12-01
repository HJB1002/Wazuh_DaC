
#!/usr/bin/env python3
"""Kiểm tra thành phần bắt buộc của các rule Wazuh được thêm/sửa trong Pull Request.

Mỗi rule thay đổi phải có: id, level, description và ít nhất một thẻ điều kiện.
Chỉ rule mới hoặc rule có nội dung khác so với nhánh base mới bị kiểm tra.
"""

import bisect
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET

BASE_REF = os.environ.get("BASE_REF", "main")
BASE = f"origin/{BASE_REF}"
TARGET = os.environ.get("TARGET_SHA", "HEAD")

RULES_DIR = "rules/"
IN_ACTIONS = os.environ.get("GITHUB_ACTIONS") == "true"

# Theo tài liệu Wazuh: id 1-999999, level 0-16
ID_MIN, ID_MAX = 1, 999999
LEVEL_MIN, LEVEL_MAX = 0, 16

# Các thẻ dùng để "bắt" sự kiện (không gồm same_*, options, group, info...
# vì chúng không tự tạo điều kiện khớp)
CONDITION_TAGS = {
    "match", "regex", "decoded_as", "category", "field", "data", "extra_data",
    "srcip", "dstip", "srcport", "dstport", "srcgeoip", "dstgeoip",
    "user", "system_name", "program_name", "protocol", "hostname",
    "time", "weekday", "id", "url", "location", "action", "status",
    "if_sid", "if_group", "if_level",
    "if_matched_sid", "if_matched_group", "if_matched_level",
    "list", "check_diff",
}

# Dùng để tìm vị trí thẻ <rule> trong file
# (bỏ qua comment/CDATA/khai báo XML)
NON_TAG_RE = re.compile(r"<!--.*?-->|<!\[CDATA\[.*?\]\]>|<\?.*?\?>", re.S)
RULE_OPEN_RE = re.compile(r"<rule(?=[\s/>])")


def git(*args):
    return subprocess.run(
        ["git", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True
    ).stdout


def get_changed_rule_files():
    """File .xml trong rules/ được thêm hoặc sửa (bỏ qua file bị xoá)."""
    out = git(
        "diff", "--name-only", "--no-renames", "--diff-filter=AM", "-z",
        f"{BASE}...{TARGET}",
    )
    return [
        p for p in out.split("\0")
        if p.startswith(RULES_DIR) and p.endswith(".xml")
    ]


def split_preamble(content):
    """Tách BOM + khai báo <?xml ...?> ở đầu file.

    Trả về (phần còn lại, số dòng đã bị cắt) — dùng để bù lại số dòng khi
    ElementTree báo lỗi (ET đếm dòng trên chuỗi đã bị cắt, không phải file gốc).
    """
    original = content
    content = content.lstrip("\ufeff")
    m = re.match(r"^\s*<\?xml[^>]*\?>", content)
    if m:
        content = content[m.end():]
    offset = original[:len(original) - len(content)].count("\n")
    return content, offset


def parse_rules(content):
    """Trả về danh sách phần tử <rule>. Ném ET.ParseError nếu XML sai cú pháp."""
    stripped, _ = split_preamble(content)
    # File rule của Wazuh thường có nhiều phần tử gốc (<group>...)
    # nên cần bọc <root>
    root = ET.fromstring(f"<root>{stripped}</root>")
    return root.findall(".//rule")


def canonical(elem):
    """Chuỗi chuẩn hoá của một phần tử: bỏ qua khoảng trắng thừa,
    thứ tự attribute, comment.
    """
    attrs = "".join(f' {k}="{v}"' for k, v in sorted(elem.attrib.items()))
    inner = "".join(canonical(c) for c in elem)
    return f"<{elem.tag}{attrs}>{(elem.text or '').strip()}{inner}</{elem.tag}>"


def rules_in_base(path):
    """Tập chuỗi chuẩn hoá của các rule trong file ở nhánh base
    (rỗng nếu file mới).
    """
    try:
        content = git("show", f"{BASE}:{path}")
        return {canonical(r) for r in parse_rules(content)}
    except (subprocess.CalledProcessError, ET.ParseError):
        return set()


def rule_label(rule):
    rid = (rule.get("id") or "").strip()
    if rid:
        return f"Rule ID {rid}"

    desc = rule.find("description")
    snippet = (
        " ".join("".join(desc.itertext()).split())[:50]
        if desc is not None else ""
    )
    return "Rule ID <không xác định>" + (
        f' (description: "{snippet}")' if snippet else ""
    )


def validate_rule(rule):
    """Trả về (danh sách thành phần thiếu, danh sách giá trị không hợp lệ)."""
    missing, invalid = [], []

    rid = (rule.get("id") or "").strip()
    if not rid:
        missing.append("id")
    elif not re.fullmatch(r"[0-9]+", rid) or not ID_MIN <= int(rid) <= ID_MAX:
        invalid.append(f"id='{rid}' (cần số {ID_MIN}-{ID_MAX})")

    level = (rule.get("level") or "").strip()
    if not level:
        missing.append("level")
    elif not re.fullmatch(r"[0-9]+", level) or not LEVEL_MIN <= int(level) <= LEVEL_MAX:
        invalid.append(f"level='{level}' (cần số {LEVEL_MIN}-{LEVEL_MAX})")

    desc = rule.find("description")
    if desc is None or not "".join(desc.itertext()).strip():
        missing.append("description")

    if not any(child.tag in CONDITION_TAGS for child in rule):
        missing.append("thẻ điều kiện")

    return missing, invalid


# --- Tìm số dòng của các thẻ <rule> ---------------------------------------


def blank(s):
    """Thay ký tự (trừ xuống dòng) bằng khoảng trắng:
    giữ nguyên độ dài và số dòng.
    """
    return re.sub(r"[^\n]", " ", s)


def blank_non_tags(text):
    """Blank comment, CDATA, khai báo <?...?> để không bị nhầm là thẻ."""
    return NON_TAG_RE.sub(lambda m: blank(m.group(0)), text)


def rule_lines(content):
    """Trả về list số dòng (1-based) của từng thẻ <rule>,
    theo thứ tự xuất hiện.
    """
    clean = blank_non_tags(content)
    starts = [0] + [m.end() for m in re.finditer("\n", content)]
    return [
        bisect.bisect_right(starts, m.start())
        for m in RULE_OPEN_RE.finditer(clean)
    ]


# --- Báo cáo (cùng format với check_rule_xml_syntax.py) -------------------


def emit(path, line, msg):
    """In [LỖI] theo format thống nhất;
    trên GHA kèm annotation gắn đúng file/dòng.
    """
    text = "[LỖI] " + " | ".join(filter(None, [
        path,
        f"dòng {line}" if line else None,
        msg,
    ]))

    if IN_ACTIONS:
        props = ",".join(filter(None, [
            f"file={path}" if path else None,
            f"line={line}" if line else None,
        ]))
        print(
            f"::error{' ' + props if props else ''}::"
            f"{text.replace('%', '%25')}"
        )
    else:
        print(f"  {text}")


def main():
    os.chdir(git("rev-parse", "--show-toplevel").strip())

    files = get_changed_rule_files()
    if not files:
        print("Không có file rule nào được thêm/sửa.")
        return 0

    failed = False
    checked = 0

    for path in files:
        print(f"\nĐang kiểm tra: {path}")

        try:
            content = git("show", f"{TARGET}:{path}")
        except (subprocess.CalledProcessError, UnicodeDecodeError) as e:
            emit(path, None, f"không đọc được file: {e}")
            failed = True
            continue

        stripped, offset = split_preamble(content)

        try:
            rules = ET.fromstring(
                f"<root>{stripped}</root>"
            ).findall(".//rule")
        except ET.ParseError as e:
            # XML hỏng thì không thể kiểm tra -> phải fail, không được bỏ qua
            emit(path, e.position[0] + offset, f"sai cú pháp XML: {e}")
            failed = True
            continue

        lines = rule_lines(content)
        if len(lines) != len(rules):
            # Vị trí không khớp (rất hiếm) -> vẫn kiểm tra,
            # chỉ không in số dòng
            lines = [None] * len(rules)

        base = rules_in_base(path)
        changed = [
            (rule, lines[i])
            for i, rule in enumerate(rules)
            if canonical(rule) not in base
        ]

        if not changed:
            print("  Không có rule nào thay đổi.")
            continue

        for rule, line in changed:
            checked += 1
            missing, invalid = validate_rule(rule)
            label = rule_label(rule)
            parts = []

            if missing:
                parts.append("thiếu: " + ", ".join(missing))

            if invalid:
                parts.append("không hợp lệ: " + "; ".join(invalid))

            if parts:
                failed = True
                emit(path, line, f"{label} | " + " | ".join(parts))
            else:
                prefix = f"  (dòng {line}) " if line else "  "
                print(f"{prefix}[OK] {label}")

    print(f"\nĐã kiểm tra {checked} rule thay đổi.")

    if failed:
        print("KẾT QUẢ: THẤT BẠI. Vui lòng bổ sung/sửa các thành phần ở trên.")
        return 1

    print("KẾT QUẢ: Tất cả rule thay đổi đều đầy đủ thành phần bắt buộc.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
