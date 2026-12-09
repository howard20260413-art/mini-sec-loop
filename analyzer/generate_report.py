"""
日誌異常分析報告產生器 — 只用 Python 標準函式庫（re / collections / datetime / os）
讀取 blue-target 寫出的 access.log 與 fail2ban.log，輸出 Markdown + HTML 報告。
執行方式（在專案根目錄）：
    python3 analyzer/generate_report.py
"""
import collections
import datetime
import os
import re

ACCESS_LOG = os.environ.get("ACCESS_LOG", "logs/access.log")
FAIL2BAN_LOG = os.environ.get("FAIL2BAN_LOG", "logs/fail2ban.log")
REPORT_DIR = os.environ.get("REPORT_DIR", "logs")

EVENT_RE = re.compile(r"^\[(?P<tag>\w+)\]\s+time=(?P<time>[\d\-: ]+)\s+ip=(?P<ip>\S+)\s*(?P<extra>.*)$")
BAN_RE = re.compile(r"Ban (?P<ip>\d+\.\d+\.\d+\.\d+)")


def parse_access_log(path):
    events = []
    if not os.path.exists(path):
        return events
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            m = EVENT_RE.match(line.strip())
            if m:
                events.append(m.groupdict())
    return events


def parse_fail2ban_log(path):
    bans = []
    if not os.path.exists(path):
        return bans
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            m = BAN_RE.search(line)
            if m:
                bans.append({"ip": m.group("ip"), "raw": line.strip()})
    return bans


def build_report_markdown(events, bans):
    total = len(events)
    tag_counter = collections.Counter(e["tag"] for e in events)
    attack_ip_counter = collections.Counter(
        e["ip"] for e in events if e["tag"] in ("AUTH_FAIL", "SQLI_ATTEMPT")
    )
    banned_ip_counter = collections.Counter(b["ip"] for b in bans)

    lines = []
    lines.append("# 資安事件異常分析報告\n")
    lines.append(f"產出時間：{datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")

    lines.append("\n## 事件總覽\n")
    lines.append(f"- 總記錄事件數：{total}\n")
    lines.append(f"- 已封鎖 IP 數：{len(banned_ip_counter)}\n")

    lines.append("\n## 事件類型統計\n")
    if tag_counter:
        for tag, cnt in tag_counter.most_common():
            lines.append(f"- {tag}：{cnt} 筆\n")
    else:
        lines.append("- 尚無事件紀錄\n")

    lines.append("\n## 攻擊來源 IP 排行榜（依異常行為次數）\n")
    if attack_ip_counter:
        for ip, cnt in attack_ip_counter.most_common(10):
            lines.append(f"- {ip}：{cnt} 次異常行為\n")
    else:
        lines.append("- 尚未偵測到異常行為\n")

    lines.append("\n## Fail2ban 自動封鎖紀錄\n")
    if banned_ip_counter:
        for ip, cnt in banned_ip_counter.items():
            lines.append(f"- {ip} 被封鎖 {cnt} 次\n")
    else:
        lines.append("- 尚無封鎖紀錄\n")

    lines.append("\n## 修補建議\n")
    if tag_counter.get("AUTH_FAIL", 0) > 0:
        lines.append("- 偵測到登入暴力破解嘗試，建議加強密碼複雜度、導入多因子驗證（MFA）、並持續觀察 Fail2ban 封鎖是否生效。\n")
    if tag_counter.get("SQLI_ATTEMPT", 0) > 0:
        lines.append("- 偵測到 SQL Injection 嘗試，建議所有資料庫查詢改用參數化查詢（Prepared Statement），並於 WAF / 應用層加強輸入驗證。\n")
    if not tag_counter.get("AUTH_FAIL") and not tag_counter.get("SQLI_ATTEMPT"):
        lines.append("- 目前尚未偵測到明確攻擊行為，建議持續監控。\n")

    return "".join(lines)


def markdown_to_simple_html(md_text: str) -> str:
    """極簡轉換，不依賴第三方 Markdown 套件。"""
    html = ["<html><head><meta charset='utf-8'><title>資安事件異常分析報告</title></head><body>"]
    in_list = False
    for line in md_text.splitlines():
        if line.startswith("## "):
            if in_list:
                html.append("</ul>")
                in_list = False
            html.append(f"<h2>{line[3:]}</h2>")
        elif line.startswith("# "):
            html.append(f"<h1>{line[2:]}</h1>")
        elif line.startswith("- "):
            if not in_list:
                html.append("<ul>")
                in_list = True
            html.append(f"<li>{line[2:]}</li>")
        elif line.strip() == "":
            continue
        else:
            if in_list:
                html.append("</ul>")
                in_list = False
            html.append(f"<p>{line}</p>")
    if in_list:
        html.append("</ul>")
    html.append("</body></html>")
    return "\n".join(html)


def main():
    events = parse_access_log(ACCESS_LOG)
    bans = parse_fail2ban_log(FAIL2BAN_LOG)
    report_md = build_report_markdown(events, bans)

    os.makedirs(REPORT_DIR, exist_ok=True)
    md_path = os.path.join(REPORT_DIR, "security_report.md")
    html_path = os.path.join(REPORT_DIR, "security_report.html")

    with open(md_path, "w", encoding="utf-8") as f:
        f.write(report_md)
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(markdown_to_simple_html(report_md))

    print(f"報告已輸出：\n  - {md_path}\n  - {html_path}")


if __name__ == "__main__":
    main()
