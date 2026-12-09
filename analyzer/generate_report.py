"""
日誌異常分析報告產生器 — 只用 Python 標準函式庫（re / collections / datetime / html / os）
讀取 blue-target 寫出的 access.log 與 fail2ban.log，動態產出 Markdown 與儀表板風格 HTML 報告。
執行方式（在專案根目錄）：
    python analyzer/generate_report.py
"""
import collections
import datetime
import html
import os
import re

ACCESS_LOG = os.environ.get("ACCESS_LOG", "logs/access.log")
FAIL2BAN_LOG = os.environ.get("FAIL2BAN_LOG", "logs/fail2ban.log")
REPORT_DIR = os.environ.get("REPORT_DIR", "logs")

EVENT_RE = re.compile(r"^\[(?P<tag>\w+)\]\s+time=(?P<time>[\d\-: ]+)\s+ip=(?P<ip>\S+)\s*(?P<extra>.*)$")
REQ_EXTRA_RE = re.compile(r"method=(?P<method>\S+)\s+path=(?P<path>\S+)\s+status=(?P<status>\d+)")
F2B_ACTION_RE = re.compile(
    r"^(?P<time>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}),\d+.*\[(?P<jail>[^\]]+)\]\s+(?P<action>Ban|Unban)\s+(?P<ip>\d+\.\d+\.\d+\.\d+)"
)

ALERT_TAGS = ("AUTH_FAIL", "SQLI_ATTEMPT", "XSS_ATTEMPT", "PATH_TRAVERSAL", "DDOS_FLOOD", "SENSITIVE_SCAN")
SECURITY_TIMELINE_TAGS = ("AUTH_FAIL", "AUTH_OK", "SQLI_ATTEMPT", "XSS_ATTEMPT", "PATH_TRAVERSAL", "DDOS_FLOOD", "SENSITIVE_SCAN")


def parse_access_log(path):
    events = []
    if not os.path.exists(path):
        return events
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            m = EVENT_RE.match(line.strip())
            if not m:
                continue
            item = m.groupdict()
            if item["tag"] == "REQUEST":
                rm = REQ_EXTRA_RE.search(item["extra"])
                if rm:
                    item.update(rm.groupdict())
            events.append(item)
    return events


def parse_fail2ban_log(path):
    actions = []
    if not os.path.exists(path):
        return actions
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            m = F2B_ACTION_RE.search(line.strip())
            if m:
                actions.append(m.groupdict())
    return actions


def analyze_data(events, f2b_actions):
    tag_counter = collections.Counter(e["tag"] for e in events)
    requests = [e for e in events if e["tag"] == "REQUEST" and "status" in e]
    status_counter = collections.Counter(e["status"] for e in requests)
    path_status_counter = collections.Counter((e["path"], e["status"]) for e in requests)

    # 針對每個來源 IP 統計行為（區分攻擊 IP 與正常使用者 IP）
    ip_profile = collections.defaultdict(lambda: {"req": 0, "alerts": 0, "auth_ok": 0, "tags": collections.Counter()})
    for e in events:
        ip = e["ip"]
        tag = e["tag"]
        if tag == "REQUEST":
            ip_profile[ip]["req"] += 1
        elif tag == "AUTH_OK":
            ip_profile[ip]["auth_ok"] += 1
            ip_profile[ip]["tags"][tag] += 1
        elif tag in ALERT_TAGS:
            ip_profile[ip]["alerts"] += 1
            ip_profile[ip]["tags"][tag] += 1

    security_events = [e for e in events if e["tag"] in SECURITY_TIMELINE_TAGS]
    bans = [a for a in f2b_actions if a["action"] == "Ban"]
    banned_ip_counter = collections.Counter(b["ip"] for b in bans)
    jail_ban_counter = collections.Counter(b["jail"] for b in bans)

    times = [e["time"] for e in events if e.get("time")]
    time_range = f"{times[0]} ~ {times[-1]}" if times else "尚無紀錄"

    total_alerts = sum(tag_counter.get(t, 0) for t in ALERT_TAGS)
    total_requests = len(requests)

    recommendations = []
    if tag_counter.get("AUTH_FAIL", 0) > 0:
        recommendations.append(
            f"偵測到 {tag_counter['AUTH_FAIL']} 次登入失敗（AUTH_FAIL），建議強制密碼複雜度、導入多因子驗證（MFA），並持續維持 Fail2ban 登入失敗自動封鎖策略。"
        )
    if tag_counter.get("SQLI_ATTEMPT", 0) > 0:
        recommendations.append(
            f"攔截到 {tag_counter['SQLI_ATTEMPT']} 次 SQL 注入探測（SQLI_ATTEMPT），建議全面採用參數化查詢（Prepared Statement / ORM）並搭配 WAF 過濾異常字元。"
        )
    if tag_counter.get("XSS_ATTEMPT", 0) > 0:
        recommendations.append(
            f"攔截到 {tag_counter['XSS_ATTEMPT']} 次 XSS 跨站腳本探測（XSS_ATTEMPT），建議對所有輸出進行 HTML 跳脫並配置 Content-Security-Policy (CSP) 標頭。"
        )
    if tag_counter.get("PATH_TRAVERSAL", 0) > 0:
        recommendations.append(
            f"攔截到 {tag_counter['PATH_TRAVERSAL']} 次高風險路徑遍歷攻擊（PATH_TRAVERSAL），已觸發 web-critical 零容忍封鎖；建議檔案存取改用白名單 ID 對應而非直接拼接檔名。"
        )
    if tag_counter.get("DDOS_FLOOD", 0) > 0 or status_counter.get("429", 0) > 0:
        recommendations.append(
            f"偵測到高頻洪水攻擊（DDOS_FLOOD：{tag_counter.get('DDOS_FLOOD', 0)} 筆、HTTP 429：{status_counter.get('429', 0)} 筆），雙層防護（iptables hashlimit + 應用層限流 / web-ddos）已介入攔截；生產環境建議前置 CDN 或反向代理限流。"
        )
    if tag_counter.get("SENSITIVE_SCAN", 0) > 0:
        recommendations.append(
            f"偵測到 {tag_counter['SENSITIVE_SCAN']} 次敏感目錄或設定檔探測（如 /.env、/.git、/config），建議於 Web 伺服器層直接阻擋隱藏檔存取並檢視 robots.txt 暴露資訊。"
        )
    if tag_counter.get("AUTH_OK", 0) > 0:
        recommendations.append(
            f"紀錄到 {tag_counter['AUTH_OK']} 次成功登入（AUTH_OK），驗證正常使用者於防護啟用期間仍可維持服務可用性（無誤殺）。"
        )
    if banned_ip_counter:
        jail_summary = "、".join(f"{j}({c}次)" for j, c in jail_ban_counter.most_common())
        recommendations.append(
            f"Fail2ban 多層次防護已成功封鎖 {len(banned_ip_counter)} 個攻擊來源 IP（觸發規則：{jail_summary}）。"
        )
    if not recommendations:
        recommendations.append("目前尚未偵測到明確異常或攻擊行為，建議持續透過即時監控觀察流量。")

    return {
        "generated_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "time_range": time_range,
        "total_events": len(events),
        "total_requests": total_requests,
        "total_alerts": total_alerts,
        "tag_counter": tag_counter,
        "status_counter": status_counter,
        "path_status_counter": path_status_counter,
        "ip_profile": ip_profile,
        "security_events": security_events,
        "f2b_actions": f2b_actions,
        "banned_ip_counter": banned_ip_counter,
        "recommendations": recommendations,
    }


def build_report_markdown(data):
    lines = [
        "# 資安事件異常分析報告\n",
        f"- **產出時間**：{data['generated_at']}\n",
        f"- **觀測時間區間**：{data['time_range']}\n",
        "\n## 1. 事件總覽\n",
        f"- 總記錄事件數：{data['total_events']} 筆\n",
        f"- HTTP 請求總數：{data['total_requests']} 筆\n",
        f"- 安全告警總數：{data['total_alerts']} 筆\n",
        f"- Fail2ban 已封鎖不重複 IP 數：{len(data['banned_ip_counter'])} 個\n",
        "\n## 2. 來源 IP 行為總覽（多 IP 攻防分類）\n",
    ]
    if data["ip_profile"]:
        lines.append("| 來源 IP | 總請求數 | 異常告警數 | 成功登入 | 被封鎖次數 | 判定角色 |\n| :--- | :---: | :---: | :---: | :---: | :--- |\n")
        sorted_ips = sorted(data["ip_profile"].items(), key=lambda kv: (-kv[1]["alerts"], -kv[1]["req"]))
        for ip, info in sorted_ips:
            ban_cnt = data["banned_ip_counter"].get(ip, 0)
            role = "高風險攻擊者（已封鎖）" if ban_cnt > 0 else ("可疑異常來源" if info["alerts"] >= 3 else "正常使用者")
            lines.append(f"| `{ip}` | {info['req']} | {info['alerts']} | {info['auth_ok']} | {ban_cnt} | {role} |\n")
    else:
        lines.append("- 尚無來源 IP 紀錄\n")

    lines.append("\n## 3. HTTP 狀態碼與目錄偵查摘要\n")
    if data["status_counter"]:
        for code, cnt in sorted(data["status_counter"].items()):
            lines.append(f"- HTTP `{code}`：{cnt} 筆\n")
        lines.append("\n| 存取路徑 | 狀態碼 | 次數 |\n| :--- | :---: | :---: |\n")
        for (path, code), cnt in data["path_status_counter"].most_common(15):
            lines.append(f"| `{path}` | {code} | {cnt} |\n")
    else:
        lines.append("- 尚無 HTTP 請求紀錄\n")

    lines.append("\n## 4. Fail2ban 自動封鎖 / 解封紀錄\n")
    if data["f2b_actions"]:
        lines.append("| 時間 | Jail | 動作 | IP |\n| :--- | :--- | :---: | :--- |\n")
        for a in data["f2b_actions"]:
            lines.append(f"| {a['time']} | `{a['jail']}` | {a['action']} | `{a['ip']}` |\n")
    else:
        lines.append("- 尚無封鎖紀錄\n")

    lines.append("\n## 5. 安全事件明細（最近 40 筆）\n")
    if data["security_events"]:
        lines.append("| 時間 | 來源 IP | 事件類型 | 詳細資訊 |\n| :--- | :--- | :--- | :--- |\n")
        for e in data["security_events"][-40:]:
            lines.append(f"| {e['time']} | `{e['ip']}` | `{e['tag']}` | `{e['extra']}` |\n")
    else:
        lines.append("- 尚無安全事件明細\n")

    lines.append("\n## 6. 動態分析與修補建議\n")
    for rec in data["recommendations"]:
        lines.append(f"- {rec}\n")

    return "".join(lines)


def build_report_html(data):
    """產出具備儀表板視覺與多 IP 分類的自包含 HTML 報告（純標準庫）。"""
    def badge(tag):
        colors = {
            "AUTH_FAIL": ("#fff3cd", "#856404"),
            "SQLI_ATTEMPT": ("#f8d7da", "#842029"),
            "XSS_ATTEMPT": ("#f8d7da", "#842029"),
            "PATH_TRAVERSAL": ("#dc2626", "#ffffff"),
            "DDOS_FLOOD": ("#7f1d1d", "#ffffff"),
            "SENSITIVE_SCAN": ("#f3e5f5", "#6a1b9a"),
            "AUTH_OK": ("#d1e7dd", "#0f5132"),
            "Ban": ("#f8d7da", "#842029"),
            "Unban": ("#cff4fc", "#055160"),
            "正常使用者": ("#d1e7dd", "#0f5132"),
            "可疑異常來源": ("#fff3cd", "#856404"),
            "高風險攻擊者（已封鎖）": ("#f8d7da", "#842029"),
        }
        bg, fg = colors.get(tag, ("#e2e8f0", "#334155"))
        return f'<span class="badge" style="background:{bg};color:{fg};">{html.escape(tag)}</span>'

    def status_badge(code):
        if code.startswith("2"):
            bg, fg = "#d1e7dd", "#0f5132"
        elif code.startswith("3"):
            bg, fg = "#cff4fc", "#055160"
        elif code in ("401", "403", "429"):
            bg, fg = "#f8d7da", "#842029"
        else:
            bg, fg = "#e2e8f0", "#475569"
        return f'<span class="badge" style="background:{bg};color:{fg};">{html.escape(code)}</span>'

    sorted_ips = sorted(data["ip_profile"].items(), key=lambda kv: (-kv[1]["alerts"], -kv[1]["req"]))
    ip_rows = ""
    for ip, info in sorted_ips:
        ban_cnt = data["banned_ip_counter"].get(ip, 0)
        role = "高風險攻擊者（已封鎖）" if ban_cnt > 0 else ("可疑異常來源" if info["alerts"] >= 3 else "正常使用者")
        top_tags = " ".join(badge(t) for t, _ in info["tags"].most_common(3)) or "-"
        ip_rows += (
            f"<tr><td><code>{html.escape(ip)}</code></td><td>{info['req']}</td>"
            f"<td>{info['alerts']}</td><td>{info['auth_ok']}</td><td>{ban_cnt}</td>"
            f"<td>{top_tags}</td><td>{badge(role)}</td></tr>"
        )
    if not ip_rows:
        ip_rows = '<tr><td colspan="7" class="empty">尚無來源 IP 紀錄</td></tr>'

    status_rows = "".join(
        f"<tr><td>{status_badge(code)}</td><td>{cnt}</td></tr>"
        for code, cnt in sorted(data["status_counter"].items())
    ) or '<tr><td colspan="2" class="empty">尚無 HTTP 請求紀錄</td></tr>'

    path_rows = "".join(
        f"<tr><td><code>{html.escape(path)}</code></td><td>{status_badge(code)}</td><td>{cnt}</td></tr>"
        for (path, code), cnt in data["path_status_counter"].most_common(15)
    ) or '<tr><td colspan="3" class="empty">尚無目錄存取紀錄</td></tr>'

    f2b_rows = "".join(
        f"<tr><td>{html.escape(a['time'])}</td><td><code>{html.escape(a['jail'])}</code></td>"
        f"<td>{badge(a['action'])}</td><td><code>{html.escape(a['ip'])}</code></td></tr>"
        for a in data["f2b_actions"]
    ) or '<tr><td colspan="4" class="empty">尚無 Fail2ban 封鎖或解封紀錄</td></tr>'

    sec_rows = "".join(
        f"<tr><td>{html.escape(e['time'])}</td><td><code>{html.escape(e['ip'])}</code></td>"
        f"<td>{badge(e['tag'])}</td><td><code>{html.escape(e['extra'])}</code></td></tr>"
        for e in data["security_events"][-40:]
    ) or '<tr><td colspan="4" class="empty">尚無安全事件明細</td></tr>'

    rec_items = "".join(f"<li>{html.escape(r)}</li>" for r in data["recommendations"])

    return f"""<!DOCTYPE html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>mini-sec-loop v2 資安事件異常分析報告</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Noto Sans TC", sans-serif; background: #f8fafc; color: #1e293b; margin: 0; padding: 24px; line-height: 1.6; }}
  .container {{ max-width: 1120px; margin: 0 auto; }}
  header {{ background: #0f172a; color: #f8fafc; padding: 24px 28px; border-radius: 12px; margin-bottom: 24px; }}
  header h1 {{ margin: 0 0 8px 0; font-size: 24px; }}
  .meta {{ font-size: 14px; color: #94a3b8; }}
  .kpi-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 16px; margin-bottom: 24px; }}
  .kpi {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 18px 20px; box-shadow: 0 1px 2px rgba(0,0,0,0.04); }}
  .kpi .label {{ font-size: 13px; color: #64748b; margin-bottom: 6px; }}
  .kpi .value {{ font-size: 28px; font-weight: 700; color: #0f172a; }}
  .kpi.alert .value {{ color: #b91c1c; }}
  .kpi.ban .value {{ color: #1d4ed8; }}
  .grid-2 {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(420px, 1fr)); gap: 20px; margin-bottom: 20px; }}
  .card {{ background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 20px; margin-bottom: 20px; box-shadow: 0 1px 2px rgba(0,0,0,0.04); }}
  .card h2 {{ margin: 0 0 14px 0; font-size: 17px; color: #0f172a; border-bottom: 1px solid #e2e8f0; padding-bottom: 8px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
  th, td {{ text-align: left; padding: 9px 10px; border-bottom: 1px solid #f1f5f9; }}
  th {{ background: #f8fafc; color: #475569; font-weight: 600; }}
  code {{ background: #f1f5f9; padding: 2px 6px; border-radius: 4px; font-family: Consolas, Monaco, monospace; font-size: 13px; word-break: break-all; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 600; margin-right: 4px; }}
  .empty {{ text-align: center; color: #94a3b8; padding: 16px; }}
  ul.recs {{ margin: 0; padding-left: 20px; }}
  ul.recs li {{ margin-bottom: 8px; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>mini-sec-loop v2 資安事件異常分析報告</h1>
    <div class="meta">產出時間：{html.escape(data['generated_at'])} ｜ 觀測區間：{html.escape(data['time_range'])}</div>
  </header>

  <div class="kpi-grid">
    <div class="kpi"><div class="label">總記錄事件數</div><div class="value">{data['total_events']}</div></div>
    <div class="kpi"><div class="label">HTTP 請求總數</div><div class="value">{data['total_requests']}</div></div>
    <div class="kpi alert"><div class="label">安全告警總數</div><div class="value">{data['total_alerts']}</div></div>
    <div class="kpi ban"><div class="label">Fail2ban 封鎖 IP 數</div><div class="value">{len(data['banned_ip_counter'])}</div></div>
  </div>

  <div class="card">
    <h2>多 IP 來源行為與風險分類</h2>
    <table>
      <thead><tr><th>來源 IP</th><th>總請求</th><th>異常告警</th><th>成功登入</th><th>被封鎖</th><th>主要事件特徵</th><th>風險判定</th></tr></thead>
      <tbody>{ip_rows}</tbody>
    </table>
  </div>

  <div class="grid-2">
    <div class="card">
      <h2>HTTP 狀態碼分佈</h2>
      <table>
        <thead><tr><th>狀態碼</th><th>次數</th></tr></thead>
        <tbody>{status_rows}</tbody>
      </table>
    </div>
    <div class="card">
      <h2>目錄偵查與熱門路徑（Top 15）</h2>
      <table>
        <thead><tr><th>存取路徑</th><th>狀態碼</th><th>次數</th></tr></thead>
        <tbody>{path_rows}</tbody>
      </table>
    </div>
  </div>

  <div class="card">
    <h2>Fail2ban 多層次封鎖 / 解封時間軸</h2>
    <table>
      <thead><tr><th>時間</th><th>觸發 Jail</th><th>動作</th><th>來源 IP</th></tr></thead>
      <tbody>{f2b_rows}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>安全事件明細（最近 40 筆）</h2>
    <table>
      <thead><tr><th>時間</th><th>來源 IP</th><th>事件類型</th><th>詳細資訊 / Payload</th></tr></thead>
      <tbody>{sec_rows}</tbody>
    </table>
  </div>

  <div class="card">
    <h2>動態分析與修補建議</h2>
    <ul class="recs">{rec_items}</ul>
  </div>
</div>
</body>
</html>
"""


def main():
    events = parse_access_log(ACCESS_LOG)
    f2b_actions = parse_fail2ban_log(FAIL2BAN_LOG)
    data = analyze_data(events, f2b_actions)

    report_md = build_report_markdown(data)
    report_html = build_report_html(data)

    os.makedirs(REPORT_DIR, exist_ok=True)
    md_path = os.path.join(REPORT_DIR, "security_report.md")
    html_path = os.path.join(REPORT_DIR, "security_report.html")

    with open(md_path, "w", encoding="utf-8") as f:
        f.write(report_md)
    with open(html_path, "w", encoding="utf-8") as f:
        f.write(report_html)

    print(f"報告已輸出：\n  - {md_path}\n  - {html_path}")


if __name__ == "__main__":
    main()
