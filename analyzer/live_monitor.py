"""
輕量化即時日誌監控（取代 ELK/Splunk）— 同時即時監看 access.log 與 fail2ban.log
執行方式（在專案根目錄）：
    python analyzer/live_monitor.py
"""
import os
import time

ACCESS_LOG = os.environ.get("ACCESS_LOG", "logs/access.log")
FAIL2BAN_LOG = os.environ.get("FAIL2BAN_LOG", "logs/fail2ban.log")

COLOR = {
    "AUTH_FAIL": "\033[93m",       # 黃：登入失敗
    "SQLI_ATTEMPT": "\033[91m",    # 紅：SQLi 嘗試
    "XSS_ATTEMPT": "\033[91m",     # 紅：XSS 嘗試
    "PATH_TRAVERSAL": "\033[91m",  # 紅：路徑遍歷
    "DDOS_FLOOD": "\033[91m",      # 紅：DDoS 洪水
    "SENSITIVE_SCAN": "\033[95m",  # 紫紅：敏感路徑探測
    "AUTH_OK": "\033[92m",         # 綠：登入成功
    "F2B_BAN": "\033[1;97;41m",    # 紅底白字粗體：Fail2ban 封鎖
    "F2B_UNBAN": "\033[96m",       # 青：Fail2ban 解封
    "RESET": "\033[0m",
}


def ensure_file(path: str):
    if not os.path.exists(path):
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        open(path, "a", encoding="utf-8").close()


def colorize_access(line: str) -> str:
    text = line.strip()
    for key in ("SQLI_ATTEMPT", "XSS_ATTEMPT", "PATH_TRAVERSAL", "DDOS_FLOOD", "AUTH_FAIL", "SENSITIVE_SCAN", "AUTH_OK"):
        if f"[{key}]" in text:
            return f"{COLOR[key]}{text}{COLOR['RESET']}"
    return text


def format_f2b(line: str):
    text = line.strip()
    if " NOTICE " in text and " Ban " in text:
        return f"{COLOR['F2B_BAN']}[FAIL2BAN] {text}{COLOR['RESET']}"
    if " NOTICE " in text and " Unban " in text:
        return f"{COLOR['F2B_UNBAN']}[FAIL2BAN] {text}{COLOR['RESET']}"
    return None


def main():
    ensure_file(ACCESS_LOG)
    ensure_file(FAIL2BAN_LOG)

    print(f"[live_monitor] 同時監看中：\n  - {ACCESS_LOG}\n  - {FAIL2BAN_LOG}\n（Ctrl+C 結束）")

    f_acc = open(ACCESS_LOG, "r", encoding="utf-8", errors="ignore")
    f_f2b = open(FAIL2BAN_LOG, "r", encoding="utf-8", errors="ignore")
    f_acc.seek(0, os.SEEK_END)
    f_f2b.seek(0, os.SEEK_END)

    try:
        while True:
            had_output = False

            # 若檔案被重建或清空（例如 docker 重啟清檔），自動重設讀取位置
            if os.path.exists(ACCESS_LOG) and os.path.getsize(ACCESS_LOG) < f_acc.tell():
                f_acc.seek(0)
            if os.path.exists(FAIL2BAN_LOG) and os.path.getsize(FAIL2BAN_LOG) < f_f2b.tell():
                f_f2b.seek(0)

            while True:
                line = f_acc.readline()
                if not line:
                    break
                print(colorize_access(line), flush=True)
                had_output = True

            while True:
                line = f_f2b.readline()
                if not line:
                    break
                formatted = format_f2b(line)
                if formatted:
                    print(formatted, flush=True)
                    had_output = True

            if not had_output:
                time.sleep(0.25)
    except KeyboardInterrupt:
        print("\n[live_monitor] 已停止監看")
    finally:
        f_acc.close()
        f_f2b.close()


if __name__ == "__main__":
    main()
