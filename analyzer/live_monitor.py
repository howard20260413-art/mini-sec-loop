"""
輕量化即時日誌監控（取代 ELK/Splunk）— 類似 tail -f，但針對事件類型上色高亮。
執行方式（在專案根目錄）：
    python analyzer/live_monitor.py
"""
import os
import time

ACCESS_LOG = os.environ.get("ACCESS_LOG", "logs/access.log")

COLOR = {
    "AUTH_FAIL": "\033[93m",       # 黃：登入失敗
    "SQLI_ATTEMPT": "\033[91m",    # 紅：SQLi 嘗試
    "SENSITIVE_SCAN": "\033[95m",  # 紫紅：敏感路徑探測
    "AUTH_OK": "\033[92m",         # 綠：登入成功
    "RESET": "\033[0m",
}


def follow(path):
    """模擬 tail -f：持續讀取檔案末端新增的內容。"""
    with open(path, "r", encoding="utf-8", errors="ignore") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.3)
                continue
            yield line


def colorize(line: str) -> str:
    for key, color in COLOR.items():
        if key != "RESET" and key in line:
            return f"{color}{line.strip()}{COLOR['RESET']}"
    return line.strip()


def main():
    if not os.path.exists(ACCESS_LOG):
        os.makedirs(os.path.dirname(ACCESS_LOG) or ".", exist_ok=True)
        open(ACCESS_LOG, "a").close()

    print(f"[live_monitor] 監看中：{ACCESS_LOG}（Ctrl+C 結束）")
    try:
        for line in follow(ACCESS_LOG):
            print(colorize(line))
    except KeyboardInterrupt:
        print("\n[live_monitor] 已停止監看")


if __name__ == "__main__":
    main()
