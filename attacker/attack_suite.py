"""
red-attacker 攻擊機容器 — 純 Python 標準函式庫撰寫的多 IP 紅隊攻防模擬工具箱
透過 http.client.HTTPConnection(..., source_address=(ip, 0)) 綁定不同真實來源 IP，
不依賴第三方套件，方便面試現場逐行講解網路層與應用層攻防原理。
"""
import concurrent.futures
import http.client
import socket
import sys
import threading
import time
import urllib.parse

TARGET_HOST = "blue-target"
TARGET_PORT = 8000

# 多角色真實來源 IP（由 entrypoint.sh 透過 IP Aliasing 綁定於 eth0）
IP_RECON_BRUTE = "172.28.0.20"   # 偵查與暴力破解攻擊者
IP_WEB_ATTACK  = "172.28.0.21"   # SQLi / XSS / 路徑遍歷攻擊者
IP_DDOS_BOT    = "172.28.0.22"   # DDoS / HTTP Flood 攻擊者
IP_NORMAL_USER = "172.28.0.30"   # 正常合法使用者

COMMON_PORTS = [21, 22, 23, 25, 80, 443, 3306, 8000, 8080]
DIR_WORDLIST = [
    "robots.txt", "health", "api", "login",
    "admin", "backup", ".env", "config", ".git",
    "wp-admin", "test", "uploads",
]
PASSWORD_LIST = ["123456", "password", "admin123", "root", "qwerty", "P@ssw0rd123"]
SQLI_PAYLOADS = ["' OR '1'='1", "admin'--", "' UNION SELECT NULL--", "1; DROP TABLE users;--"]
XSS_PAYLOADS = ["<script>alert(1)</script>", "<img src=x onerror=alert('xss')>", "javascript:alert(document.cookie)"]
TRAVERSAL_PAYLOADS = ["../../etc/passwd", "../../../etc/shadow", "..\\..\\windows\\win.ini"]


def send_http(method: str, path: str, src_ip: str = None, body: str = None, headers: dict = None, timeout: float = 2.0):
    """使用指定來源 IP 發送單次 HTTP 請求，停用自動重導向以保留真實狀態碼。"""
    src = (src_ip, 0) if src_ip else None
    conn = http.client.HTTPConnection(TARGET_HOST, TARGET_PORT, timeout=timeout, source_address=src)
    try:
        req_headers = headers.copy() if headers else {}
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        resp.read()
        return resp.status, dict(resp.getheaders())
    finally:
        conn.close()


def port_scan(src_ip: str = IP_RECON_BRUTE):
    print(f"\n[*] 基礎埠掃描（模擬 Nmap）來源={src_ip} → {TARGET_HOST}")
    for port in COMMON_PORTS:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.4)
        try:
            s.bind((src_ip, 0))
        except OSError:
            pass
        t0 = time.time()
        try:
            result = s.connect_ex((TARGET_HOST, port))
        except socket.gaierror as e:
            print(f"    [!] 無法解析目標主機 {TARGET_HOST}（請確認 blue-target 容器正在執行中）：{e}")
            s.close()
            return
        elapsed = time.time() - t0
        if result == 0:
            status = "OPEN"
        elif elapsed >= 0.35:
            status = "filtered (防火牆 DROP 攔截)"
        else:
            status = "closed"
        print(f"    port {port:<5} -> {status}")
        s.close()


def dir_scan(src_ip: str = IP_RECON_BRUTE):
    print(f"\n[*] 網頁目錄偵查（模擬 Dirb / Gobuster）來源={src_ip}")
    for word in DIR_WORDLIST:
        path = f"/{word}"
        try:
            code, hdrs = send_http("GET", path, src_ip=src_ip)
            if code in (301, 302, 307, 308):
                loc = hdrs.get("location") or hdrs.get("Location", "")
                print(f"    http://{TARGET_HOST}:{TARGET_PORT}{path:<14} -> {code} (Redirect -> {loc})")
            elif code == 403:
                print(f"    http://{TARGET_HOST}:{TARGET_PORT}{path:<14} -> {code} (Forbidden - 敏感路徑)")
            elif code == 200:
                print(f"    http://{TARGET_HOST}:{TARGET_PORT}{path:<14} -> {code} (OK)")
            else:
                print(f"    http://{TARGET_HOST}:{TARGET_PORT}{path:<14} -> {code}")
        except Exception as e:
            print(f"    http://{TARGET_HOST}:{TARGET_PORT}{path:<14} -> 連線失敗 ({e})")
        time.sleep(0.1)


def brute_force(src_ip: str = IP_RECON_BRUTE):
    print(f"\n[*] 登入暴力破解（Brute Force）來源={src_ip} → /login")
    for i, pwd in enumerate(PASSWORD_LIST, 1):
        body = urllib.parse.urlencode({"username": "admin", "password": pwd})
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        try:
            code, _ = send_http("POST", "/login", src_ip=src_ip, body=body, headers=headers)
            print(f"    嘗試 #{i} 密碼={pwd:<14} -> HTTP {code}")
        except Exception as e:
            print(f"    嘗試 #{i} 密碼={pwd:<14} -> 連線失敗，已被 Fail2ban 封鎖：{e}")
            break
        time.sleep(0.35)


def sqli_probe(src_ip: str = IP_WEB_ATTACK):
    print(f"\n[*] SQL 注入特徵探測（SQLi Probe）來源={src_ip} → /search")
    for payload in SQLI_PAYLOADS:
        q = urllib.parse.urlencode({"q": payload})
        try:
            code, _ = send_http("GET", f"/search?{q}", src_ip=src_ip)
            print(f"    payload={payload!r:<28} -> HTTP {code}")
        except Exception as e:
            print(f"    payload={payload!r:<28} -> 連線失敗，已被 Fail2ban 封鎖：{e}")
            break
        time.sleep(0.35)


def xss_probe(src_ip: str = IP_WEB_ATTACK):
    print(f"\n[*] XSS 跨站腳本探測（XSS Probe）來源={src_ip} → /search")
    for payload in XSS_PAYLOADS:
        q = urllib.parse.urlencode({"q": payload})
        try:
            code, _ = send_http("GET", f"/search?{q}", src_ip=src_ip)
            print(f"    payload={payload!r:<36} -> HTTP {code}")
        except Exception as e:
            print(f"    payload={payload!r:<36} -> 連線失敗，已被 Fail2ban 封鎖：{e}")
            break
        time.sleep(0.35)


def path_traversal_probe(src_ip: str = IP_WEB_ATTACK):
    print(f"\n[*] 路徑遍歷攻擊（Path Traversal / LFI，零容忍 1 次即封鎖）來源={src_ip} → /download")
    for payload in TRAVERSAL_PAYLOADS:
        q = urllib.parse.urlencode({"file": payload})
        try:
            code, _ = send_http("GET", f"/download?{q}", src_ip=src_ip)
            print(f"    file={payload!r:<28} -> HTTP {code}")
        except Exception as e:
            print(f"    file={payload!r:<28} -> 連線失敗，已被 web-critical 封鎖：{e}")
            break
        time.sleep(0.8)


def ddos_flood(src_ip: str = IP_DDOS_BOT, total_requests: int = 80, workers: int = 12):
    print(f"\n[*] HTTP Flood / DDoS 壓力攻擊 來源={src_ip}（併發 {workers} 執行緒，共 {total_requests} 請求）")
    stats = {"200": 0, "429": 0, "blocked_or_dropped": 0}
    lock = threading.Lock()

    def worker(_):
        try:
            code, _ = send_http("GET", "/", src_ip=src_ip, timeout=1.0)
            with lock:
                if code == 200:
                    stats["200"] += 1
                elif code == 429:
                    stats["429"] += 1
                else:
                    stats["blocked_or_dropped"] += 1
        except Exception:
            with lock:
                stats["blocked_or_dropped"] += 1

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        list(ex.map(worker, range(total_requests)))

    print(f"    結果統計 -> 正常回應(200): {stats['200']} | 應用層限流(429): {stats['429']} | 防火牆丟棄/Fail2ban封鎖: {stats['blocked_or_dropped']}")
    if stats["429"] > 0 or stats["blocked_or_dropped"] > 0:
        print("    [✓] 雙層防護生效：iptables 速率限制與應用層/Fail2ban 成功攔截高頻洪水流量。")


def normal_login_test(src_ip: str = IP_NORMAL_USER):
    """模擬正常使用者（172.28.0.30）輸錯 2 次密碼後第 3 次成功登入，驗證不誤殺。"""
    print(f"\n[*] 正常使用者登入測試（2 次失敗後成功）來源={src_ip} → /login")
    attempts = [
        ("admin", "wrongpass1", "錯誤密碼 #1"),
        ("admin", "wrongpass2", "錯誤密碼 #2"),
        ("admin", "P@ssw0rd123", "正確密碼 #3"),
    ]
    success = False
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    for i, (user, pwd, label) in enumerate(attempts, 1):
        body = urllib.parse.urlencode({"username": user, "password": pwd})
        try:
            code, _ = send_http("POST", "/login", src_ip=src_ip, body=body, headers=headers)
            if code == 200:
                print(f"    嘗試 #{i} ({label}) -> HTTP {code} (登入成功)")
                success = True
            else:
                print(f"    嘗試 #{i} ({label}) -> HTTP {code} (驗證失敗)")
        except Exception as e:
            print(f"    嘗試 #{i} ({label}) -> 連線失敗：{e}")
            break
        time.sleep(0.5)

    if success:
        print(f"    [✓] 驗證通過：正常使用者 {src_ip} 失敗 2 次未達門檻，第 3 次順利登入且完全不受其他攻擊 IP 封鎖影響。")
    else:
        print("    [!] 測試未完成登入，請確認服務狀態或 Fail2ban 封鎖名單。")


def auto_all_simple():
    """保留原本簡易版的一鍵全自動攻防演示（單一 IP 依序執行基礎四項）。"""
    print(f"\n[*] 簡易一鍵全自動攻防演示（來源={IP_RECON_BRUTE}）")
    port_scan(IP_RECON_BRUTE)
    dir_scan(IP_RECON_BRUTE)
    brute_force(IP_RECON_BRUTE)
    sqli_probe(IP_RECON_BRUTE)


def multi_ip_realistic_simulation():
    """真實情境混合模擬：正常使用者持續瀏覽與登入，同時 3 組獨立攻擊者 IP 並行發動不同攻擊。"""
    print("\n================ 真實多 IP 混合攻防模擬 ================")
    print(f"  正常使用者 : {IP_NORMAL_USER} (持續正常瀏覽 / 正常登入)")
    print(f"  攻擊者 A   : {IP_RECON_BRUTE} (目錄偵查 + 暴力破解)")
    print(f"  攻擊者 B   : {IP_WEB_ATTACK} (SQLi + XSS + 路徑遍歷)")
    print(f"  攻擊者 C   : {IP_DDOS_BOT} (HTTP Flood / DDoS)")
    print("========================================================")

    stop_event = threading.Event()
    normal_ok = [0]
    normal_fail = [0]

    def normal_traffic_loop():
        while not stop_event.is_set():
            try:
                code, _ = send_http("GET", "/health", src_ip=IP_NORMAL_USER, timeout=1.5)
                if code == 200:
                    normal_ok[0] += 1
                else:
                    normal_fail[0] += 1
            except Exception:
                normal_fail[0] += 1
            time.sleep(0.8)

    bg_user = threading.Thread(target=normal_traffic_loop, daemon=True)
    bg_user.start()

    try:
        dir_scan(IP_RECON_BRUTE)
        brute_force(IP_RECON_BRUTE)
        sqli_probe(IP_WEB_ATTACK)
        xss_probe(IP_WEB_ATTACK)
        path_traversal_probe(IP_WEB_ATTACK)
        ddos_flood(IP_DDOS_BOT, total_requests=70, workers=10)
        time.sleep(1.5)
        normal_login_test(IP_NORMAL_USER)
    finally:
        stop_event.set()
        bg_user.join(timeout=2)

    print(f"\n[*] 混合模擬摘要：攻擊期間正常使用者 ({IP_NORMAL_USER}) 背景請求成功 {normal_ok[0]} 次 / 失敗 {normal_fail[0]} 次。")
    print("[*] 可執行 `docker exec -it blue-target fail2ban-client status` 檢視各個 jail 的封鎖成效。")


MENU = f"""
================= 紅隊多 IP 攻防工具箱 (mini-sec-loop v2) =================
  角色 IP 配置：偵查/暴破={IP_RECON_BRUTE} | Web弱點={IP_WEB_ATTACK} | DDoS={IP_DDOS_BOT} | 正常用戶={IP_NORMAL_USER}
---------------------------------------------------------------------------
1.  基礎埠掃描             (Port Scan — 驗證常駐防火牆 DROP)
2.  網頁目錄偵查           (Dir Scan — 200 / 302 / 403 / 404)
3.  登入暴力破解           (Brute Force — 來源 {IP_RECON_BRUTE})
4.  SQL 注入特徵探測       (SQLi Probe — 來源 {IP_WEB_ATTACK})
5.  一鍵全自動攻防演示     (簡易單 IP 版：埠掃描→目錄→暴破→SQLi)
6.  登入成功測試           (2 錯 1 對 — 來源 {IP_NORMAL_USER})
7.  XSS 跨站腳本探測       (XSS Probe — 來源 {IP_WEB_ATTACK})
8.  路徑遍歷攻擊測試       (Path Traversal — 零容忍 1 次即封鎖)
9.  HTTP Flood / DDoS 攻擊 (多執行緒高頻流量 — 來源 {IP_DDOS_BOT})
10. 真實多 IP 混合攻防模擬 (背景正常流量 + 3 組攻擊者並行演練)
0.  離開
===========================================================================
"""


def main():
    while True:
        print(MENU)
        choice = input("請選擇動作: ").strip()
        if choice == "1":
            port_scan()
        elif choice == "2":
            dir_scan()
        elif choice == "3":
            brute_force()
        elif choice == "4":
            sqli_probe()
        elif choice == "5":
            auto_all_simple()
        elif choice == "6":
            normal_login_test()
        elif choice == "7":
            xss_probe()
        elif choice == "8":
            path_traversal_probe()
        elif choice == "9":
            ddos_flood()
        elif choice == "10":
            multi_ip_realistic_simulation()
        elif choice == "0":
            sys.exit(0)
        else:
            print("無效選項，請重新輸入")


if __name__ == "__main__":
    main()
