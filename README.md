# mini-sec-loop

迷你攻防演練與自動封鎖防禦閉環（紅隊攻擊 → 日誌監控 → Fail2ban 自動封鎖 → 異常分析報告）

一個為資安工程師職缺面試設計的輕量化小作品：不依賴 ELK / Splunk 等重型套件，
改用「容器化靶機 + 純 Python 標準函式庫寫的攻擊腳本 / 監控 / 報告產生器」，
可在筆電上 3～5 分鐘內完整演示一次紅隊攻擊到藍隊自動防禦的閉環。

## 1. 架構總覽

```
[ red-attacker 攻擊機容器 ]
   │  (1) 埠掃描 / 目錄偵查 / 登入暴力破解 / SQLi 測試
   ▼
[ blue-target 靶機容器：FastAPI 個人網站 + Fail2ban ]
   │  (2) 寫入 access.log（含 AUTH_FAIL / SQLI_ATTEMPT 等事件）
   │      Fail2ban 偵測到異常 → 自動以 iptables 封鎖來源 IP
   ▼
[ ./logs 共享 Volume：access.log / fail2ban.log ]
   │  (3) 分析
   ▼
[ analyzer：live_monitor.py 即時監看 / generate_report.py 產出報告 ]
   │
   ▼
[ security_report.md / security_report.html ]
```

兩個服務跑在同一個自訂 bridge 網路 `sec-net`（172.28.0.0/16），
固定 IP 方便在日誌與報告中清楚指認「誰是攻擊者」。

## 2. 專案結構

```
mini-sec-loop/
├── README.md
├── docker-compose.yml
├── .github/workflows/docker-publish.yml   # 自動建置並推送映像檔到 GHCR
├── target/                                 # 靶機容器
│   ├── Dockerfile
│   ├── app.py                              # FastAPI 個人網站 + /login + /search
│   ├── jail.local                          # Fail2ban 規則
│   ├── filter.d/web-auth.conf              # 自訂過濾規則
│   ├── entrypoint.sh
│   └── requirements.txt
├── attacker/                               # 攻擊機容器
│   ├── Dockerfile
│   └── attack_suite.py                     # 純標準庫寫的選單式攻擊工具
├── analyzer/                               # 監控與報告（在 host 端執行，不需另外容器化）
│   ├── live_monitor.py
│   └── generate_report.py
└── logs/                                   # 共享日誌掛載點（git 不追蹤 *.log）
```

## 3. 一鍵啟動（本機建置）

```bash
git clone https://github.com/<你的帳號>/mini-sec-loop.git
cd mini-sec-loop
docker compose up -d --build
```

啟動後：

- 靶機網站：http://localhost:8000
- 攻擊機互動選單：
  ```bash
  docker exec -it red-attacker python3 attack_suite.py
  ```

### 直接拉取 GHCR 映像檔（免編譯）

GitHub Actions 會在 push 到 `main` 或打 tag 時自動建置並推送到：

```
ghcr.io/<你的帳號>/mini-sec-target:latest
ghcr.io/<你的帳號>/mini-sec-attacker:latest
```

把 `docker-compose.yml` 裡的 `build:` 換成對應的 `image:` 即可免編譯直接啟動。

## 4. 面試現場 3～5 分鐘 Demo 腳本

1. **啟動環境**：`docker compose up -d`，說明容器化、一鍵重現的設計。
2. **（可選）開啟即時監控**：另開一個終端機
   ```bash
   python3 analyzer/live_monitor.py
   ```
3. **紅隊視角攻擊**：進入攻擊機容器，選擇選單選項 `5`（一鍵全自動攻防演示），
   依序跑埠掃描 → 目錄偵查 → 登入暴力破解 → SQLi 探測。
4. **藍隊視角防禦**：講解當暴力破解在 60 秒內失敗滿 3 次後，
   Fail2ban 自動把攻擊機 IP 加入 iptables 封鎖名單，之後的請求會變成
   `Connection refused / timeout`。
5. **產出異常分析報告**：
   ```bash
   python3 analyzer/generate_report.py
   ```
   打開 `logs/security_report.html`，講解事件統計、攻擊來源排行榜、
   封鎖紀錄與對應的修補建議。

建議另外用 OBS 錄一段 2 分鐘無聲操作影片當離線備案，避免面試現場網路或環境出狀況。

## 5. 技術選型與限制（為什麼不用 ELK/Splunk）

單人開發、筆電現場展示，優先考慮「啟動快、資源輕、程式碼好解釋」：

- 攻擊腳本只用 `socket` / `urllib`（標準庫），刻意不用 `requests`、`nmap`，
  確保面試官看程式碼時能一眼看懂每個攻擊手法的底層原理。
- 日誌監控 / 報告產生器只用 `re`、`collections.Counter`、`datetime`、`os`，
  不依賴 pandas 等套件，降低環境相依性。
- 犧牲掉 Kibana 等視覺化儀表板的美觀度，換取「開機秒開、不佔記憶體」。

## 6. 開發痛點與排查紀錄（避坑指南）

| 痛點 | 原因 | 解法 |
|---|---|---|
| 容器內 Fail2ban 無法執行封鎖 | Docker 預設隔離網路權限，容器內跑 `iptables` 會 `Permission denied` | 在 `docker-compose.yml` 的 `blue-target` 加上 `cap_add: [NET_ADMIN, NET_RAW]`，並確認 `jail.local` 的 `action` 使用 `iptables-multiport` |
| 容器啟動後 Fail2ban 沒跟著跑 | 容器預設只前景執行一個指令，直接啟動 FastAPI 的話 Fail2ban 不會自動啟動 | 寫 `entrypoint.sh`，先 `service fail2ban start`，再 `exec uvicorn ...` |
| 過濾規則抓不到 FastAPI 日誌 | Fail2ban 預設只看 `/var/log/auth.log`（SSH），不會自動看自訂網站日誌 | 讓 `app.py` 寫出固定格式 `[TAG] time=... ip=...`，並撰寫對應 `filter.d/web-auth.conf`；用 `fail2ban-regex /var/log/app/access.log /etc/fail2ban/filter.d/web-auth.conf` 離線測試是否命中 |
| `fail2ban.log` 看不到封鎖紀錄 | 預設 `logtarget` 是容器內的 `/var/log/fail2ban.log`，沒有掛到共享 volume | 在 `jail.local` 的 `[DEFAULT]` 區塊設定 `logtarget = /var/log/app/fail2ban.log`，一併掛到 `./logs` |

### 實測時真正遇到的兩個 bug（面試可以直接拿來講的排查案例）

1. **`logtarget` 設定放錯檔案，導致完全看不到任何除錯訊息**
   `logtarget` / `loglevel` 其實屬於 `fail2ban.conf` / `fail2ban.local` 這一類「控制 Fail2ban 程式本身行為」的設定，
   和 `jail.conf` / `jail.local`（控制各個 jail 規則）是分開的兩種設定檔。一開始誤把 `logtarget` 寫進
   `jail.local` 的 `[DEFAULT]`，造成它完全沒生效，Fail2ban 仍把自己的 log 寫到容器內建、沒掛 volume 的
   `/var/log/fail2ban.log`，導致 `./logs/fail2ban.log` 永遠是空的——連「有沒有錯誤」都看不到。
   **解法**：另外建立 `target/fail2ban.local`，把 `logtarget` / `loglevel` 寫在正確的檔案裡。

2. **`backend = auto` 自動選到 `systemd`（監看 journal），而不是讀 `logpath` 指定的檔案**
   把 `fail2ban.log` 真正掛出來之後才發現，`web-auth` 這個 jail 啟動時被記錄成
   `Jail 'web-auth' uses systemd {}`，代表它其實在等 systemd journal 裡出現對應訊息，
   但 FastAPI 是直接寫檔案，根本不會進 journal，所以不管怎麼攻擊，`Total failed` 永遠是 0。
   **解法**：在 `jail.local` 明確指定 `backend = polling`，強制改成檔案輪詢，不讓 `auto` 自動誤判。
   修正後 log 會顯示 `Jail 'web-auth' uses poller {}` / `Initiated 'polling' backend`，
   接著就能看到 `Found <IP>` 與 `Ban <IP>` 正常出現。

3. **IP 明明已經被 Ban，攻擊機卻還是連得上**
   `fail2ban-client status web-auth` 顯示 `Banned IP list` 已經有攻擊機的 IP，
   但實際重跑攻擊腳本仍然正常回應，完全沒有被擋。原因出在 `action` 設定的
   `port="http,https"`：這個參數決定的是「哪個目的地埠的流量要被導去跟封鎖清單比對」，
   對應到 `iptables -I INPUT -p tcp -m multiport --dports http,https -j f2b-web-auth`，
   也就是只攔截 80 / 443 埠。但 FastAPI 實際監聽的是 **8000** 埠，導致封包根本不會
   被導進封鎖用的 chain 去比對，IP 雖然「有被記錄成已封鎖」，卻完全沒有攔截效果。
   **解法**：把 `action` 裡的 `port` 改成實際服務的埠號（`port="8000"`），
   而不是沿用教學範例裡常見的 `http,https`。

> 這三個問題的共通點：**設定「看起來」寫對了、容器也正常啟動，甚至連 `Banned IP list`
> 都顯示正確，但實際效果卻是沒生效的**。必須先確保「能看到真正的除錯訊息」、
> 再逐一核對每個參數是否真的對應到實際環境（埠號、檔案路徑、backend），
> 而不是一路用猜的——這正是面試時可以強調的排查邏輯，而不只是
> 「照著教學打完指令就會動」。

## 7. V2 規劃（面試結尾可主動提）

- **V2.1 AI 輔助日誌判讀**：把 `generate_report.py` 擷取出的異常片段送進本地端
  LLM（如 Ollama + Qwen），自動產出白話威脅摘要、風險等級與客製化修補建議。
- **V2.2 動態情資聯防**：比對外部惡意 IP 清單，並把高風險特徵匯出為
  FortiGate / Nginx 防護規則。
- **V2.3 輕量 Web 儀表板**：把終端機監控升級成單頁視覺化頁面，
  即時顯示攻擊趨勢折線圖與封鎖狀態。

## 8. 授權

本專案僅作為求職 Demo 與學習用途，請勿對非自己管理的系統執行其中的攻擊腳本。
