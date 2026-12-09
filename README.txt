# 專案說明文件：mini-sec-loop v2 多 IP 紅藍隊攻防與雙層自動化防禦系統

## 1. 專案簡介與動機

**mini-sec-loop** 是一套以 Docker 容器建構的輕量化資安攻防演練平台，完整實作「**多來源攻擊模擬 → 常駐防火牆限流 → 應用層偵測 → 多層次自動封鎖 → 即時雙日誌監控與動態稽核報告**」的資安維運閉環。

多數企業級 SIEM（如 ELK、Splunk）部署門檻高、資源消耗大，不易在個人電腦上快速驗證完整攻防鏈。本專案以純 Python 標準庫搭配 Linux 原生防禦機制（`iptables` + `Fail2ban`），在隔離的容器內網中即可於 3～5 分鐘內展示貼近真實網路環境的攻防對抗，並正面驗證「**精準攔截惡意流量、同時維持正常使用者服務可用性（零誤殺）**」的防禦成效[cite: 2, 9, 26]。

---

## 2. 系統架構與技術堆疊

系統運行於固定網段（`172.28.0.0/16`）的隔離虛擬網路中。紅隊容器透過 **IP Aliasing** 在單一容器內綁定 4 組真實獨立 IP 模擬不同角色，藍隊容器則部署「常駐基礎防火牆 + 應用層偵測 + 多層次 Fail2ban」的縱深防禦架構[cite: 26]。

```text
[紅隊多 IP 攻擊機 red-attacker]
   ├── 172.28.0.20 (偵查 / 暴力破解)
   ├── 172.28.0.21 (SQLi / XSS / 路徑遍歷)
   ├── 172.28.0.22 (多執行緒 HTTP Flood / DDoS)
   └── 172.28.0.30 (正常合法使用者 — 驗證無誤殺)
          │
          ▼
[藍隊靶機 blue-target (172.28.0.10:8000)]
   ├── Layer 4 常駐防火牆 (iptables)：預設 DROP、僅放行 TCP 8000、hashlimit 連線限流
   ├── Layer 7 Web 服務 (FastAPI) ：多狀態碼端點、OWASP 攻擊偵測、滑動視窗限流 (HTTP 429)
   └── 多層次 Fail2ban (polling)  ：web-auth / web-critical / web-ddos 分級動態封鎖
          │
          ▼  透過 Volume 即時同步日誌至主機 (./logs/)
[監控與分析模組 analyzer]
   ├── live_monitor.py    ──▶ 同時監看 access.log + fail2ban.log（分級上色 + 封鎖即時高亮）
   └── generate_report.py ──▶ 動態產出多 IP 風險分類 Markdown / 儀表板 HTML 報告
```

| 模組 | 角色與職責 | 核心技術 |
| :--- | :--- | :--- |
| **藍隊靶機 (`blue-target`)** | 常駐防火牆過濾、Web 弱點偵測、結構化日誌輸出、多層次動態封鎖 | FastAPI、Fail2ban（3 組分級 Jail）、iptables（`DROP` / `hashlimit`）、Docker (`NET_ADMIN` / `NET_RAW`) |
| **紅隊攻擊機 (`red-attacker`)** | 單容器多真實 IP 流量模擬、支援單項測試、簡易一鍵演示與多 IP 混合演練 | Python 標準庫（`socket`、`http.client`、`concurrent.futures`）、`iproute2` IP Aliasing |
| **監控與報告 (`analyzer`)** | 輕量化即時告警終端與事後動態稽核報告產出（零外部套件依賴） | Python 標準庫（`re`、`collections`、`html`）、雙日誌追蹤、自包含儀表板 HTML |
| **自動化部署 (CI/CD)** | 推送主分支時自動建置容器映像檔並發佈 | GitHub Actions、GHCR (GitHub Container Registry)[cite: 2, 9, 26] |

---

## 3. 核心功能與攻防驗證

### 紅隊模擬攻擊（多 IP 工具箱）
透過互動選單（`attack_suite.py`）支援 10 項測試模式，涵蓋單一弱點驗證、簡易一鍵演示，以及貼近實戰的多 IP 並行混合模擬：
* **網路與多狀態碼目錄偵查**：埠掃描驗證常駐防火牆攔截效果；目錄偵查停用自動跳轉，真實還原 `200 OK`（`/robots.txt`、`/login`、`/api`）、`302 Redirect`（`/admin -> /login`）、`403 Forbidden`（`/.env`、`/.git`、`/backup`、`/config`）與 `404 Not Found`。
* **OWASP 常見 Web 攻擊**：包含登入暴力破解（`/login`）、SQL 注入（`/search`）、XSS 跨站腳本（`/search`）以及路徑遍歷 / LFI 攻擊（`/download?file=../../etc/passwd`）。
* **HTTP Flood / DDoS 壓力模擬**：使用獨立殭屍 IP（`172.28.0.22`）以多執行緒併發送出高頻請求，測試雙層限流與封鎖反應。
* **正常使用者對照組（無誤殺驗證）**：由獨立 IP（`172.28.0.30`）於攻擊期間持續瀏覽網站，並執行「輸錯 2 次密碼、第 3 次正確登入」測試，驗證正常流量完全不受攻擊者封鎖影響[cite: 26]。

### 藍隊縱深防禦（常駐防火牆 + 分級封鎖）
* **常駐基礎防火牆（平時即運作）**：容器啟動時即套用最小開放原則，`INPUT` 預設策略設為 `DROP`，僅開放 `TCP 8000` 服務埠（非開放埠掃描皆顯示 `filtered`）；並透過 `iptables hashlimit` 於網路層直接丟棄單一 IP 超過 20 req/sec（突發 30）的洪水連線。
* **多層次 Fail2ban 風險分級封鎖**：依攻擊嚴重程度套用不同封鎖策略：

| Fail2ban Jail | 監控事件標籤 | 觸發門檻 | 封鎖時間 | 防禦定位 |
| :--- | :--- | :---: | :---: | :--- |
| **`web-auth`** | `[AUTH_FAIL]`、`[SQLI_ATTEMPT]`、`[XSS_ATTEMPT]` | 60 秒內 3 次 | 5 分鐘 | 容許正常使用者偶發輸錯，攔截持續暴破與注入試探 |
| **`web-critical`** | `[PATH_TRAVERSAL]` | **1 次（零容忍）** | 10 分鐘 | 針對高危檔案讀取攻擊立即阻斷 |
| **`web-ddos`** | `[DDOS_FLOOD]`（5 秒超過 18 次請求觸發 HTTP 429） | 30 秒內 2 次 | 5 分鐘 | 搭配底層 `hashlimit` 形成雙層 DDoS 防護[cite: 26] |

### 雙日誌即時監控與動態稽核報告
* **雙日誌即時告警 (`live_monitor.py`)**：同時監看 `access.log` 與 `fail2ban.log`，依威脅程度高亮顯示（黃色登入失敗、紫紅敏感掃描、紅色高危攻擊、綠色正常登入、**紅底白字 `[FAIL2BAN] Ban`** 封鎖通知），並支援容器重啟清空日誌後自動續讀。
* **動態儀表板報告 (`generate_report.py`)**：每次測試後即時解析實際日誌，產出包含 KPI 摘要、**多 IP 行為與風險自動分類表**（自動區分高風險攻擊者與正常使用者）、HTTP 狀態碼分佈、熱門掃描路徑 Top 15、Fail2ban 多 Jail 封鎖時間軸、最近 40 筆安全事件明細（含防 XSS 跳脫的 Payload）與客製化修補建議的 `.md` / `.html` 報告[cite: 26]。

---

## 4. 開發過程中的真實排查與解決案例

本專案在容器化與多規則擴充過程中，遭遇數個「設定看似正確卻未生效」或裸機與容器環境差異導致的實戰問題，以下為實際根因分析與解法：

| 遇到的問題 | 根因分析 | 解決方案與驗證 |
| :--- | :--- | :--- |
| **Fail2ban 日誌檔始終為空，無法除錯** | 誤將 `logtarget` 寫在規則層設定檔（`jail.local`），而非服務層設定檔（`fail2ban.local`），導致日誌仍寫入容器預設路徑而未同步至主機。 | 建立獨立 `fail2ban.local` 指定輸出路徑，成功取得完整運作日誌。 |
| **攻擊紀錄有寫入，但 `Total failed` 永遠為 0** | Fail2ban v1.0.2 在 `backend = auto` 模式下優先啟用 `systemd` journal 後端，但容器內 FastAPI 是直接寫入文字檔，導致完全未讀取目標日誌。 | 於各自訂 Jail 明確指定 `backend = polling` 強制檔案輪詢，重測後成功偵測違規。 |
| **IP 已進封鎖名單，但攻擊機仍可連線** | `action` 沿用預設 `port="http,https"`（80/443），但 FastAPI 實際監聽 `8000` 埠，封包未被導進 `f2b` chain 比對。 | 將 `action` 改為 `port="8000"`，驗證第 4 次暴破請求立刻遭 `Connection refused` 攔截。 |
| **擴充多組 Jail 後，靶機容器啟動立即崩潰** | 將 `backend = polling` 放入 `jail.local` 的 `[DEFAULT]` 區塊，連帶影響 Ubuntu 預設啟用的 `[sshd]` jail 嘗試讀取容器內不存在的 `/var/log/auth.log`。 | 明確停用 `[sshd]`（`enabled = false`），並將 `backend` 與 `logpath` 獨立配置於各 Web Jail，三組防護規則全數正常載入[cite: 2, 9, 26]。 |

---

## 5. 專案亮點與後續擴充方向

* **面試展示優勢**：一鍵部署、零雲端費用，3～5 分鐘即可現場完整演示「常駐防火牆攔截 → 多 IP 並行攻擊 → 分級自動封鎖 → 正常使用者無誤殺 → 動態儀表板報告」，且所有防禦環節與除錯紀錄皆有真實日誌佐證[cite: 9, 26]。
* **未來擴充（V3 規劃）**：整合 Webhook 即時告警推播（Discord / Slack）、串接本地端 LLM（Ollama）自動判讀高危日誌產出白話威脅摘要，以及匯出惡意 IP 清單與規則至 FortiGate / Nginx 等企業設備[cite: 9]。