# 專案說明文件：mini-sec-loop 紅藍隊攻防與自動化防禦閉環系統

## 1. 專案簡介與動機

**mini-sec-loop** 是一套以 Docker 容器建構的輕量化資安攻防演練環境，完整實作「**攻擊模擬 → 異常偵測 → 自動化封鎖 → 即時監控與報告產出**」的資安維運閉環以便於測試和使用者理解。

多數企業級 SIEM（如 ELK、Splunk）部署門檻高、資源消耗大，不易在個人電腦上快速展示完整攻防流程。本專案以極簡架構重現核心防禦邏輯：不依賴龐大第三方套件，在隔離的容器內網中即可驗證從紅隊滲透探測到藍隊防火牆自動攔截的完整反應鏈[cite: 2, 4, 6]。

---

## 2. 系統架構與技術堆疊

系統由兩個獨立的 Docker 容器組成，運行於固定網段的隔離虛擬網路中，並透過主機端共享掛載目錄（Volume）即時輸出日誌供分析工具讀取[cite: 2]。

```text
[紅隊攻擊機 red-attacker (172.28.0.20)]
        │  1. 埠掃描 / 目錄偵查 / 暴力破解 / SQLi 探測
        ▼
[藍隊靶機 blue-target (Port 8000)]
        ├── FastAPI 網站服務 (/login, /search) ──▶ 寫入結構化日誌 (access.log)
        └── Fail2ban (polling 模式監控) ──▶ 60 秒內違規 3 次 ──▶ 觸發 iptables 封鎖 (300 秒)
        │
        ▼  透過 Volume 同步日誌至主機 (./logs/)
[監控與分析模組 analyzer]
        ├── live_monitor.py    ──▶ 終端機即時上色監控告警
        └── generate_report.py ──▶ 自動彙整 Markdown / HTML 資安稽核報告
```

| 模組 | 角色與職責 | 核心技術 |
| :--- | :--- | :--- |
| **藍隊靶機 (`blue-target`)** | 模擬 Web 服務、紀錄結構化攻擊事件、自動執行 IP 封鎖 | FastAPI、Fail2ban、iptables、Docker (`NET_ADMIN` / `NET_RAW`) |
| **紅隊攻擊機 (`red-attacker`)** | 執行多階段自動化滲透測試與攻擊流量模擬 | Python 標準庫（`socket`、`urllib`，零外部依賴） |
| **監控與報告 (`analyzer`)** | 替代重型 SIEM 的即時告警檢視與事後稽核報告生成 | Python、Regex 日誌解析、Markdown / HTML 輸出 |
| **自動化部署 (CI/CD)** | 推送主分支時自動建置容器映像檔並發佈 | GitHub Actions、GHCR (GitHub Container Registry)[cite: 1, 2, 4, 6] |

---

## 3. 核心功能展示

### 紅隊模擬攻擊（自動化測試套件）
透過選單式工具（`attack_suite.py`）支援單項測試或一鍵全自動演練，涵蓋典型 Web 攻擊生命週期：
* **網路與資產偵查**：掃描常見服務埠（模擬 Nmap 行為，識別目標開放 Port 8000），並探測 `/admin`、`/.env`、`/.git` 等敏感目錄（模擬 Dirb / Gobuster）。
* **認證暴力破解**：對 `/login` 端點發動連續帳密猜測，觸發大量 `HTTP 401` 與 `[AUTH_FAIL]` 紀錄。
* **SQL 注入特徵探測**：對 `/search` 端點送出常見注入語法（如 `' OR '1'='1`、`UNION SELECT`、`DROP TABLE`），驗證應用層攔截與 `[SQLI_ATTEMPT]` 紀錄機制[cite: 2, 6]。

### 藍隊偵測與自動化防禦
* **標準化安全日誌**：靶機將認證失敗與注入嘗試統一格式化寫入 `access.log`，便於規則解析與稽核。
* **即時自動阻斷**：自訂 Fail2ban 規則（`web-auth`），當單一來源 IP 在 60 秒內累積 3 次 `[AUTH_FAIL]` 或 `[SQLI_ATTEMPT]` 時，系統自動於容器網路層插入 `iptables` 規則封鎖該 IP 5 分鐘。
* **實測防禦結果**：在暴力破解測試中，前 3 次錯誤登入回傳 `HTTP 401` 並由監控終端即時高亮告警；第 4 次請求立即遭防火牆攔截並回傳 `Connection refused`，證實自動阻斷機制生效[cite: 2, 6, 7]。

### 輕量化監控與事後報告
* **即時告警終端 (`live_monitor.py`)**：即時追蹤日誌尾端，以顏色區分事件嚴重度（黃色為登入失敗、紅色為 SQLi 嘗試、綠色為正常登入）。
* **自動化資安報告 (`generate_report.py`)**：解析存取與封鎖日誌，自動產出包含攻擊統計、來源排行與修補建議的 `.md` / `.html` 報告[cite: 2, 4]。

---

## 4. 開發過程中的真實排查與解決案例

本專案在容器化實測階段曾遇到數個裸機 Linux 不會出現的環境差異問題，以下為實際排查與修正紀錄：

| 遇到的問題 | 根因分析 | 解決方案與驗證 |
| :--- | :--- | :--- |
| **Fail2ban 日誌檔始終為空，無法除錯** | 誤將 `logtarget` 寫在規則層設定檔（`jail.local`），而非服務層設定檔（`fail2ban.local`），導致日誌仍寫入容器預設路徑而未同步至主機。 | 拆分服務層與規則層設定，建立獨立 `fail2ban.local` 指定輸出路徑，成功取得完整運作日誌。 |
| **攻擊紀錄有寫入，但 Fail2ban 始終未觸發封鎖（`Total failed: 0`）** | 透過日誌排查發現 Fail2ban v1.0.2 在 `backend = auto` 模式下優先啟用了 `systemd` journal 後端，但容器內 FastAPI 是直接寫入文字檔，導致偵測完全未讀取目標日誌。 | 於 `jail.local` 明確指定 `backend = polling` 強制讀取檔案；重測後成功偵測違規並觸發 `Ban 172.28.0.20`。 |
| **容器內缺乏權限操作防火牆與無 systemd 環境** | Docker 容器預設沒有 `systemd`，且不具備修改 `netfilter` / `iptables` 的核心權限。 | 透過 `entrypoint.sh` 啟動背景服務，並在 `docker-compose.yml` 僅授予最小必要權限（`NET_ADMIN`、`NET_RAW`），將封鎖範圍隔離於容器自身的 network namespace 內[cite: 2]。 |

---

## 5. 專案亮點與後續擴充方向

* **面試展示優勢**：一鍵啟動、零雲端費用、3 分鐘內即可現場完整演示「攻擊 → 告警 → 封鎖 → 報告」全流程，且所有異常排查皆有真實日誌佐證[cite: 2, 6, 7]。
* **未來擴充（V2 規劃）**：導入 Webhook 即時推播（如 Discord / Slack 告警通知）、擴充更多 OWASP Top 10 偵測規則（如 XSS、路徑遍歷），以及整合輕量級儀表板視覺化呈現攻擊趨勢。