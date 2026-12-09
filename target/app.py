"""
blue-target 靶機容器 — 簡易個人網站 + 假登入/查詢端點
僅使用 FastAPI 做為最輕量的 Web 框架，業務邏輯全部是 Python 基礎語法
（字串處理、檔案寫入、時間格式化），方便在面試現場逐行講解。
"""
from fastapi import FastAPI, Request, Form, Query
from fastapi.responses import HTMLResponse, JSONResponse
from datetime import datetime
import os

app = FastAPI(title="mini-sec-loop target")

LOG_PATH = os.environ.get("ACCESS_LOG", "/var/log/app/access.log")

# ---- 假資料 ----
FAKE_USER = "admin"
FAKE_PASS = "P@ssw0rd123"

SQLI_PATTERNS = [
    "' or 1=1", "' or '1'='1", "union select", "--", "drop table", "sleep(", "xp_cmdshell",
]

PROFILE = {
    "name": "Howard",
    "title": "資安工程師 Demo 作品集",
    "skills": ["Linux", "Docker", "Apache2 / Fail2ban", "FortiGate", "Python", "紅隊攻防演練"],
}


def log_event(tag: str, ip: str, extra: str = "") -> None:
    """統一的事件寫入格式，方便 Fail2ban 與 analyzer 用同一套正則解析。
    格式： [TAG] time=YYYY-mm-dd HH:MM:SS ip=1.2.3.4 extra...
    """
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{tag}] time={ts} ip={ip} {extra}\n"
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(line)


def get_client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


@app.middleware("http")
async def access_log_middleware(request: Request, call_next):
    """所有請求都留一筆基礎紀錄，供目錄掃描 / 埠掃描的統計使用。"""
    response = await call_next(request)
    ip = get_client_ip(request)
    log_event(
        "REQUEST",
        ip,
        f"method={request.method} path={request.url.path} status={response.status_code}",
    )
    return response


@app.get("/", response_class=HTMLResponse)
def home():
    skills_html = "".join(f"<li>{s}</li>" for s in PROFILE["skills"])
    return f"""
    <html>
      <head><meta charset="utf-8"><title>{PROFILE['title']}</title></head>
      <body style="font-family: sans-serif; max-width:640px; margin:40px auto;">
        <h1>{PROFILE['name']} 的個人網站（Demo 靶機）</h1>
        <p>{PROFILE['title']}</p>
        <h3>技能</h3>
        <ul>{skills_html}</ul>
        <p>這是面試 Demo 用的假靶機網站，內建 /login 與 /search 兩個刻意留下弱點的端點。</p>
      </body>
    </html>
    """


@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...)):
    ip = get_client_ip(request)
    if username == FAKE_USER and password == FAKE_PASS:
        log_event("AUTH_OK", ip, f"user={username}")
        return {"status": "ok", "message": "登入成功"}
    log_event("AUTH_FAIL", ip, f"user={username}")
    return JSONResponse(status_code=401, content={"status": "fail", "message": "帳號或密碼錯誤"})


@app.get("/search")
def search(request: Request, q: str = Query("")):
    ip = get_client_ip(request)
    lowered = q.lower()
    if any(p in lowered for p in SQLI_PATTERNS):
        log_event("SQLI_ATTEMPT", ip, f"payload={q}")
        return JSONResponse(status_code=403, content={"status": "blocked", "message": "偵測到可疑查詢語法"})
    log_event("SEARCH", ip, f"query={q}")
    return {"status": "ok", "query": q, "results": []}


@app.get("/health")
def health():
    return {"status": "alive"}
