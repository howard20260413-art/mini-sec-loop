"""
blue-target 靶機容器 — 簡易個人網站 + 假登入/查詢與多狀態碼目錄端點
僅使用 FastAPI 做為最輕量的 Web 框架，業務邏輯全部是 Python 基礎語法
（字串處理、檔案寫入、時間格式化），方便在面試現場逐行講解。
"""
from fastapi import FastAPI, Request, Form, Query
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse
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
    """所有請求都留一筆基礎紀錄，供目錄掃描 / 狀態碼統計使用。"""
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
        <p>這是面試 Demo 用的假靶機網站，內建 <a href="/login">/login</a> 與 /search 等端點。</p>
      </body>
    </html>
    """


@app.get("/login", response_class=HTMLResponse)
def login_page():
    """提供 GET /login 登入頁面（HTTP 200），讓目錄掃描與瀏覽器皆可正常檢視。"""
    return """
    <html>
      <head><meta charset="utf-8"><title>系統登入</title></head>
      <body style="font-family: sans-serif; max-width:400px; margin:60px auto;">
        <h2>管理後台登入</h2>
        <form method="post" action="/login">
          <p><label>帳號：<input type="text" name="username" value="admin"></label></p>
          <p><label>密碼：<input type="password" name="password"></label></p>
          <button type="submit">登入</button>
        </form>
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


@app.get("/robots.txt", response_class=PlainTextResponse)
def robots():
    """模擬常見網站的 robots.txt（HTTP 200），暴露部分敏感目錄名稱供偵查。"""
    return "User-agent: *\nDisallow: /admin\nDisallow: /backup\nDisallow: /config\n"


@app.get("/api")
def api_info():
    """公開 API 資訊端點（HTTP 200）。"""
    return {"service": "mini-sec-loop", "version": "1.1", "endpoints": ["/login", "/search", "/health"]}


@app.get("/admin")
def admin_redirect():
    """未登入存取後台時導向登入頁（HTTP 302）。"""
    return RedirectResponse(url="/login", status_code=302)


@app.get("/backup")
@app.get("/.env")
@app.get("/.git")
@app.get("/config")
def restricted_paths(request: Request):
    """模擬禁止存取的敏感路徑（HTTP 403），並寫入 [SENSITIVE_SCAN] 告警紀錄。"""
    ip = get_client_ip(request)
    log_event("SENSITIVE_SCAN", ip, f"path={request.url.path}")
    return JSONResponse(status_code=403, content={"status": "forbidden", "message": "存取遭拒"})


@app.get("/health")
def health():
    return {"status": "alive"}
