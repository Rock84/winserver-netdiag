from fastapi import FastAPI, Depends, HTTPException, status, Form
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.responses import HTMLResponse
import subprocess
import ipaddress
import secrets
import os
import psutil
from dotenv import load_dotenv

# --- БЕЗОПАСНАЯ ЗАГРУЗКА НАСТРОЕК ---
load_dotenv()
ADMIN_USER = os.getenv("DASHBOARD_USER")
ADMIN_PASS = os.getenv("DASHBOARD_PASS")

if not ADMIN_USER or not ADMIN_PASS:
    raise RuntimeError("КРИТИЧЕСКАЯ ОШИБКА: Не заданы логин или пароль в файле .env!")
# ------------------------------------

app = FastAPI(title="Secure NetDiag Dashboard")
security = HTTPBasic()

def verify_credentials(credentials: HTTPBasicCredentials = Depends(security)):
    """Проверка логина и пароля."""
    correct_username = secrets.compare_digest(credentials.username, ADMIN_USER)
    correct_password = secrets.compare_digest(credentials.password, ADMIN_PASS)
    if not (correct_username and correct_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Неверный логин или пароль",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials.username

def is_safe_ip(ip_str: str) -> bool:
    """Проверка IP на валидность и защиту от сканирования локалки."""
    try:
        ip = ipaddress.ip_address(ip_str)
        if ip.is_private or ip.is_loopback or ip.is_multicast or ip.is_reserved:
            return False
        return True
    except ValueError:
        return False

@app.get("/", response_class=HTMLResponse)
def get_dashboard(username: str = Depends(verify_credentials)):
    """Отрисовка веб-страницы (форма ввода)."""
    html_content = f"""
    <!DOCTYPE html>
    <html lang="ru">
    <head>
        <meta charset="UTF-8">
        <title>NetDiag Dashboard</title>
        <style>
            body {{ font-family: Consolas, monospace; background-color: #1e1e1e; color: #d4d4d4; padding: 20px; }}
            .container {{ max-width: 800px; margin: auto; background: #252526; padding: 20px; border-radius: 8px; border: 1px solid #3c3c3c; }}
            h2 {{ color: #569cd6; }}
            input[type="text"] {{ padding: 10px; width: 60%; background: #3c3c3c; color: white; border: 1px solid #555; border-radius: 4px; }}
            button {{ padding: 10px 20px; background: #0e639c; color: white; border: none; border-radius: 4px; cursor: pointer; }}
            button:hover {{ background: #1177bb; }}
        </style>
    </head>
    <body>
        <div class="container">
            <h2>Диагностика сети и сервера (Германия)</h2>
            <p>Администратор: <b>{username}</b></p>
            <form action="/run" method="post">
                <input type="text" name="target_ip" placeholder="Введите публичный IP клиента..." required>
                <button type="submit">Запустить тест</button>
            </form>
            <p style="color: #888; font-size: 12px;">* Сбор метрик сервера + Ping + Tracert займет около 15 секунд.</p>
        </div>
    </body>
    </html>
    """
    return HTMLResponse(content=html_content)

@app.post("/run", response_class=HTMLResponse)
def run_diagnostics(target_ip: str = Form(...), username: str = Depends(verify_credentials)):
    """Выполнение системных команд, сбор метрик и возврат результата."""
    
    if not is_safe_ip(target_ip):
        error_html = f"""
        <body style="background:#1e1e1e; color:#f44336; font-family:Consolas; padding:20px;">
            <h2>Ошибка ИБ: Недопустимый IP-адрес</h2>
            <p>Вы ввели: {target_ip}</p>
            <a href="/" style="color:#569cd6;">Вернуться назад</a>
        </body>
        """
        return HTMLResponse(content=error_html, status_code=403)

    # --- 1. Сбор метрик сервера (Алиби) ---
    cpu_usage = psutil.cpu_percent(interval=1) # Замеряем CPU в течение 1 секунды
    ram = psutil.virtual_memory()
    disk = psutil.disk_usage('C:\\')
    
    ram_gb_used = round(ram.used / (1024**3), 1)
    ram_gb_total = round(ram.total / (1024**3), 1)
    disk_gb_free = round(disk.free / (1024**3), 1)
    
    # Визуальная раскраска: если нагрузка > 85%, красим в красный
    cpu_color = "#f44336" if cpu_usage > 85 else "#cecece"
    ram_color = "#f44336" if ram.percent > 85 else "#cecece"
    disk_color = "#f44336" if disk.percent > 90 else "#cecece"

    # --- 2. Сетевые тесты ---
    try:
        ping_out = subprocess.check_output(
            ["ping", "-n", "10", target_ip], 
            stderr=subprocess.STDOUT, universal_newlines=True, encoding='cp866'
        )
    except subprocess.CalledProcessError as e:
        ping_out = f"Ошибка Ping:\n{e.output}"

    try:
        tracert_out = subprocess.check_output(
            ["tracert", "-d", "-h", "15", "-w", "500", target_ip], 
            stderr=subprocess.STDOUT, universal_newlines=True, encoding='cp866'
        )
    except subprocess.CalledProcessError as e:
        tracert_out = f"Ошибка Tracert:\n{e.output}"

    # --- 3. Формируем страницу ---
    result_html = f"""
    <!DOCTYPE html>
    <html lang="ru">
    <head>
        <meta charset="UTF-8">
        <title>Отчет: {target_ip}</title>
        <style>
            body {{ font-family: Consolas, monospace; background-color: #1e1e1e; color: #d4d4d4; padding: 20px; }}
            .container {{ max-width: 900px; margin: auto; }}
            h2 {{ color: #569cd6; }}
            h3 {{ color: #4ec9b0; margin-bottom: 5px; }}
            pre {{ background: #000; padding: 15px; border-radius: 5px; overflow-x: auto; border: 1px solid #333; }}
            .metrics-box {{ background: #252526; padding: 15px; border-radius: 5px; border: 1px solid #3c3c3c; margin-bottom: 20px; }}
            ul {{ list-style-type: none; padding: 0; margin: 0; font-size: 16px; }}
            li {{ margin-bottom: 8px; }}
            a {{ color: #569cd6; text-decoration: none; font-size: 14px; }}
            a:hover {{ text-decoration: underline; }}
        </style>
    </head>
    <body>
        <div class="container">
            <h2>Диагностический отчет для IP: {target_ip}</h2>
            <a href="/">← Назад к форме</a>
            
            <div class="metrics-box">
                <h3>[ 0 ] Состояние сервера VPS (Алиби)</h3>
                <ul>
                    <li style="color: {cpu_color};"><b>Нагрузка CPU:</b> {cpu_usage}%</li>
                    <li style="color: {ram_color};"><b>Использование RAM:</b> {ram.percent}% ({ram_gb_used} ГБ из {ram_gb_total} ГБ)</li>
                    <li style="color: {disk_color};"><b>Диск C:</b> Занято {disk.percent}% (Свободно: {disk_gb_free} ГБ)</li>
                </ul>
            </div>
            
            <h3>[ 1 ] Потеря пакетов (Ping)</h3>
            <pre>{ping_out}</pre>
            
            <h3>[ 2 ] Маршрутизация (Tracert)</h3>
            <pre>{tracert_out}</pre>
        </div>
    </body>
    </html>
    """
    return HTMLResponse(content=result_html)