# 📡 WinServer NetDiag Dashboard

Легковесный и безопасный веб-дашборд на Python (FastAPI) для диагностики сетевых проблем (Ping, Tracert) и мониторинга ресурсов Windows Server. 

Идеально подходит для траблшутинга RDP-соединений и проверки маршрутов от сервера к клиенту.

## ✨ Особенности
* **Алиби сервера:** Автоматически замеряет нагрузку на CPU, RAM и Диск, чтобы доказать клиенту, что сервер не тормозит.
* **Безопасность ИБ:** Базовая HTTP-аутентификация и жесткая защита от SSRF (невозможно просканировать внутреннюю сеть, 192.168.x.x и 127.0.0.1 блокируются).
* **Нативные утилиты Windows:** Использует встроенные `ping` и `tracert` с правильной кодировкой (`cp866`).

## 🚀 Установка и запуск

1. Склонируйте репозиторий:
   ```cmd
   git clone [https://github.com/ВАШ_НИК/netdiag-dashboard.git](https://github.com/ВАШ_НИК/netdiag-dashboard.git)
   cd netdiag-dashboard

2. Установите зависимости:
pip install -r requirements.txt

3. Настройка безопасности:
Скопируйте файл .env.example в .env и укажите в нем свои логин и пароль:
Фрагмент кода
DASHBOARD_USER=admin
DASHBOARD_PASS=SuperSecretPassword!

4. Запуск для теста:
uvicorn secure_dash:app --host 0.0.0.0 --port 8000

==============================================================

Установка как Службы Windows (24/7)
Чтобы дашборд работал всегда, рекомендуем использовать NSSM:

PowerShell:

nssm install NetDiagDash "python.exe" "-m uvicorn secure_dash:app --host 0.0.0.0 --port 8000"
nssm set NetDiagDash AppDirectory "C:\Путь\К\Вашей\Папке"
nssm start NetDiagDash
New-NetFirewallRule -DisplayName "NetDiag Dashboard" -Direction Inbound -LocalPort 8000 -Protoco