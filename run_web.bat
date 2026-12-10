@echo off
echo Starting esp-sec-lint Web Dashboard...
start http://localhost:8080
python web_server.py 8080
pause
