@echo off
title OpenLMS Server (Background)
echo Starting OpenLMS in background...
set OPENLMS_SYSLOG_PORT=514
start /min py -m openlms.run --no-demo
timeout /t 3 >nul
echo.
echo OpenLMS started at http://localhost:8000
echo Login: admin / admin123
echo Syslog: UDP port 514
echo.
echo To stop: open Task Manager and end the "python" process.
pause
