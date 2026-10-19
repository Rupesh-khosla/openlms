@echo off
title OpenLMS Server
echo Starting OpenLMS...
echo.
echo URL:      http://localhost:8000
echo Login:    admin / admin123
echo Syslog:   UDP port 514
echo.
echo Press Ctrl+C to stop the server.
echo ============================================
echo.
set OPENLMS_SYSLOG_PORT=514
py -m openlms.run --no-demo
pause
