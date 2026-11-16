@echo off
title OpenLMS Server
echo Starting OpenLMS...
echo.
echo URL:      http://localhost:8000
echo Set OPENLMS_ADMIN_PASSWORD before first start, or check
echo data\initial_admin_password.txt for the one-time password.
echo Syslog:   UDP port 514
echo.
echo Press Ctrl+C to stop the server.
echo ============================================
echo.
set OPENLMS_SYSLOG_PORT=514
py -m openlms.run --no-demo
pause
