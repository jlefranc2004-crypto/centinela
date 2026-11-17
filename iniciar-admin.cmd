@echo off
rem Abre Centinela con permisos de administrador para poder cerrar puertos en el Firewall de Windows.
rem Antes, cierra cualquier otra ventana de Centinela que este usando el puerto 8765.
powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -NoExit -File \"%~dp0servidor.ps1\"'"
timeout /t 3 /nobreak >nul
start "" "http://localhost:8765/?fuente=real"
