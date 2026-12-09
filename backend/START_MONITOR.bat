@echo off
title CyberScan Pro Monitor
color 0A

echo ========================================
echo  CyberScan Pro - Real-time Monitor
echo ========================================
echo.

cd /d "%~dp0"

echo Starting monitor...
python monitor\file_monitor.py

echo.
echo Monitor stopped.
pause
