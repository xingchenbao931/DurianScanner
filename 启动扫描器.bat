@echo off
chcp 65001 >nul
title 灴螃蟹 漏洞扫描器 v2.0
echo ============================================
echo    灴螃蟹 漏洞扫描器 v2.0
echo    Web 漏洞扫描框架
echo    访问: http://127.0.0.1:5000
echo ============================================
echo.
echo 正在启动...（浏览器将自动打开）
echo.
cd /d "%~dp0"
if exist "dist\灴螃蟹.exe" (
    start "" "dist\灴螃蟹.exe"
) else (
    echo [错误] 未找到 dist\灴螃蟹.exe，请先运行 build.bat 打包
    pause
    exit /b 1
)
echo.
echo 服务已停止运行。
pause
