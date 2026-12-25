@echo off
chcp 65001 >nul
echo Building LanDesk.exe...
python -m PyInstaller --noconfirm --onefile --windowed --name LanDesk --icon assets\landesk.ico --add-data "assets;assets" --collect-all customtkinter --collect-data certifi --hidden-import pystray._win32 main.py
if errorlevel 1 (
    echo Build failed!
    exit /b 1
)
if exist "web_site\downloads" (
    copy /Y "dist\LanDesk.exe" "web_site\downloads\LanDesk.exe" >nul
)
echo.
echo Done: dist\LanDesk.exe
pause
