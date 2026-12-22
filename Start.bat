@echo off
rem Double-click to open the tool. The first run sets up its own Python folder.
setlocal
cd /d "%~dp0"
if exist ".venv\ready" goto start

where py >nul 2>nul && (set "PY=py -3") || (set "PY=python")
%PY% -c "import sys; sys.exit(sys.version_info < (3, 11))" 2>nul
if errorlevel 1 (
  echo Python 3.11 or newer is needed. Get it from https://www.python.org/downloads/
  pause
  exit /b 1
)
echo Setting up. This only happens once.
%PY% -m venv .venv || goto failed
".venv\Scripts\python.exe" -m pip install --quiet -r requirements.txt || goto failed
echo ok> ".venv\ready"

:start
start "" ".venv\Scripts\pythonw.exe" -m iis_ioc
exit /b 0

:failed
echo Setup failed. The message above says why.
pause
exit /b 1
