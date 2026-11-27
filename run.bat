@echo off
setlocal
title MiniSOC
cd /d "%~dp0"

if not exist "app.py" goto :notextracted

set "VPY=.venv\Scripts\python.exe"
if not exist "%VPY%" goto :findpython
"%VPY%" -c "import streamlit, pandas, plotly" >nul 2>&1
if errorlevel 1 goto :findpython
goto :run

:findpython
set "PY="
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if not errorlevel 1 set "PY=py -3"
if defined PY goto :setup
python -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if not errorlevel 1 set "PY=python"
if defined PY goto :setup
goto :nopython

:setup
echo.
echo  First-time setup. This needs the internet and can take a few minutes.
echo.
if exist ".venv" rmdir /s /q ".venv"
%PY% -m venv .venv
if errorlevel 1 goto :setupfailed
"%VPY%" -m pip install --disable-pip-version-check -r requirements.txt
if errorlevel 1 goto :setupfailed

:run
echo.
echo  Starting MiniSOC. Your browser will open in a few seconds.
echo  If it does not, copy the "Local URL" shown below into your browser.
echo  Keep this window open. Press Ctrl+C or close it to stop MiniSOC.
echo.
"%VPY%" -m streamlit run app.py
if errorlevel 1 pause
exit /b

:notextracted
echo.
echo  app.py was not found.
echo  Right-click the ZIP file, choose "Extract All", then run this file
echo  from the extracted folder.
echo.
pause
exit /b 1

:nopython
echo.
echo  Python 3.10 or newer was not found.
echo  1. Download Python from https://www.python.org/downloads/
echo  2. During installation tick "Add python.exe to PATH".
echo  3. Run this file again.
echo.
pause
exit /b 1

:setupfailed
echo.
echo  Setup failed. Check your internet connection and read the messages above.
echo  Tip: move the project to a short path such as C:\MiniSOC and try again.
echo.
if exist ".venv" rmdir /s /q ".venv"
pause
exit /b 1
