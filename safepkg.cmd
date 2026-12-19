@echo off
rem SafePKG komut satiri sarmalayicisi (Windows).
rem Ornek: safepkg scan samples\01_temiz_requirements.txt
rem Calisma dizinini degistirmez; yalnizca Python CLI'sini cagirir.
setlocal
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
set "PYTHONUTF8=1"
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 -m backend.cli %*
) else (
  python -m backend.cli %*
)
exit /b %errorlevel%
