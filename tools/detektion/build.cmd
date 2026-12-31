@echo off
rem In einer "x64 Native Tools Command Prompt for VS" ausfuehren.
rem Baut probe.exe aus probe.c + descriptors.asm.
setlocal
cd /d "%~dp0"
ml64 /nologo /c descriptors.asm || exit /b 1
cl /nologo /O2 probe.c descriptors.obj || exit /b 1
echo.
echo Fertig: %~dp0probe.exe
