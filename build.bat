@echo off
cd /d "%~dp0"
if not exist bin mkdir bin
"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /codepage:65001 /target:winexe /win32manifest:src\app.manifest /win32icon:src\app.ico /out:bin\IPSwitcher.exe /r:System.dll /r:System.Core.dll /r:System.Drawing.dll /r:System.Windows.Forms.dll /r:System.Xml.dll /r:System.Web.Extensions.dll src\IPSwitcher.cs
set RESULT=%ERRORLEVEL%
if "%RESULT%"=="0" (echo BUILD OK: bin\IPSwitcher.exe) else (echo BUILD FAILED)
if not "%1"=="ci" pause
exit /b %RESULT%
