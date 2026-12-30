@echo off
setlocal
cd /d "%~dp0" || exit /b 1
set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" exit /b 2
if not exist bin mkdir bin
"%CSC%" /nologo /codepage:65001 /optimize+ /warnaserror+ /target:winexe /out:bin\NasShelf.exe src\SessionShelf.cs src\Links.cs src\Vault.cs
if errorlevel 1 exit /b 1
echo Built bin\NasShelf.exe
