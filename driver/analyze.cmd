@echo off
setlocal
cd /d "%~dp0"
if "%WDK_ROOT%"=="" set "WDK_ROOT=%~dp0..\..\wdk\pkg\c"
set "KV=10.0.26100.0"
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cl /nologo /c /kernel /analyze /analyze:WX- /W4 /wd4324 /Zl /D_WIN64 /D_AMD64_ /DAMD64 /DNTDDI_VERSION=0x0A000010 /DPOOL_NX_OPTIN=1 ^
   /I"%WDK_ROOT%\Include\%KV%\km" /I"%WDK_ROOT%\Include\%KV%\km\crt" /I"%WDK_ROOT%\Include\%KV%\shared" ^
   /Foout\analyze.obj navflt.c
