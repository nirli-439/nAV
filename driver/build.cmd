@echo off
rem Builds navflt.sys with the VS 2022 Build Tools + WDK (NuGet package or installed kit).
rem   WDK_ROOT = folder that contains Include\10.0.26100.0\km and Lib\10.0.26100.0\km
setlocal
cd /d "%~dp0"
if "%WDK_ROOT%"=="" set "WDK_ROOT=%~dp0..\..\wdk\pkg\c"
if not exist "%WDK_ROOT%\Include\10.0.26100.0\km\fltKernel.h" set "WDK_ROOT=C:\Program Files (x86)\Windows Kits\10"
set "KV=10.0.26100.0"
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul || exit /b 1
if not exist out mkdir out
cl /nologo /c /kernel /W4 /WX /wd4324 /O2 /Oi /Zi /GS /Gy /GF /Gm- /Zp8 /GR- /Zl /guard:cf /Zc:wchar_t- /Zc:inline /fp:precise ^
   /D_WIN64 /D_AMD64_ /DAMD64 /DWINNT=1 /D_WIN32_WINNT=0x0A00 /DWINVER=0x0A00 /DNTDDI_VERSION=0x0A000010 ^
   /DPOOL_NX_OPTIN=1 /DPOOL_ZERO_DOWN_LEVEL_SUPPORT=1 /DDEPRECATE_DDK_FUNCTIONS=1 /DNDEBUG ^
   /I"%WDK_ROOT%\Include\%KV%\km" /I"%WDK_ROOT%\Include\%KV%\km\crt" /I"%WDK_ROOT%\Include\%KV%\shared" ^
   /Foout\navflt.obj /Fdout\navflt.pdb navflt.c || exit /b 1
link /nologo /DRIVER /SUBSYSTEM:NATIVE,10.00 /ENTRY:GsDriverEntry /NODEFAULTLIB /INCREMENTAL:NO /RELEASE ^
   /OPT:REF /OPT:ICF /guard:cf /NXCOMPAT /DYNAMICBASE /DEBUG /MERGE:_TEXT=.text;_PAGE=PAGE /SECTION:INIT,d ^
   /LIBPATH:"%WDK_ROOT%\Lib\%KV%\km\x64" BufferOverflowFastFailK.lib ntoskrnl.lib hal.lib fltMgr.lib ^
   /OUT:out\navflt.sys /PDB:out\navflt_link.pdb out\navflt.obj || exit /b 1
echo Built %~dp0out\navflt.sys
