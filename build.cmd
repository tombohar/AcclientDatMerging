@echo off
rem Builds zlib1.dll (loader) and acoverlay.dll (logic), 32-bit, deterministic (/Brepro), with stack cookies and CFG.
rem Finds Visual Studio with vswhere; set VCVARS to a vcvarsall.bat to override.
setlocal
if defined VCVARS goto havevs
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto havevs
"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath > "%TEMP%\acoverlay-vsroot.txt"
set /p VSROOT=<"%TEMP%\acoverlay-vsroot.txt"
if defined VSROOT set "VCVARS=%VSROOT%\VC\Auxiliary\Build\vcvarsall.bat"
:havevs
if not exist "%VCVARS%" echo Visual Studio C++ tools not found. Install "Desktop development with C++" or set VCVARS. & exit /b 1
call "%VCVARS%" x86 >nul
cd /d "%~dp0"
if not defined ACOVERLAY_VERSION set ACOVERLAY_VERSION=8
set CF=/nologo /O2 /MT /GS /guard:cf /Brepro /LD /W3 /WX
set LF=/link /MACHINE:X86 /Brepro /guard:cf /DYNAMICBASE /NXCOMPAT

rc /nologo /fo loader.res loader.rc || exit /b 1
cl %CF% loader.c loader.res %LF% /DEF:zlib1.def /OUT:zlib1.dll || exit /b 1
rc /nologo /DACOVERLAY_VERSION=%ACOVERLAY_VERSION% /fo acoverlay.res acoverlay.rc || exit /b 1
cl %CF% /DACOVERLAY_VERSION=%ACOVERLAY_VERSION% acoverlay.c acoverlay.res %LF% /OUT:acoverlay.dll || exit /b 1
echo built zlib1.dll and acoverlay.dll (logic version %ACOVERLAY_VERSION%)
