@echo off
rem Builds the installer: setup.exe with the loader, the logic and the server list inside it.
rem   installer\build.cmd [servers-file] [output.exe] [test|-] [signed-list-file]
rem Run the repo's build.cmd first (it makes ..\zlib1.dll and ..\acoverlay.dll).
rem "test" builds a copy that skips the stock-client checks, for tests\test_installer.py only; never ship that one.
setlocal
if not defined ACOVERLAY_VERSION set ACOVERLAY_VERSION=8
set "SERVERS=%~1"
if "%SERVERS%"=="" set "SERVERS=servers.example.txt"
set "OUT=%~2"
if "%OUT%"=="" set "OUT=setup.exe"
set "TESTFLAG="
set "KEYFLAG="
if /i "%~3"=="test" set "TESTFLAG=/DINSTALLER_ANY_CLIENT" & set "KEYFLAG=/DRELEASE_KEY_HEADER=\"tests/testkey.h\" /I.."
set "LIST=%~4"
if defined VCVARS goto havevs
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto havevs
"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath > "%TEMP%\acoverlay-vsroot.txt"
set /p VSROOT=<"%TEMP%\acoverlay-vsroot.txt"
if defined VSROOT set "VCVARS=%VSROOT%\VC\Auxiliary\Build\vcvarsall.bat"
:havevs
call "%VCVARS%" x86 >nul
cd /d "%~dp0"
if not exist ..\zlib1.dll echo Run build.cmd in the repo root first. & exit /b 1
if not exist "%SERVERS%" echo Server list "%SERVERS%" not found. & exit /b 1
> payload.rc echo 101 RCDATA "..\\zlib1.dll"
>> payload.rc echo 102 RCDATA "..\\acoverlay.dll"
>> payload.rc echo 103 RCDATA "%SERVERS:\=\\%"
if defined LIST if not exist "%LIST%" echo Signed list "%LIST%" not found. & exit /b 1
if defined LIST >> payload.rc echo 104 RCDATA "%LIST:\=\\%"
rc /nologo /fo installer.res installer.rc || exit /b 1
cl /nologo /O2 /MT /GS /guard:cf /Brepro /W3 /WX /DLOGIC_VERSION=%ACOVERLAY_VERSION% %TESTFLAG% %KEYFLAG% installer.c installer.res /link /MACHINE:X86 /Brepro /guard:cf /DEPENDENTLOADFLAG:0x800 /SUBSYSTEM:WINDOWS /DYNAMICBASE /NXCOMPAT /OUT:"%OUT%" || exit /b 1
echo built %OUT%
