@echo off
rem Builds the test programs into tests\build (x86, like the client). Run build.cmd in the repo root first.
rem Test builds differ from release builds only in: the signing key (tests\testkey.h, whose private half is
rem tests\testkey.pem and is public on purpose), "any client" for the hook check, and short timers.
setlocal
if defined VCVARS goto havevs
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto havevs
"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath > "%TEMP%\acoverlay-vsroot.txt"
set /p VSROOT=<"%TEMP%\acoverlay-vsroot.txt"
if defined VSROOT set "VCVARS=%VSROOT%\VC\Auxiliary\Build\vcvarsall.bat"
:havevs
call "%VCVARS%" x86 >nul
cd /d "%~dp0"
if not exist build mkdir build
cd build
set KEY=/DRELEASE_KEY_HEADER=\"tests/testkey.h\" /I..\..
set TF=/nologo /O2 /MT /GS /Brepro /LD /W3 /I..\.. %KEY%
set LK=/link /MACHINE:X86 /Brepro

cl /nologo /Od /GS- /Zl /W3 ..\hooktest.c /link /NODEFAULTLIB /ENTRY:start /SUBSYSTEM:CONSOLE /BASE:0x400000 /FIXED /DYNAMICBASE:NO /SECTION:.fake,RWE kernel32.lib user32.lib /OUT:hooktest.exe || exit /b 1
cl /nologo /O1 /MT /GS- /LD /W3 ..\crashy.c %LK% /OUT:crashy.dll || exit /b 1
cl /nologo /O1 /MT /GS- /LD /W3 ..\failstart.c %LK% /OUT:failstart.dll || exit /b 1
cl /nologo /O1 /MT /GS- /LD /W3 ..\fakezlib.c %LK% /OUT:zlib1_real.dll || exit /b 1
rem the loader, built with the test key
cl %TF% ..\..\loader.c %LK% /DEF:..\..\zlib1.def /OUT:zlib1-test.dll || exit /b 1
rem logic, version 5, the one "installed" in most scenarios
cl %TF% /DACOVERLAY_TEST_ANY_CLIENT /DACOVERLAY_VERSION=5 /DHEALTHY_MS=1500 ..\..\acoverlay.c %LK% /OUT:acoverlay-base.dll || exit /b 1
rem logic, version 9: the "new release" the server offers
cl %TF% /DACOVERLAY_TEST_ANY_CLIENT /DACOVERLAY_VERSION=9 /DHEALTHY_MS=1500 ..\..\acoverlay.c %LK% /OUT:acoverlay-test.dll || exit /b 1
rem logic, version 3: older than what is installed (downgrade test)
cl %TF% /DACOVERLAY_TEST_ANY_CLIENT /DACOVERLAY_VERSION=3 /DHEALTHY_MS=1500 ..\..\acoverlay.c %LK% /OUT:acoverlay-old.dll || exit /b 1
echo test programs built
