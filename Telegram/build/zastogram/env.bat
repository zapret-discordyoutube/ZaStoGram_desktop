@echo off
rem ZaStoGram build environment for the Windows VM (MSVC 14.44, x64).
rem Versioned with the sources: C:\TBuild\env.bat only forwards here, so a merge
rem that changes the build recipes changes this environment in the same commit.
rem Sets ZSG_VM_DIR (this folder), ZSG_REPO (repository root), TBUILD (its parent).
set "ZSG_VM_DIR=%~dp0"
for %%i in ("%~dp0..\..\..") do set "ZSG_REPO=%%~fi"
for %%i in ("%ZSG_REPO%\..") do set "TBUILD=%%~fi"
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\VsDevCmd.bat" -arch=amd64 -host_arch=amd64 -vcvars_ver=14.44
if errorlevel 1 exit /b %errorlevel%
rem VsDevCmd.bat, unlike vcvarsall.bat, does not set Platform; prepare.py needs it.
set Platform=x64
rem The build gets 8 of the VM's 28 cores. The host shares its 32 threads with other machines, and
rem with more cores Windows spins in kernel locks whose holder is off the processor. Compiled files
rem weighted by their usual time, per second (2026-12-27, host load 60-95): 28 cores 1.2-4.1,
rem 16 cores 1.3, 10 cores 3.3, 8 cores 3.4, 6 cores 1.5. Do not judge by the CPU load of the VM:
rem it counts the time taken away by the host as work. Programs started from here inherit the mask.
if not defined ZSG_CPU_MASK set ZSG_CPU_MASK=255
powershell -NoProfile -Command "$me = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $PID); (Get-Process -Id $me.ParentProcessId).ProcessorAffinity = [IntPtr][int64]$env:ZSG_CPU_MASK"
set "PATH=%USERPROFILE%\.cargo\bin;C:\Tools\bin;%PATH%"
exit /b 0
