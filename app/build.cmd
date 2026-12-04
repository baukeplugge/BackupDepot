@echo off
rem Builds BackupDepotSetup.exe with the C# compiler that is part of Windows (.NET Framework 4.8).
setlocal EnableDelayedExpansion
cd /d "%~dp0.."
set CSC=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe
if not exist "%CSC%" (
  echo The .NET Framework 4.8 compiler was not found: %CSC%
  exit /b 1
)
set RES=/resource:guest\setup.sh,setup.sh
for %%F in (guest\web\*) do set RES=!RES! /resource:guest\web\%%~nxF,web/%%~nxF
rem The public key of app\release.ps1; without it the program does not look for new versions.
if exist app\update.pub.xml set RES=!RES! /resource:app\update.pub.xml,update.pub
"%CSC%" /nologo /target:winexe /platform:anycpu /optimize+ /warn:4 /out:BackupDepotSetup.exe ^
  /win32icon:app\app.ico /win32manifest:app\app.manifest ^
  /reference:System.Core.dll /reference:System.Drawing.dll /reference:System.Windows.Forms.dll ^
  /reference:System.Xml.dll /reference:System.Xml.Linq.dll /reference:System.Web.Extensions.dll ^
  %RES% app\Program.cs app\Core.cs app\VSphere.cs app\Deployer.cs app\ConfigExport.cs app\Update.cs
if errorlevel 1 exit /b 1
echo Built %CD%\BackupDepotSetup.exe
