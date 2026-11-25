@echo off
setlocal
set "tasselli_dotnet=dotnet"
if defined DOTNET_HOST_PATH set "tasselli_dotnet=%DOTNET_HOST_PATH%"
"%tasselli_dotnet%" run --project "%~dp0..\build\Tasselli.Build" -p:RestoreLockedMode=true -- %*
exit /b %ERRORLEVEL%
