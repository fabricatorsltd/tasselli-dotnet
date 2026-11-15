@echo off
setlocal
set "foundation_dotnet=dotnet"
if defined DOTNET_HOST_PATH set "foundation_dotnet=%DOTNET_HOST_PATH%"
"%foundation_dotnet%" run --project "%~dp0..\build\Fabricators.Build" -p:RestoreLockedMode=true -- %*
exit /b %ERRORLEVEL%
