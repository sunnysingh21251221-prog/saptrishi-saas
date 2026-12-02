@echo off
setlocal EnableExtensions
title Saptrishi - STOP

echo.
echo  ================================================================
echo    SAPTRISHI  ^|  STOP
echo  ================================================================
echo.

rem ---------- Locate Docker CLI ----------
set "DOCKER_EXE="
where docker >nul 2>nul
if not errorlevel 1 (
    set "DOCKER_EXE=docker"
) else (
    if exist "C:\Program Files\Docker\Docker\resources\bin\docker.exe" set "DOCKER_EXE=C:\Program Files\Docker\Docker\resources\bin\docker.exe"
    if not defined DOCKER_EXE if exist "%ProgramData%\DockerDesktop\version-bin\docker.exe" set "DOCKER_EXE=%ProgramData%\DockerDesktop\version-bin\docker.exe"
    if not defined DOCKER_EXE if exist "%LOCALAPPDATA%\Programs\DockerDesktop\resources\bin\docker.exe" set "DOCKER_EXE=%LOCALAPPDATA%\Programs\DockerDesktop\resources\bin\docker.exe"
    if not defined DOCKER_EXE if exist "%LOCALAPPDATA%\Docker\Docker\resources\bin\docker.exe" set "DOCKER_EXE=%LOCALAPPDATA%\Docker\Docker\resources\bin\docker.exe"
)

if not defined DOCKER_EXE (
    echo  [X] Docker Desktop is NOT INSTALLED on this PC.
    echo      Nothing to stop.
    echo.
    pause
    exit /b 1
)

for %%I in ("%DOCKER_EXE%") do set "DOCKER_DIR=%%~dpI"
if defined DOCKER_DIR set "PATH=%DOCKER_DIR%;%PATH%"

"%DOCKER_EXE%" info >nul 2>nul
if errorlevel 1 (
    echo  [X] Docker daemon is not running.
    echo      The Saptrishi containers cannot be running either.
    echo.
    pause
    exit /b 1
)

rem ---------- Locate the project ----------
set "PROJECT_DIR="
for %%I in ("%~dp0..") do set "CANDIDATE_DIR=%%~fI"
if exist "%CANDIDATE_DIR%\docker-compose.yml" set "PROJECT_DIR=%CANDIDATE_DIR%"
if not defined PROJECT_DIR if exist "%~dp0docker-compose.yml" set "PROJECT_DIR=%~dp0"
if not defined PROJECT_DIR if exist "D:\saptrishi-saas\docker-compose.yml" set "PROJECT_DIR=D:\saptrishi-saas"
if not defined PROJECT_DIR if exist "%USERPROFILE%\saptrishi-saas\docker-compose.yml" set "PROJECT_DIR=%USERPROFILE%\saptrishi-saas"

if not defined PROJECT_DIR (
    echo  [X] Could not find docker-compose.yml.
    pause
    exit /b 1
)

cd /d "%PROJECT_DIR%"
if errorlevel 1 (
    echo  [X] Could not enter %PROJECT_DIR%
    pause
    exit /b 1
)

echo  [*] Stopping Saptrishi services in %CD% ...
echo.

set "COMPOSE_CMD=compose"
"%DOCKER_EXE%" compose version >nul 2>nul
if errorlevel 1 (
    where docker-compose >nul 2>nul
    if not errorlevel 1 set "COMPOSE_CMD=docker-compose"
)

if "%COMPOSE_CMD%"=="compose" (
    "%DOCKER_EXE%" compose down
) else (
    docker-compose down
)

if errorlevel 1 (
    echo.
    echo  [X] Shutdown failed. Read the errors above.
) else (
    echo.
    echo  [OK] All Saptrishi containers stopped and removed.
    echo      Start again with Start_Saptrishi_SaaS.bat
)

echo.
pause
