@echo off
setlocal EnableExtensions
title Saptrishi - START

echo.
echo  ================================================================
echo    SAPTRISHI  ^|  START
echo    Evidence-first local audit framework
echo  ================================================================
echo.

rem ---------- 1. Locate Docker CLI ----------
rem Docker Desktop is often installed per user, so it is not on PATH.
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
    echo.
    echo      Install it from:
    echo      https://www.docker.com/products/docker-desktop/
    echo.
    echo      After installation, open Docker Desktop once,
    echo      make sure it says "Running", then run this file again.
    echo.
    pause
    exit /b 1
)

echo  [OK] Docker CLI found: %DOCKER_EXE%

rem The credential helper (docker-credential-desktop) lives next to docker.exe
rem and is required for image pulls on a fresh machine.
for %%I in ("%DOCKER_EXE%") do set "DOCKER_DIR=%%~dpI"
if defined DOCKER_DIR set "PATH=%DOCKER_DIR%;%PATH%"

rem ---------- 2. Check the Docker daemon ----------
"%DOCKER_EXE%" info >nul 2>nul
if errorlevel 1 (
    echo.
    echo  [X] Docker Desktop is installed but NOT RUNNING.
    echo      Open Docker Desktop, wait until it says "Running",
    echo      then run this file again.
    echo.
    pause
    exit /b 1
)

echo  [OK] Docker daemon is running.

rem ---------- 3. Locate the project ----------
rem Works whether this script sits in launchers\, in the repo root,
rem or on the Desktop next to a checkout in D:\saptrishi-saas.
set "PROJECT_DIR="
for %%I in ("%~dp0..") do set "CANDIDATE_DIR=%%~fI"
if exist "%CANDIDATE_DIR%\docker-compose.yml" set "PROJECT_DIR=%CANDIDATE_DIR%"
if not defined PROJECT_DIR if exist "%~dp0docker-compose.yml" set "PROJECT_DIR=%~dp0"
if not defined PROJECT_DIR if exist "D:\saptrishi-saas\docker-compose.yml" set "PROJECT_DIR=D:\saptrishi-saas"
if not defined PROJECT_DIR if exist "%USERPROFILE%\saptrishi-saas\docker-compose.yml" set "PROJECT_DIR=%USERPROFILE%\saptrishi-saas"

if not defined PROJECT_DIR (
    echo  [X] Could not find docker-compose.yml.
    echo      Put this script in the repository root, in its launchers folder,
    echo      or next to a checkout at D:\saptrishi-saas.
    echo.
    pause
    exit /b 1
)

cd /d "%PROJECT_DIR%"
if errorlevel 1 (
    echo  [X] Could not enter %PROJECT_DIR%
    pause
    exit /b 1
)

echo  [OK] Project directory: %CD%

rem ---------- 4. Pick the compose command ----------
set "COMPOSE_CMD=compose"
"%DOCKER_EXE%" compose version >nul 2>nul
if errorlevel 1 (
    where docker-compose >nul 2>nul
    if not errorlevel 1 (
        set "COMPOSE_CMD=docker-compose"
    ) else (
        echo  [X] Docker Compose is not available.
        echo      Update Docker Desktop to a version that includes Compose v2.
        pause
        exit /b 1
    )
)

rem ---------- 5. Build and start ----------
echo.
echo  [*] Building and starting Saptrishi services ...
echo.
if "%COMPOSE_CMD%"=="compose" (
    "%DOCKER_EXE%" compose up --build -d
) else (
    docker-compose up --build -d
)

if errorlevel 1 (
    echo.
    echo  [X] Startup failed. Read the errors above.
    echo      Useful check: docker compose logs --tail=50
    echo.
    pause
    exit /b 1
)

echo.
echo  [OK] Containers started.

rem ---------- 6. Open the dashboard ----------
echo  [*] Waiting 5 seconds for the gateway to become ready ...
ping -n 6 127.0.0.1 >nul

start "" "http://localhost:8000"
echo  [OK] Opened http://localhost:8000 in your default browser.

rem ---------- 7. Status ----------
echo.
echo  ================================================================
echo    CONTAINER STATUS
echo  ================================================================
if "%COMPOSE_CMD%"=="compose" (
    "%DOCKER_EXE%" compose ps
    echo.
    echo  ----------------------------------------------------------------
    echo    RECENT LOGS
    echo  ----------------------------------------------------------------
    "%DOCKER_EXE%" compose logs --tail=30
) else (
    docker-compose ps
    echo.
    echo  ----------------------------------------------------------------
    echo    RECENT LOGS
    echo  ----------------------------------------------------------------
    docker-compose logs --tail=30
)

echo.
echo  Dashboard : http://localhost:8000
echo  Stop      : run Stop_Saptrishi_SaaS.bat
echo.
pause
