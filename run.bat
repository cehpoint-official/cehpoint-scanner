@echo off
setlocal EnableDelayedExpansion
title Cehpoint Enterprise Security Scanner v5.3.1
color 0B
cd /d "%~dp0"

echo.
echo ================================================================================
echo   CEHPOINT  Enterprise Security Scanner  v5.3.1
echo   OWASP Top 10 ^| ASVS ^| WSTG ^| NIST 800-115 ^| PTES ^| OSSTMM ^| PCI-DSS
echo   Web + API + Auth + Network + SAST + Dependency + AI Analysis
echo ================================================================================
echo.

REM ----------------------------------------------------------------------------
REM 1. Python presence
REM ----------------------------------------------------------------------------
python --version >nul 2>&1
if errorlevel 1 (
    echo [X] Python 3.9+ is not installed or not on PATH.
    echo     Install from https://python.org/downloads/ then re-run this script.
    echo.
    pause
    exit /b 1
)

REM ----------------------------------------------------------------------------
REM 2. Python dependencies (idempotent — pip skips already-installed packages)
REM ----------------------------------------------------------------------------
echo [*] Verifying Python dependencies...
python -c "import requests, rich, bs4, lxml, docx, dns, playwright, dotenv, websockets" >nul 2>&1
if errorlevel 1 (
    echo [*] Installing required packages from requirements.txt ...
    python -m pip install --upgrade pip >nul 2>&1
    python -m pip install -r requirements.txt
    if errorlevel 1 (
        echo.
        echo [X] Dependency installation failed.
        echo     Try running manually:  python -m pip install -r requirements.txt
        echo.
        pause
        exit /b 2
    )
)
echo [+] Python dependencies OK

REM ----------------------------------------------------------------------------
REM 3. Playwright Chromium
REM    Just import-check the module here. The previous version tried to actually
REM    launch Chromium to verify it, which is slow and crashes on systems
REM    without complete graphics deps — that was the silent-exit bug. The real
REM    runtime path is handled by core/environment.py which auto-installs
REM    Chromium on first headless use.
REM    `call` prefix prevents the outer batch from exiting when the inner
REM    python command finishes (classic Windows batch nesting quirk).
REM ----------------------------------------------------------------------------
echo [*] Ensuring Playwright browser engine is installed...
python -c "import playwright" >nul 2>&1
if errorlevel 1 (
    echo [*] Playwright package not importable, installing...
    call python -m pip install playwright >nul 2>&1
)

REM Trigger Chromium download (idempotent: prints 'already installed' if cached).
REM Suppress stderr noise but keep stdout so the user sees progress.
call python -m playwright install chromium 2>nul
if errorlevel 1 (
    echo [!] Playwright Chromium install returned an error.
    echo     This will only matter if you use the --headless / --pdf features.
    echo     You can install it later with:  python -m playwright install chromium
    echo.
)
echo [+] Playwright OK

REM ----------------------------------------------------------------------------
REM 4. .env scaffold (multi-line ^>file^> is safer than the old echo>> chain)
REM ----------------------------------------------------------------------------
if not exist ".env" (
    > .env echo # Cehpoint Scanner Configuration
    >> .env echo # Free OpenRouter key: https://openrouter.ai/keys
    >> .env echo OPENROUTER_API_KEY=
    echo [+] Created .env scaffold ^(add your OpenRouter key for AI analysis^)
)

REM ----------------------------------------------------------------------------
REM 5. Reports dir
REM ----------------------------------------------------------------------------
if not exist "reports" mkdir reports

echo.
echo [+] All systems ready. Loading menu...
echo.
timeout /t 1 /nobreak >nul 2>&1

:menu
cls
echo.
echo ================================================================================
echo                              CEHPOINT  Main Menu
echo ================================================================================
echo.
echo   [1]  Full Web Audit       (recon + crawl + OWASP + API + Auth + AI)
echo   [2]  Quick Web Scan       (fast — no deep recon, no validation, no headless^)
echo   [3]  Deep Web Audit       (everything on + 500-page crawl + headless + AI^)
echo   [4]  Authenticated Audit  (form login or cookie-based session^)
echo   [5]  Source Code Audit    (SAST: 45+ vuln patterns + 85+ secret patterns^)
echo   [6]  Combined Audit       (Web + Source code together^)
echo   [7]  CI/CD Mode           (SARIF output for GitHub Advanced Security^)
echo   [8]  Generate SBOM        (CycloneDX 1.5 for current directory^)
echo   [9]  Interactive Menu     (rich UI menu inside the Python tool^)
echo   [G]  User Guide
echo   [M]  List Methodologies
echo   [Q]  Quit
echo.
set /p "choice=Select option: "

if /i "%choice%"=="Q" exit /b 0
if /i "%choice%"=="G" (call python main.py --guide & pause & goto menu)
if /i "%choice%"=="M" (call python main.py --list-methodologies & pause & goto menu)
if "%choice%"=="1" goto full_scan
if "%choice%"=="2" goto quick_scan
if "%choice%"=="3" goto deep_scan
if "%choice%"=="4" goto auth_scan
if "%choice%"=="5" goto sast_scan
if "%choice%"=="6" goto combined_scan
if "%choice%"=="7" goto cicd_scan
if "%choice%"=="8" goto sbom
if "%choice%"=="9" goto interactive
goto menu

:full_scan
set /p "url=Target URL (must have written authorization): "
if "%url%"=="" goto full_scan
set /p "pdf=Generate PDF report alongside HTML? (y/N): "
set "pdf_flag="
if /i "%pdf%"=="y" set "pdf_flag=--pdf"
echo.
call python main.py "%url%" --authorized %pdf_flag%
echo.
echo [+] Full audit complete. Reports in .\reports\
pause
goto menu

:quick_scan
set /p "url=Target URL: "
if "%url%"=="" goto quick_scan
call python main.py "%url%" --no-deep --no-validate --no-headless --authorized
pause
goto menu

:deep_scan
set /p "url=Target URL: "
if "%url%"=="" goto deep_scan
call python main.py "%url%" --deep --validate --headless --pdf --authorized
pause
goto menu

:auth_scan
set /p "url=Target URL: "
if "%url%"=="" goto auth_scan
set /p "auth_type=Auth type [1=cookie, 2=form login, 3=bearer token]: "
if "%auth_type%"=="1" (
    set /p "cookie=Session cookie (e.g. session=abc123): "
    call python main.py "%url%" --cookie "!cookie!" --authorized --pdf
)
if "%auth_type%"=="2" (
    set /p "user=Username: "
    set /p "pass=Password: "
    call python main.py "%url%" --username "!user!" --password "!pass!" --authorized --pdf
)
if "%auth_type%"=="3" (
    set /p "token=Bearer token: "
    call python main.py "%url%" --auth-header "Authorization: Bearer !token!" --authorized --pdf
)
pause
goto menu

:sast_scan
set /p "src=Source code directory: "
if "%src%"=="" goto sast_scan
call python main.py --source "%src%" --sarif --authorized
pause
goto menu

:combined_scan
set /p "url=Target URL: "
if "%url%"=="" goto combined_scan
set /p "src=Source code directory: "
if "%src%"=="" goto combined_scan
call python main.py "%url%" --source "%src%" --combined --deep --validate --headless --pdf --authorized
pause
goto menu

:cicd_scan
set /p "src=Source directory for CI/CD SARIF scan: "
if "%src%"=="" goto cicd_scan
if not exist "reports\sarif" mkdir reports\sarif
call python main.py --source "%src%" --sarif --output .\reports\sarif --authorized
echo [+] SARIF written to .\reports\sarif\
pause
goto menu

:sbom
call python main.py --sbom --authorized
pause
goto menu

:interactive
call python main.py --interactive
goto menu

REM ----------------------------------------------------------------------------
REM Safety net: if execution ever reaches end-of-file, pause so the user can
REM see whatever the last line printed instead of the window closing silently.
REM ----------------------------------------------------------------------------
:end
echo.
echo [!] Reached end of script unexpectedly. Press any key to exit.
pause
endlocal
exit /b 0
