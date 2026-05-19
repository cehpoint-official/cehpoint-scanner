@echo off
setlocal EnableDelayedExpansion EnableExtensions
title Cehpoint Enterprise Security Scanner
color 0B
cd /d "%~dp0"

cls
echo.
echo ================================================================================
echo   C E H P O I N T   Enterprise Security Scanner
echo   OWASP Top 10  ^|  ASVS  ^|  WSTG  ^|  NIST 800-115  ^|  PTES  ^|  OSSTMM
echo   Web ^+ API ^+ Auth ^+ Network ^+ SAST ^+ Dependency CVE ^+ AI Triage
echo ================================================================================
echo.

REM ----------------------------------------------------------------------------
REM 1. Python presence  ---------------------------------------------------------
REM ----------------------------------------------------------------------------
python --version >nul 2>&1
if errorlevel 1 (
    echo [X] Python 3.9+ is not installed or not on PATH.
    echo     Download from https://python.org/downloads/ then re-run this script.
    echo.
    pause
    exit /b 1
)
for /f "tokens=2 delims= " %%v in ('python --version 2^>^&1') do set "PYVER=%%v"
echo [+] Python !PYVER! detected.

REM ----------------------------------------------------------------------------
REM 2. Python dependencies  ----------------------------------------------------
REM ----------------------------------------------------------------------------
echo [*] Verifying Python dependencies...
python -c "import requests, rich, bs4, lxml, docx, dns, playwright, dotenv, websockets, jwt, yaml" >nul 2>&1
if errorlevel 1 (
    echo [*] First-run install — fetching every required package. This is a one-time step.
    python -m pip install --upgrade pip >nul 2>&1
    python -m pip install -r requirements.txt
    if errorlevel 1 (
        echo.
        echo [X] Dependency install failed. Re-try manually:
        echo     python -m pip install -r requirements.txt
        echo.
        pause
        exit /b 2
    )
)
echo [+] Python dependencies OK.

REM ----------------------------------------------------------------------------
REM 3. Playwright Chromium  ----------------------------------------------------
REM ----------------------------------------------------------------------------
echo [*] Ensuring Playwright Chromium is available...
python -c "import playwright" >nul 2>&1
if errorlevel 1 (
    echo [*] Installing playwright package...
    call python -m pip install playwright >nul 2>&1
)
call python -m playwright install chromium 2>nul
if errorlevel 1 (
    echo [!] Chromium download had a problem. Headless DOM checks may be skipped.
    echo     Re-try manually:  python -m playwright install chromium
) else (
    echo [+] Playwright Chromium OK.
)

REM ----------------------------------------------------------------------------
REM 4. .env scaffold + interactive API key prompt + live AI verification -------
REM ----------------------------------------------------------------------------
if not exist ".env" (
    > .env echo # Cehpoint Scanner Configuration
    >> .env echo # Free OpenRouter key: https://openrouter.ai/keys
    >> .env echo OPENROUTER_API_KEY=
    echo [+] Created .env scaffold.
)

REM Detect whether a non-empty OPENROUTER_API_KEY line exists in .env.
set "AI_KEY_PRESENT="
for /f "usebackq tokens=1,* delims==" %%a in (".env") do (
    if /i "%%a"=="OPENROUTER_API_KEY" (
        if not "%%b"=="" set "AI_KEY_PRESENT=1"
    )
)

if not defined AI_KEY_PRESENT (
    echo.
    echo --------------------------------------------------------------------------------
    echo   AI Copilot Setup
    echo --------------------------------------------------------------------------------
    echo   An OpenRouter API key unlocks AI-augmented features:
    echo     * Business-logic test generation
    echo     * False-positive triage  ^(senior-reviewer pass^)
    echo     * Attack-chain synthesis  ^(SSRF -^> metadata -^> S3, etc.^)
    echo     * Smart payload synthesis ^+ remediation summarisation
    echo.
    echo   The scanner works WITHOUT an AI key using its deterministic fallback engine.
    echo   Free tier is enough — sign up at:  https://openrouter.ai/keys
    echo.
    set "USER_KEY="
    set /p "USER_KEY=Paste your OpenRouter API key now ^(or press Enter to skip^): "
    if not "!USER_KEY!"=="" (
        REM Write the key by rebuilding the .env file ^(safer than echo append on
        REM existing OPENROUTER_API_KEY^= scaffold line^).
        > .env.tmp echo # Cehpoint Scanner Configuration
        >> .env.tmp echo # Free OpenRouter key: https://openrouter.ai/keys
        >> .env.tmp echo OPENROUTER_API_KEY=!USER_KEY!
        move /Y .env.tmp .env >nul
        set "AI_KEY_PRESENT=1"
        echo [+] API key saved to .env.
    ) else (
        echo [i] No key supplied. Continuing with deterministic AI fallback engine.
    )
)

if defined AI_KEY_PRESENT (
    echo [*] Verifying AI link with a live request to OpenRouter...
    REM Single-line python verifier — exits 0 on success, 1 on failure.
    python -c "from core.environment import verify_ai_connection; ok, detail = verify_ai_connection(); import sys; print(('[+] AI link verified: ' if ok else '[!] AI link not working: ') + detail); sys.exit(0 if ok else 1)"
    if errorlevel 1 (
        echo.
        echo [!] OpenRouter did not respond successfully.
        echo     Possible causes: invalid key, expired key, rate-limit, or no internet.
        echo     The scan will still run using deterministic AI fallback.
        echo.
    )
)

REM ----------------------------------------------------------------------------
REM 5. Reports dir + small wait so the user can read the boot summary ---------
REM ----------------------------------------------------------------------------
if not exist "reports" mkdir reports
echo.
echo [+] All systems ready.
echo.
timeout /t 1 /nobreak >nul 2>&1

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
echo                           C E H P O I N T   Main Menu
echo ================================================================================
echo.
echo   Web scans
echo   --------------------------------------------------------------------------
echo   [1]  Full Web Audit       (recon + crawl + OWASP + API + Auth + AI)
echo   [2]  Deep Web Audit       (everything + 500-page crawl + headless + AI)
echo   [3]  Kitchen Sink         (Deep + every methodology + PDF + SARIF + SBOM)
echo   [4]  Quick Web Scan       (fast — no deep recon, no validation, no headless)
echo   [5]  Authenticated Audit  (form login / cookie / bearer token)
echo.
echo   Code + supply chain
echo   --------------------------------------------------------------------------
echo   [6]  Source Code Audit    (SAST: 45+ vuln patterns + 85+ secret patterns)
echo   [7]  Combined Audit       (Web + Source code together)
echo   [8]  CI/CD Mode           (SARIF for GitHub Advanced Security)
echo   [9]  Generate SBOM        (CycloneDX 1.5 for current directory)
echo.
echo   Other
echo   --------------------------------------------------------------------------
echo   [D]  Desktop App (GUI)
echo   [I]  Interactive Menu     (rich UI menu inside the Python tool)
echo   [G]  User Guide
echo   [M]  List Methodologies
echo   [A]  Re-enter OpenRouter API key
echo   [Q]  Quit
echo.
set /p "choice=Select option: "

if /i "%choice%"=="Q" goto :eof
if /i "%choice%"=="D" (call python gui.py & goto menu)
if /i "%choice%"=="I" (call python main.py --interactive & goto menu)
if /i "%choice%"=="G" (call python main.py --guide & pause & goto menu)
if /i "%choice%"=="M" (call python main.py --list-methodologies & pause & goto menu)
if /i "%choice%"=="A" goto reset_key
if "%choice%"=="1" goto full_scan
if "%choice%"=="2" goto deep_scan
if "%choice%"=="3" goto kitchen_sink
if "%choice%"=="4" goto quick_scan
if "%choice%"=="5" goto auth_scan
if "%choice%"=="6" goto sast_scan
if "%choice%"=="7" goto combined_scan
if "%choice%"=="8" goto cicd_scan
if "%choice%"=="9" goto sbom
goto menu

REM ============================== ACTIONS ====================================

:full_scan
set /p "url=Target URL (must have written authorization): "
if "%url%"=="" goto full_scan
set /p "pdf=Generate PDF alongside HTML? (y/N): "
set "pdf_flag="
if /i "%pdf%"=="y" set "pdf_flag=--pdf"
echo.
call python main.py "%url%" --authorized %pdf_flag%
echo.
echo [+] Full audit complete. Reports written to .\reports\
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

:kitchen_sink
echo.
echo --------------------------------------------------------------------------------
echo   Kitchen Sink mode
echo   - Deep crawl + every injection family (35+)
echo   - All scanner methodologies (OWASP, ASVS, WSTG, NIST, PTES, OSSTMM)
echo   - Active exploit validation + verifier recheck
echo   - Playwright headless DOM checks + Stored XSS confirmation
echo   - AI triage + business-logic synthesis
echo   - HTML + JSON + JSONL + SARIF + CSV + DOCX + PDF
echo   - CycloneDX SBOM for repo root
echo   Note: this is intentionally slow. The goal is quality, not speed.
echo --------------------------------------------------------------------------------
set /p "url=Target URL: "
if "%url%"=="" goto kitchen_sink
call python main.py "%url%" --profile full --methodology all ^
    --deep --validate --headless --pdf --sarif --authorized
echo.
echo [*] Generating SBOM alongside the web audit...
call python main.py --sbom --authorized
echo.
echo [+] Kitchen Sink audit complete. Every report format is under .\reports\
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

:reset_key
echo.
set "USER_KEY="
set /p "USER_KEY=Paste a new OpenRouter API key (or Enter to clear): "
> .env.tmp echo # Cehpoint Scanner Configuration
>> .env.tmp echo # Free OpenRouter key: https://openrouter.ai/keys
>> .env.tmp echo OPENROUTER_API_KEY=!USER_KEY!
move /Y .env.tmp .env >nul
if not "!USER_KEY!"=="" (
    echo [*] Verifying new key against OpenRouter...
    python -c "from core.environment import verify_ai_connection; ok, detail = verify_ai_connection(); import sys; print(('[+] OK: ' if ok else '[!] FAIL: ') + detail); sys.exit(0 if ok else 1)"
)
pause
goto menu

REM ----------------------------------------------------------------------------
REM Safety net
REM ----------------------------------------------------------------------------
:end
echo.
echo [!] Reached end of script unexpectedly.
pause
endlocal
exit /b 0
