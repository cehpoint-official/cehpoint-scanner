@echo off
title Cehpoint Enterprise Security Scanner v4.0
color 0B
cd /d "%~dp0"

echo.
echo +=============================================================================+
echo    CEHPOINT Enterprise Security Scanner v4.0
echo    by Jit Banerjee — Cehpoint
echo    Enterprise-Grade Autonomous Penetration Testing Platform
echo    OWASP Top10 ^| ASVS ^| WSTG ^| NIST ^| PTES ^| OSSTMM ^| PCI DSS
echo    AI-Powered Web Audit ^| SAST ^| API Testing ^| Exploitation
echo +=============================================================================+
echo.

:: Check Python
python --version >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] Python not found. Install from https://python.org
    pause
    exit /b 1
)

:: Check dependencies
echo [*] Checking dependencies...
python -c "import requests, rich, bs4, lxml, docx" 2>nul
if %errorlevel% neq 0 (
    echo [*] Installing required packages...
    pip install -r requirements.txt
    if %errorlevel% neq 0 (
        echo [ERROR] Failed to install dependencies.
        pause
        exit /b 2
    )
)

:: Check .env
if not exist ".env" (
    echo OPENROUTER_API_KEY=your_api_key_here > .env
    echo TARGET_URL= >> .env
    echo [*] Created .env template - add your OpenRouter API key for AI analysis
)

:menu
cls
echo.
echo +=============================================================================+
echo                                    MAIN MENU
echo +=============================================================================+
echo.
echo   1. Full Web Application Audit (Recon + Crawl + Vuln Scan + API + Auth)
echo   2. Deep Web Audit (more pages, thorough testing)
echo   3. Source Code Security Audit (SAST)
echo   4. Combined Audit (Web + Source Code)
echo   5. CI/CD Integration (SARIF output)
echo   6. User Guide ^& Help
echo   7. List Supported Methodologies
echo   8. Interactive Mode
echo   9. Exit
echo.
set /p "choice=Select (1-9): "

if "%choice%"=="9" exit /b 0

:: Config
set "deep="
set "methodology=all"

cls
echo.
echo +=============================================================================+
echo                              SCAN CONFIGURATION
echo +=============================================================================+
echo.

if "%choice%"=="1" goto web_scan
if "%choice%"=="2" goto deep_scan
if "%choice%"=="3" goto source_scan
if "%choice%"=="4" goto both_scan
if "%choice%"=="5" goto sarif_scan
if "%choice%"=="6" goto guide
if "%choice%"=="7" goto list_methods
if "%choice%"=="8" goto interactive
goto menu

:guide
python main.py --guide
echo.
pause
goto menu

:web_scan
set /p "url=Target URL (e.g. https://example.com): "
if "%url%"=="" goto web_scan
echo.
echo Methodology:
echo   1. All (default)   2. OWASP Top 10   3. ASVS
echo   4. WSTG            5. NIST           6. PTES
echo   7. OSSTMM
set /p "meth=Methodology (1-7): "
if "%meth%"=="2" set methodology=owasp
if "%meth%"=="3" set methodology=asvs
if "%meth%"=="4" set methodology=wstg
if "%meth%"=="5" set methodology=nist
if "%meth%"=="6" set methodology=ptes
if "%meth%"=="7" set methodology=osstmm
set /p "no_ai=Disable AI analysis? (y/N): "
if /i "%no_ai%"=="y" (set ai_flag=--no-ai) else (set ai_flag=)
echo.
echo [*] Starting full web audit...
python main.py "%url%" -m %methodology% %ai_flag%
echo.
echo [*] Audit complete. Reports in current directory.
pause
goto menu

:deep_scan
set /p "url=Target URL (e.g. https://example.com): "
if "%url%"=="" goto deep_scan
echo.
echo [*] Starting DEEP web audit (this may take longer)...
python main.py "%url%" --deep
echo.
echo [*] Deep audit complete. Reports in current directory.
pause
goto menu

:source_scan
set /p "src_path=Source code directory: "
if "%src_path%"=="" goto source_scan
echo.
set /p "sarif=Generate SARIF output? (y/N): "
if /i "%sarif%"=="y" (
    python main.py --source "%src_path%" --sarif
) else (
    python main.py --source "%src_path%"
)
echo.
echo [*] Source code audit complete. Reports in current directory.
pause
goto menu

:both_scan
set /p "url=Target URL: "
if "%url%"=="" goto both_scan
set /p "src_path=Source code directory: "
echo.
set /p "deep=Deep web scan? (y/N): "
if /i "%deep%"=="y" set deep=--deep
python main.py "%url%" --source "%src_path%" %deep% --combined
echo.
echo [*] Combined audit complete.
pause
goto menu

:sarif_scan
set /p "src_path=Source code directory for SARIF: "
if "%src_path%"=="" goto sarif_scan
if not exist sarif_output mkdir sarif_output
python main.py --source "%src_path%" --sarif --output ./sarif_output
echo.
echo [*] SARIF output generated in ./sarif_output/
pause
goto menu

:list_methods
python main.py --list-methodologies
echo.
pause
goto menu

:interactive
python main.py --interactive
echo.
pause
goto menu
