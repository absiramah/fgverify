@echo off
setlocal EnableExtensions
chcp 65001 >nul
cd /d "%~dp0"
title fgverify
set "PYTHONUTF8=1"
set "PY=.venv\Scripts\python.exe"
set "FGV=%PY% -m fgverify"

if not exist "%PY%" (
    echo fgverify is not installed yet. Running install.bat first ...
    call install.bat
    if not exist "%PY%" exit /b 1
)
if not exist results mkdir results

:menu
cls
echo ============================================================
echo   fgverify - FortiGate policy model and anomaly detection
echo ============================================================
echo   Basics
echo     1  Self-tests (check the system works)
echo     2  Demo: classify the sample configuration
echo     3  Classify MY configuration file
echo     4  Generate a random policy (with known labels)
echo     5  Verify detectors against exhaustive enumeration
echo   Experiment E2 (synthetic policies)
echo     6  E2 quick run   (minutes)
echo     7  E2 full run    (paper grid, several hours)
echo    13  E2 memory pass (after 7; traced memory, about 1 hour)
echo    14  E2 overlap scenario (no injected groups, overlap 0.8)
echo    15  Reproduce all of E2 in one step (several hours)
echo    16  E2 downward-redundancy analysis (about 10 minutes)
echo   Experiment E1 (FortiGate device)
echo     8  Step 1 - create the test policy for the lab unit
echo     9  Step 2 - generate 10,000 probes from the device export
echo    10  Step 3 - query the device (pilot of 100, then all)
echo    11  Step 4 - compare model and device, build Table VII
echo   Production policy
echo    12  Anonymise a configuration and analyse it
echo.
echo     G  Graphical interface (browser)
echo     R  Open the results folder        0  Exit
echo ============================================================
set "CH="
set /p "CH=Choose: "
if "%CH%"=="1" goto t_tests
if "%CH%"=="2" goto t_demo
if "%CH%"=="3" goto t_classify
if "%CH%"=="4" goto t_generate
if "%CH%"=="5" goto t_enum
if "%CH%"=="6" goto t_e2quick
if "%CH%"=="7" goto t_e2full
if "%CH%"=="8" goto t_e1policy
if "%CH%"=="9" goto t_e1probes
if "%CH%"=="10" goto t_e1lookup
if "%CH%"=="11" goto t_e1compare
if "%CH%"=="12" goto t_production
if "%CH%"=="13" goto t_e2mem
if "%CH%"=="14" goto t_e2overlap
if "%CH%"=="15" goto t_e2repro
if "%CH%"=="16" goto t_e2down
if /i "%CH%"=="R" ( start "" "%cd%\results" & goto menu )
if /i "%CH%"=="G" ( call start_gui.bat & goto menu )
if "%CH%"=="0" exit /b 0
goto menu

:t_tests
%PY% -m pytest -q
goto done

:t_demo
echo --- What the model sees in the sample configuration:
%FGV% parse examples\sample_fortios.conf
echo.
echo --- Classifying every rule with the three detectors ...
%FGV% detect examples\sample_fortios.conf --method all --out results\demo_labels.csv
echo Results: results\demo_labels.csv
start "" "results\demo_labels.csv"
goto done

:t_classify
set "CONF="
set /p "CONF=Path of the configuration file (drag the file here): "
if not defined CONF ( echo No file given. & goto done )
set "CONF=%CONF:"=%"
if not exist "%CONF%" ( echo File not found. & goto done )
for %%F in ("%CONF%") do set "NAME=%%~nF"
%FGV% parse "%CONF%"
%FGV% detect "%CONF%" --method all --out "results\%NAME%_labels.csv"
if errorlevel 1 goto done
echo Results: results\%NAME%_labels.csv
start "" "results\%NAME%_labels.csv"
goto done

:t_generate
set "N=500" & set "SEED=42"
set /p "N=Number of rules [500]: "
set /p "SEED=Seed [42]: "
%FGV% generate --rules %N% --seed %SEED% --out results\generated
echo Policy and reference labels are in results\generated
goto done

:t_enum
%FGV% enumcheck --policies 500
goto done

:t_e2quick
%FGV% e2-run --out results\e2_quick --sizes 50 200 1000 --seeds 42 43 44
if errorlevel 1 goto done
%FGV% e2-summary results\e2_quick >nul
%FGV% e2-table results\e2_quick > results\e2_quick\table2.md
type results\e2_quick\table2.md
%FGV% e2-figure results\e2_quick --out results\e2_quick\fig2_en.png
%FGV% e2-figure results\e2_quick --out results\e2_quick\fig2_ar.png --lang ar
start "" "results\e2_quick\fig2_en.png"
goto done

:t_e2full
echo The full grid (50 to 5,000 rules, 30 seeds, 3 detectors, 5 timing repeats) takes many hours.
echo Keep the computer on and do not use it heavily meanwhile (it measures time).
set "OK="
set /p "OK=Start now? (Y/N): "
if /i not "%OK%"=="Y" goto menu
%FGV% enumcheck --policies 500
%FGV% e2-run --out results\e2_full
if errorlevel 1 goto done
%FGV% e2-summary results\e2_full >nul
%FGV% e2-table results\e2_full > results\e2_full\table2.md
type results\e2_full\table2.md
%FGV% e2-figure results\e2_full --out results\e2_full\fig2_en.pdf
%FGV% e2-figure results\e2_full --out results\e2_full\fig2_ar.pdf --lang ar
goto done

:t_e2mem
if not exist "results\e2_full\e2_runs.csv" ( echo Run option 7 first. & goto done )
echo Measures the memory each detector uses on the saved E2 policies (seeds 42-51).
echo Keep the computer otherwise idle. About one hour.
%FGV% e2-memory results\e2_full
if errorlevel 1 goto done
%FGV% e2-table results\e2_full > results\e2_full\table2.md
type results\e2_full\table2.md
%FGV% e2-figure results\e2_full --out results\e2_full\fig2_en.pdf
%FGV% e2-figure results\e2_full --out results\e2_full\fig2_ar.pdf --lang ar
goto done

:t_e2overlap
echo Overlap scenario: no injected covering groups, overlap 0.8, seeds 42-51, up to 2,500 rules.
echo Counts collective coverage found by exact detection and missed by pairwise detection.
%FGV% e2-run --out results\e2_overlap --sizes 50 100 250 500 1000 2500 --seeds 42 43 44 45 46 47 48 49 50 51 --group-fraction 0 --overlap 0.8
if errorlevel 1 goto done
%FGV% e2-table results\e2_overlap > results\e2_overlap\table_overlap.md
type results\e2_overlap\table_overlap.md
goto done

:t_e2repro
echo Runs enumeration check, full grid, memory pass, tables and figures into results\e2_reproduce.
echo Keep the computer otherwise idle. Several hours.
%FGV% reproduce-e2 --out results\e2_reproduce
goto done

:t_e2down
echo Causes of pairwise downward-redundancy misses, pairwise with implicit deny, excluded rules.
%FGV% e2-downward --out results\e2_downward
goto done

:t_e1policy
echo Interface names as on the device (see: show system interface).
set "WAN=wan" & set "LAN=internal1" & set "DMZ=internal2" & set "GW="
set /p "WAN=WAN interface [wan]: "
set /p "LAN=LAN interface [internal1]: "
set /p "DMZ=DMZ interface [internal2]: "
set /p "GW=WAN gateway IP (next hop of the default route): "
set "IPS="
set "ANS="
set /p "ANS=Also set LAN/DMZ addresses 10.10.0.1/16 and 172.20.0.1/16? (Y/N): "
if /i "%ANS%"=="Y" set "IPS=--set-interface-ips"
if defined GW (
    %FGV% e1-testpolicy --interfaces %WAN% %LAN% %DMZ% --gateway %GW% %IPS% --out results\e1_test_policy.conf
) else (
    %FGV% e1-testpolicy --interfaces %WAN% %LAN% %DMZ% %IPS% --out results\e1_test_policy.conf
)
echo.
echo Next: back up the lab unit, paste results\e1_test_policy.conf into its CLI,
echo then save the output of "show full-configuration" as a text file.
start "" notepad "results\e1_test_policy.conf"
goto done

:t_e1probes
set "CONF=" & set "PLAT="
set /p "CONF=Device export (show full-configuration) file: "
if not defined CONF ( echo No file given. & goto done )
set "CONF=%CONF:"=%"
if not exist "%CONF%" ( echo File not found. & goto done )
set /p "PLAT=Platform name (e.g. FG-30G or VM): "
if not defined PLAT ( echo A platform name is needed. & goto done )
set "UPIF=wan lan1 lan2"
set /p "UPIF=Interfaces whose link is up (WAN LAN DMZ) [wan lan1 lan2]: "
%FGV% e1-probes "%CONF%" --n 10000 --only-interfaces %UPIF% --out "results\probes_%PLAT%.csv"
goto done

:t_e1lookup
set "HOST=" & set "PLAT=" & set "INS="
set /p "HOST=Device address (e.g. 192.168.1.99): "
set /p "PLAT=Platform name (same as step 2): "
if not exist "results\probes_%PLAT%.csv" ( echo Run step 2 first for %PLAT%. & goto done )
set "ANS="
set /p "ANS=Does the device use a self-signed certificate? (Y/N): "
if /i "%ANS%"=="Y" set "INS=--insecure"
echo The API token is typed hidden and is kept only in memory.
for /f "usebackq delims=" %%t in (`powershell -NoProfile -Command "$s=Read-Host 'API token' -AsSecureString; [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))"`) do set "FGT_TOKEN=%%t"
if not defined FGT_TOKEN ( echo No token given. & goto done )
echo --- Pilot: 100 probes
%FGV% e1-lookup --probes "results\probes_%PLAT%.csv" --host %HOST% --platform %PLAT% --out "results\answers_%PLAT%.jsonl" %INS% --pilot
if errorlevel 1 ( set "FGT_TOKEN=" & goto done )
echo.
echo Check results\answers_%PLAT%.jsonl: every line must have a policy_id value.
set "ANS="
set /p "ANS=Pilot looks right - send all probes now? (Y/N): "
if /i "%ANS%"=="Y" %FGV% e1-lookup --probes "results\probes_%PLAT%.csv" --host %HOST% --platform %PLAT% --out "results\answers_%PLAT%.jsonl" %INS%
set "FGT_TOKEN="
goto done

:t_e1compare
set "CONF=" & set "PLAT="
set /p "CONF=Device export file (the same one as step 2): "
if not defined CONF ( echo No file given. & goto done )
set "CONF=%CONF:"=%"
set /p "PLAT=Platform name: "
if not exist "results\answers_%PLAT%.jsonl" ( echo Run step 3 first for %PLAT%. & goto done )
%FGV% e1-compare "%CONF%" --probes "results\probes_%PLAT%.csv" --answers "results\answers_%PLAT%.jsonl" --platform %PLAT% --out-prefix results\e1
if errorlevel 1 goto done
set "TABLE="
for %%S in (results\e1_*_summary.json) do call :addsum "%%S"
%FGV% e1-table %TABLE% > results\table1.md
type results\table1.md
echo Disagreements to explain by hand: results\e1_%PLAT%_disagreements.csv
goto done

:addsum
set "S=%~n1"
set "S=%S:e1_=%"
set "S=%S:_summary=%"
set "TABLE=%TABLE% %S%=%~1"
exit /b 0

:t_production
set "CONF="
set /p "CONF=Production configuration file: "
if not defined CONF ( echo No file given. & goto done )
set "CONF=%CONF:"=%"
if not exist "%CONF%" ( echo File not found. & goto done )
echo The anonymisation key is typed hidden. Keep it secret and do not lose it.
for /f "usebackq delims=" %%t in (`powershell -NoProfile -Command "$s=Read-Host 'Anonymisation key' -AsSecureString; [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))"`) do set "FGV_KEY=%%t"
if not defined FGV_KEY ( echo No key given. & goto done )
%FGV% anonymise "%CONF%" --out results\production_anon.conf
if errorlevel 1 ( set "FGV_KEY=" & goto done )
set "FGV_KEY="
%FGV% production results\production_anon.conf --out results\production
echo Only results\production_anon.conf may leave the owner's site.
goto done

:done
echo.
pause
goto menu
