@echo off
rem Run every program in this folder that the rewrite made, on real Windows,
rem and say whether each does what it should. `make windows-kit` fills the
rem folder. Exits 0 when all do; result.txt keeps the answers. Finding 398.
rem Wine's fc only ever answers 2, so there the outputs are not compared.
setlocal enabledelayedexpansion
cd /d "%~dp0"
set bad=0
set count=0
ver > result.txt
call :same gcc "mingw-sse.exe" "mingw-rewritten.exe"
call :same clang "mingw-sse.exe" "mingw-clang-sse.exe"
call :same integers-gcc "integers-sse.exe" "integers-gcc-sse.exe"
call :same integers-clang "integers-sse.exe" "integers-clang-sse.exe"
call :same dll "mingw-host.exe mingw-sse.dll" "mingw-host.exe mingw-rewritten.dll"
call :code dll-no-tls "fmahost.exe fmadll-notls-sse.dll" 0
call :code dll-empty-tls "fmahost.exe fmadll-empty-sse.dll" 0
call :code unwind "sse-unwind.exe" 42
call :code unwindstub "sse-unwindstub.exe" 42
call :code unwindspill "sse-unwindspill.exe" 99
call :code unwindsave "sse-unwindsave.exe" 77
call :code claim "claims-sse.exe" 77
>> result.txt echo %count% run, %bad% not as expected
type result.txt
if %bad% neq 0 exit /b 1
exit /b 0

rem The redirection stands first: after `want 0' cmd would read `0>>' as
rem one of its standard input, and Windows' then stops there.

rem :same NAME "REFERENCE" "REWRITTEN": both exit 0 and print the same.
:same
set /a count+=1
%~2 > want.txt 2>&1
set first=!errorlevel!
%~3 > got.txt 2>&1
set second=!errorlevel!
fc /b want.txt got.txt > nul
set differs=!errorlevel!
set said=ok
if not "!first!!second!!differs!"=="000" set said=FAILED
if "!first!!second!!differs!"=="002" set said=NOT COMPARED
if not "!said!"=="ok" set /a bad+=1
>> result.txt echo %1: !said!, exits !first! and !second!, outputs compare !differs!
exit /b

rem :code NAME "COMMAND" WANT: it exits with WANT.
:code
set /a count+=1
%~2 > got.txt 2>&1
set first=!errorlevel!
set said=ok
if not "!first!"=="%3" set said=FAILED
if !said!==FAILED set /a bad+=1
>> result.txt echo %1: !said!, exit !first!, want %3
exit /b
