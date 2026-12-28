@echo off
rem Start the reviewer on Windows. The work is in cfn-review.windows.ps1.
rem Windows blocks PowerShell scripts by default. The option below allows only this one, and only now.
rem The label does not exist, which ends this file before PowerShell starts. Otherwise Windows asks
rem "Terminate batch job (Y/N)?" after Ctrl-C. The exit code is the one of PowerShell.
goto :no_such_label 2>nul || powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0cfn-review.windows.ps1" %*
