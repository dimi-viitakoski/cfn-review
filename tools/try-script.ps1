# Try the Windows start script in awkward places, and compare how it ends. Needs Docker; for development only.
#
#     powershell -ExecutionPolicy Bypass -File tools\try-script.ps1
#
# The same list as in try-script.sh. On Linux it runs in PowerShell 7 and leaves out what only Windows has.
# Each start of PowerShell takes a while. `-Part 1`, 2 or 3 does a third, so three windows can share the work.
param([ValidateRange(0, 3)][int]$Part = 0)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$onWindows = [IO.Path]::DirectorySeparatorChar -eq '\'
$tool = Split-Path $PSScriptRoot
$slash = [IO.Path]::DirectorySeparatorChar
$start = @((Get-Process -Id $PID).Path, '-NoProfile', '-File', (Join-Path $tool 'cfn-review.windows.ps1'))
if ($onWindows) { $start = @($env:ComSpec, (Join-Path $tool 'cfn-review.cmd')) }

$realHome = $env:HOME
if ($onWindows) { $realHome = $env:USERPROFILE }
# In the home folder, because Docker may not see any other place.
$place = Join-Path $realHome ('.cfn-try-' + [Guid]::NewGuid().ToString('N').Substring(0, 6))
$null = New-Item -ItemType Directory -Path $place
$oldLocation = Get-Location
$changed = 'HOME', 'USERPROFILE', 'DOCKER_CONFIG', 'PATH', 'STUB', 'TEMP', 'TMP', 'TMPDIR'
$before = @{}
foreach ($name in $changed) { $before[$name] = [Environment]::GetEnvironmentVariable($name) }
$script:failed = 0
$script:passed = 0

function Write-Text([string]$file, [string]$text) { # without the mark at the start that 5.1 would add
  [IO.File]::WriteAllText((Join-Path $place $file), $text, (New-Object Text.UTF8Encoding $false))
}

function New-Project([string]$folder, [string]$more = '') { # a small project in a folder with this name
  $null = [IO.Directory]::CreateDirectory((Join-Path $place $folder))
  Write-Text "$folder/main.yaml" "Resources:`n  Topic: {Type: AWS::SNS::Topic}`n$more"
}

function Write-Failure([string]$text) {
  Write-Host "FAILED  $text"
  $script:failed++
}

function Join-Words([string[]]$list) {
  $quoted = foreach ($one in $list) {
    if ($one -and $one -notmatch '[\s",;&]') { $one; continue }
    '"' + $one.Replace('"', '\"') + '"'
  }
  $quoted -join ' '
}

function Invoke-Try([string]$what, [int]$code, [string]$text, [string[]]$words) {
  # What it is about, the exit code, a text that must appear, and the arguments.
  if (-not [Console]::IsOutputRedirected) { Write-Host -NoNewline "...     $what`r" }
  $line = Join-Words ($start[1..9] + $words)
  if ($onWindows) { $line = "/d /s /c `"$line`"" } # cmd takes away the outer quotes
  $info = New-Object Diagnostics.ProcessStartInfo $start[0], $line
  $info.UseShellExecute = $false
  $info.RedirectStandardInput = $info.RedirectStandardOutput = $info.RedirectStandardError = $true
  $info.StandardOutputEncoding = $info.StandardErrorEncoding = [Text.Encoding]::UTF8
  $info.WorkingDirectory = $place
  $process = [Diagnostics.Process]::Start($info)
  $process.StandardInput.Close()
  $out = $process.StandardOutput.ReadToEndAsync()
  $problems = $process.StandardError.ReadToEndAsync()
  if (-not $process.WaitForExit(60000)) {
    $process.Kill()
    Write-Failure "${what}: no answer after 60 seconds"
    return
  }
  $script:said = $out.Result + $problems.Result
  $crashed = $script:said -match 'Traceback|CategoryInfo|\.ps1:\d|Line \|'
  if ($process.ExitCode -eq $code -and $script:said.Contains($text) -and -not $crashed) {
    Write-Host "ok      $what"
    $script:passed++
  }
  else {
    $why = "ended with $($process.ExitCode) instead of $code"
    if ($process.ExitCode -eq $code) { $why = 'the right exit code, but not the expected text' }
    Write-Failure "${what}: $why"
    $script:said -split "`n" | Select-Object -First 8 | ForEach-Object { Write-Host "          $_" }
  }
}

function Test-Part([int]$number) { $Part -in 0, $number }

function Get-Report([string]$name) { "cfn-reviews$slash$name${slash}report.html" }

Write-Host 'This takes 3 to 5 minutes. Each line is one check, and ... marks the one that is running.'
try {
  Set-Location -LiteralPath $place
  # Reports go to a home folder of its own. Docker still needs its settings from the real one.
  if (-not $env:DOCKER_CONFIG) { $env:DOCKER_CONFIG = Join-Path $realHome '.docker' }
  $ownHome = Join-Path $place 'home'
  $temporary = Join-Path $place 'temporary'
  $null = New-Item -ItemType Directory -Path $ownHome, $temporary
  $env:HOME = $env:USERPROFILE = $ownHome
  $env:TEMP = $env:TMP = $env:TMPDIR = $temporary
  $reports = Join-Path $ownHome 'cfn-reviews'

  New-Project 'shop'
  if (Test-Part 1) {
    Invoke-Try 'a normal project' 0 (Get-Report 'shop') 'shop', '-y'
    Invoke-Try 'the same again, over the old report' 0 (Get-Report 'shop') 'shop', '-y'
    Invoke-Try 'nothing changed since then' 0 'no change' 'shop', '-y'
    New-Project 'shop' "  Address: {Type: AWS::EC2::EIP}`n"
    Invoke-Try 'something new since then' 0 '1 new' 'shop', '-y'
    New-Project 'shop'
    Invoke-Try 'fixed since then' 0 '1 fixed' 'shop', '-y'
    $bytes = [IO.File]::ReadAllBytes((Join-Path $reports 'shop/report.html'))
    $isPage = [Text.Encoding]::UTF8.GetString($bytes) -match '^<!doctype html>'
    if (-not $isPage) { Write-Failure 'the report has another encoding' }
    if ($onWindows) { Invoke-Try 'the name in capital letters' 0 'no change' 'SHOP', '-y' }
    Write-Text 'home/cfn-reviews/shop/last.json' 'broken'
    Invoke-Try 'a damaged memory of the last review' 0 "can't be compared" 'shop', '-y'
    Remove-Item (Join-Path $reports 'shop/last.json')
    $null = New-Item -ItemType Directory -Path (Join-Path $reports 'shop/last.json')
    Invoke-Try 'a folder in its place' 0 (Get-Report 'shop') 'shop', '-y'
    Remove-Item -Recurse (Join-Path $reports 'shop/last.json')
    New-Project 'other/shop'
    Invoke-Try 'another project with the same name' 0 (Get-Report 'shop-2') 'other/shop', '-y'
    Invoke-Try 'the first one still has its place' 0 (Get-Report 'shop') 'shop', '-y'
    Invoke-Try 'the other one too' 0 (Get-Report 'shop-2') "other${slash}shop$slash", '-y'
    Invoke-Try 'one template of the project' 0 (Get-Report 'main') 'shop/main.yaml'
    $null = New-Item -ItemType Directory -Path (Join-Path $reports 'mine')
    Write-Text 'home/cfn-reviews/mine/report.html' 'mine'
    New-Project 'mine'
    Invoke-Try 'a folder there that is not from the tool' 0 (Get-Report 'mine-2') 'mine', '-y'
    $mine = [IO.File]::ReadAllText((Join-Path $reports 'mine/report.html'))
    if ($mine -ne 'mine') { Write-Failure 'a file was overwritten' }
    New-Project '.hidden'
    Invoke-Try 'a project with a hidden name' 0 (Get-Report 'project.hidden') '.hidden', '-y'
    Invoke-Try 'a file of your own choice' 0 (Join-Path $place 'chosen.html') 'shop', '-y', '-o', 'chosen.html'
    $chosen = [IO.FileInfo](Join-Path $place 'chosen.html')
    if (-not $chosen.Exists -or $chosen.Length -eq 0) { Write-Failure 'the chosen file is empty' }
    Invoke-Try 'the chosen file again' 0 (Join-Path $place 'chosen.html') 'shop', '-y', '-o', 'chosen.html'
  }

  if (Test-Part 2) {
    $names = 'a b', 'a,b', "a'b", '$(touch hacked)', '`touch hacked`', 'a;touch hacked', '[a]', 'a&b'
    $names += [string][char]0xe4
    if (-not $onWindows) { $names += 'a"b', "line`nbreak", 'a\b' }
    foreach ($name in $names) {
      New-Project $name
      Invoke-Try "a folder called $($name.Replace("`n", '\n'))" 0 'Full report' $name, '-y'
    }
    New-Project './-rf'
    Invoke-Try 'a folder that looks like an option' 0 'Full report' './-rf', '-y'
    if (Test-Path hacked) { Write-Failure 'a folder name was run as a command' }
  }

  if (Test-Part 3) {
    $null = New-Item -ItemType Directory -Path (Join-Path $place 'empty')
    Write-Text 'notes.txt' 'mine'
    Invoke-Try 'an empty folder' 2 'no CloudFormation template' 'empty', '-y'
    Invoke-Try 'a project that is not there' 2 'there is no file' 'nowhere'
    New-Project 'secret' "Parameters:`n  DbPassword: {Type: String, Default: example-hunter2}`n"
    Invoke-Try 'the command that it shows' 1 "$(Join-Path $tool 'cfn-review') --explain SEC-003" 'secret/main.yaml'
    Invoke-Try 'where a finding is' 1 'secret/main.yaml:' "secret${slash}main.yaml"
    if ($onWindows) {
      $env:PATH = "$tool;$($before['PATH'])"
      Invoke-Try 'the command from the PATH' 1 ' cfn-review --explain SEC-003' 'secret/main.yaml'
      $env:PATH = $before['PATH']
      $env:USERPROFILE = $null # not on Linux, where PowerShell needs it. A missing folder would be made by Windows
      Invoke-Try 'no home folder' 2 'no home folder' 'shop', '-y'
      $env:USERPROFILE = $ownHome
      Invoke-Try 'a device as the report' 2 "isn't a file" 'shop', '-y', '-o', 'NUL'
    }
    Invoke-Try 'a folder for the report that is not there' 2 "can't be saved" 'shop', '-y', '-o', 'missing/x.html'
    Invoke-Try 'a folder as the report' 2 "isn't a file" 'shop', '-y', '-o', 'empty'
    Invoke-Try 'a list of stacks' 2 'as stacks.yaml' '--stacks', 'shop/stacks.yaml'
    Invoke-Try 'a rule in one word' 0 'SEC-003' '--explain=SEC-003'
    Invoke-Try 'a report in one word' 0 'word.html' 'shop', '-y', '--output=word.html'
    Invoke-Try 'two places for the report' 2 'end the command with' 'shop', '-o', 'x.html', '--format', 'json'
    $left = @(Get-ChildItem -LiteralPath $place, $ownHome, $reports -Force -Filter '.cfn-review-*')
    if ($left.Count) { Write-Failure 'a trial file is left behind' }
    else { Write-Host 'ok      no trial file is left behind'; $script:passed++ }
    Invoke-Try "somebody else's file as the report" 2 "isn't a report of this tool" 'shop', '-y', '-o', 'notes.txt'
    if ([IO.File]::ReadAllText((Join-Path $place 'notes.txt')) -ne 'mine') { Write-Failure 'a file was overwritten' }
    Invoke-Try 'an unknown option' 2 'no option --nonsense' 'shop', '--nonsense', 'x'
    Invoke-Try 'an option without its value' 2 'needs a value' 'shop', '-o'
    Invoke-Try 'a value with a space' 2 'error' 'shop', '-y', '--param', 'Name=a "b" c'
    Invoke-Try 'a rule explains itself' 0 'SEC-006' '--explain', 'SEC-006'
    Invoke-Try 'JSON for a program' 0 '"schema"' 'shop', '--format=json'
    Invoke-Try 'help' 0 'Exit codes' '--help'

    # A Docker that fails, or that warns while it builds.
    $null = New-Item -ItemType Directory -Path (Join-Path $place 'stub')
    if ($onWindows) {
      Write-Text 'stub/docker.cmd' (@('@echo off', 'if "%1"=="info" exit /b 0',
          'if "%1"=="image" (if "%STUB%"=="run" (exit /b 0) else (exit /b 1))',
          'if "%1"=="build" (echo DEPRECATED 1>&2 & if "%STUB%"=="build" (exit /b 1) else (exit /b 0))',
          'echo bind source path does not exist 1>&2', 'exit /b 125', '') -join "`r`n")
    }
    else {
      Write-Text 'stub/docker' (@('#!/bin/sh', 'case $1 in', 'image) [ "$STUB" = run ] ;;',
          'build) echo DEPRECATED >&2; [ "$STUB" != build ] ;;',
          'run) echo "bind source path does not exist" >&2; exit 125 ;;', 'esac', '') -join "`n")
      chmod +x stub/docker
    }
    $env:PATH = (Join-Path $place 'stub') + [IO.Path]::PathSeparator + $before['PATH']
    $env:STUB = 'run'
    Invoke-Try 'a folder that Docker cannot see' 2 "can't see that folder" 'shop', '-y'
    Invoke-Try 'one template there' 2 "can't see that folder" 'shop/main.yaml'
    $env:STUB = 'build'
    Invoke-Try 'an image that cannot be built' 2 'DEPRECATED' 'shop', '-y'
    $env:STUB = 'warn'
    Invoke-Try 'a warning while it builds' 2 'Preparing' 'shop', '-y'
    if ($script:said.Contains('DEPRECATED')) { Write-Failure 'the warning is shown' }
  }

  $left = @(Get-ChildItem -LiteralPath $temporary -Filter 'cfn-review-*')
  if ($left) { Write-Failure "$($left.Count) temporary folders are left" }
}
finally {
  foreach ($name in $changed) { [Environment]::SetEnvironmentVariable($name, $before[$name]) }
  Set-Location $oldLocation
  Remove-Item -LiteralPath $place -Recurse -Force
}
Write-Host "$script:passed passed, $script:failed failed, with PowerShell $($PSVersionTable.PSVersion)"
if ($script:failed) { exit 1 }
