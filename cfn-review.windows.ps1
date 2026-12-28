# Review a CloudFormation project from any folder. Needs only Docker; nothing leaves this computer.
#
# The same as the script `cfn-review`, for Windows. Start it with `cfn-review.cmd`. It works with
# PowerShell 5.1, which comes with Windows, so it has only ASCII text and no newer syntax.
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$usage = @'
cfn-review PROJECT [options]      review a folder, or one template
cfn-review --explain REL-016      what a rule means, and how to fix it
cfn-review --coverage             which services the rules look at

First you see which files belong to the project. Then you get a short summary here, and
the full report as an HTML file. Each project has its own folder in cfn-reviews, which
is in your user folder.

  -y, --yes           don't ask before the review
  -o, --output FILE   save the HTML report as this file instead
  --check             only show which files belong to the project, and what looks odd

Options for the review itself. Their file names start from the project folder:
  --profile NAME      production, personal or learner-lab: how strict it is
  --param KEY=VALUE   the value of a parameter
  --scenario NAME:KEY=VALUE   the same for several cases, such as test and prod
  --exceptions FILE   findings that you accept, if not in .cfn-review-exceptions.yaml
  --fail-on SEVERITY  from which severity the exit code is 1
  --since FILE        compare with a report that you saved with --format json
  --time-limit SECONDS   stop after this time
  --format NAME       print the report here: markdown, json, sarif, html or summary

Exit codes:
  0   nothing serious was found
  1   there is a high or critical finding (--fail-on changes that), or a rule failed
  2   something is wrong with the command or the files
'@

$onWindows = [IO.Path]::DirectorySeparatorChar -eq '\'
$utf8 = New-Object Text.UTF8Encoding $false

# Colour only for a person: not in a file, and not when somebody turned it off.
$toPerson = -not [Console]::IsOutputRedirected
$colour = $toPerson -and -not [Console]::IsErrorRedirected -and -not $env:NO_COLOR -and
  $Host.UI.SupportsVirtualTerminal

function Paint([string]$style, [string]$text) {
  if ($colour) { "$([char]27)[${style}m$text$([char]27)[0m" } else { $text }
}

# Says what takes a while, so that nobody thinks it's stuck. Only for a person.
function Write-Busy([string]$text, [string]$after = '') {
  if (-not $toPerson -or [Console]::IsErrorRedirected) { return }
  [Console]::Error.WriteLine((Paint '2' "$text ...") + $after)
}

# The same for a text that the next one replaces, where the terminal can do that.
$script:waiting = $false
function Write-BusyHere([string]$text) {
  if (-not $colour) { Write-Busy $text; return }
  $script:waiting = $true
  [Console]::Error.Write((Paint '2' "$text ..."))
}
function Clear-Line {
  if ($script:waiting) { [Console]::Error.Write("`r$([char]27)[K") }
  $script:waiting = $false
}

function Stop-WithError([string]$text) {
  Clear-Line
  [Console]::Error.WriteLine("$(Paint '1;31' 'error:') $text")
  exit 2
}

# PowerShell 5.1 damages quotes in the arguments of a program, so they are put together here.
function Join-Arguments([string[]]$list) {
  $quoted = foreach ($one in $list) {
    if ($one -and $one -notmatch '[\s"]') { $one; continue }
    '"' + (($one -replace '(\\*)"', '$1$1\"') -replace '(\\+)$', '$1$1') + '"'
  }
  $quoted -join ' '
}

# Starts Docker. Its output goes to the terminal, or byte for byte into a file: PowerShell's own
# `>` would change the encoding. An empty name throws it away.
function Start-Docker([string[]]$list, $out = $null, $problems = $null) {
  $start = New-Object Diagnostics.ProcessStartInfo $docker, (Join-Arguments $list)
  $start.UseShellExecute = $false
  $start.RedirectStandardOutput = $null -ne $out
  $start.RedirectStandardError = $null -ne $problems
  $process = [Diagnostics.Process]::Start($start)
  $copies = @(foreach ($pair in @(, @($out, 'StandardOutput')) + @(, @($problems, 'StandardError'))) {
    if ($null -eq $pair[0]) { continue }
    $file = [IO.Stream]::Null
    if ($pair[0]) { $file = [IO.File]::Create($pair[0]) }
    @{ File = $file; Task = $process.($pair[1]).BaseStream.CopyToAsync($file) }
  })
  @{ Process = $process; Copies = $copies }
}

function Wait-Docker($job) {
  foreach ($copy in $job.Copies) {
    $copy.Task.Wait()
    if ($copy.File -ne [IO.Stream]::Null) { $copy.File.Dispose() }
  }
  $job.Process.WaitForExit()
  $job.Process.ExitCode
}

function Invoke-Docker([string[]]$list, $out = $null, $problems = $null) {
  Wait-Docker (Start-Docker $list $out $problems)
}

# Docker itself failed, so the tool never started.
function Test-Started([int]$code) {
  if ($code -eq 125) {
    Stop-WithError ('Docker can''t start the tool. If a path above "does not exist", Docker can''t see that ' +
      'folder: share it in the settings of Docker, or move the project to your user folder')
  }
}

# Docker reads a mount as a line of CSV, so a comma or a quote in a path needs quotes around it.
function Get-Field([string]$text) { '"' + $text.Replace('"', '""') + '"' }

# A name without anything that means something to Docker or to a terminal.
function Get-Plain([string]$text) { $text -creplace '[^A-Za-z0-9._-]', '-' }

function Get-FullPath([string]$path) {
  $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($path)
}

function Get-Name([string]$path) { [IO.Path]::GetFileName($path.TrimEnd('\', '/')) }

# --- the command --------------------------------------------------------------------------

$target = ''; $output = ''; $yes = $false; $printed = $false
$options = New-Object Collections.Generic.List[string]
$words = @($args | ForEach-Object { [string]$_ })
for ($i = 0; $i -lt $words.Count; $i++) {
  $word = $words[$i]
  if ($word -cin '-h', '--help') { [Console]::Out.WriteLine($usage); exit 0 }
  if ($word -ceq '--stacks' -or $word -clike '--stacks=*') {
    Stop-WithError ('put the list in the project folder as stacks.yaml, and give the folder. ' +
      'The tool finds it there')
  }
  if ($word -clike '--output=*') { $output = $word.Substring(9); continue }
  if ($word -cin '-y', '--yes') { $yes = $true; continue }
  if ($word -cin '-o', '--output', '--explain', '--format', '--param', '--scenario', '--since', '--profile',
    '--exceptions', '--fail-on', '--time-limit') {
    $i++
    if ($i -ge $words.Count) { Stop-WithError "$word needs a value" }
    if ($word -cin '-o', '--output') { $output = $words[$i]; continue }
    if ($word -cin '--explain', '--format') { $printed = $true }
    $options.Add($word)
    $options.Add($words[$i])
    continue
  }
  if ($word -cin '--check', '--coverage', '--version' -or $word -clike '--format=*' -or
    $word -clike '--explain=*') { $printed = $true }
  if ($word.StartsWith('-')) {
    if ($word -cnotin '--check', '--coverage', '--version' -and $word -notlike '--*=*') {
      Stop-WithError "there is no option $word. See cfn-review --help"
    }
    $options.Add($word)
    continue
  }
  if ($target) { Stop-WithError 'give one project at a time. Put templates that belong together in one folder' }
  $target = $word
}

if (-not $target -and -not $printed) { [Console]::Out.WriteLine($usage); exit 2 }
if ($output -and $printed) {
  Stop-WithError '--output is for the HTML report. With --format, end the command with > FILE to save it'
}
if ($target -and -not (Test-Path -LiteralPath $target)) { Stop-WithError "there is no file or folder $target" }

if (-not $printed -and (Test-Path -LiteralPath $target -PathType Container)) { Write-Busy 'Reading the templates' }
$docker = Get-Command docker -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $docker) { Stop-WithError 'Docker is needed: https://docs.docker.com/get-started/get-docker/' }
$docker = $docker.Path
if ((Invoke-Docker @('info') '' '') -ne 0) {
  Stop-WithError 'Docker doesn''t answer. Is Docker Desktop running?'
}

$temporary = Join-Path ([IO.Path]::GetTempPath()) ('cfn-review-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $temporary
$jobs = @()
try {
  # The image holds only Python and one library. A change to those makes a new image.
  $parts = foreach ($file in 'Dockerfile', 'requirements/run.txt') {
    (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $PSScriptRoot $file)).Hash.Substring(0, 8)
  }
  $image = ('cfn-review:' + ($parts -join '')).ToLowerInvariant()
  if ((Invoke-Docker @('image', 'inspect', $image) '' '') -ne 0) {
    [Console]::Error.WriteLine('Preparing the tool. This happens only the first time and takes about a minute.')
    # Some versions of Docker print warnings here, which only matter when it fails.
    $said = Join-Path $temporary 'build.txt'
    if ((Invoke-Docker @('build', '--quiet', '--target', 'run', '--tag', $image, $PSScriptRoot) '' $said) -ne 0) {
      [Console]::Error.WriteLine([IO.File]::ReadAllText($said))
      Stop-WithError 'the tool can''t be prepared. This needs internet access, but only the first time'
    }
  }

  # Read-only, without a network, and with nothing but the project inside.
  $source = Get-Field ('src=' + (Join-Path $PSScriptRoot 'cfn_review'))
  $run = @('run', '--rm', '--network', 'none', '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '--memory', '2g', '--pids-limit', '100',
    '--mount', "type=bind,$source,dst=/app/cfn_review,readonly")
  # What the terminal can do, because the tool can't see that from inside.
  if ($colour) { $run += '--env', 'FORCE_COLOR=1' }
  if ($toPerson) { $run += '--env', "COLUMNS=$([Console]::WindowWidth)" }
  # The commands that it shows must work as they are, also when the folder isn't in the PATH.
  $command = 'cfn-review'
  $found = Get-Command cfn-review -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not $found -or (Split-Path $found.Path) -ne $PSScriptRoot) {
    $command = Join-Path $PSScriptRoot 'cfn-review'
    if ((Get-Location).ProviderPath -eq $PSScriptRoot) { $command = '.\cfn-review' }
    elseif ($command -match '\s') { $command = "& `"$command`"" }
  }
  $run += '--env', "CFN_REVIEW_COMMAND=$command"

  $subject = @(); $full = ''; $name = ''; $isFolder = $false
  if ($target) {
    $full = Get-FullPath $target
    $isFolder = Test-Path -LiteralPath $full -PathType Container
    if ($isFolder) {
      $folder = $full; $typed = $target; $subject = @('.')
      if ($full.TrimEnd('\', '/') -notmatch '^([A-Za-z]:)?$') { $full = $folder = $full.TrimEnd('\', '/') }
    }
    else {
      $folder = [IO.Path]::GetDirectoryName($full)
      $typed = [IO.Path]::GetDirectoryName($target)
      $subject = @([IO.Path]::GetFileName($full))
    }
    if (-not $typed) { $typed = '.' }
    # Windows takes both kinds of slashes, and the tool writes this one.
    if ($onWindows) { $typed = $typed.Replace('\', '/') }
    if ($typed.Length -gt 1) { $typed = $typed.TrimEnd('/') }
    $name = Get-Plain (Get-Name $full)
    $place = '/work/' + (Get-Plain (Get-Name $folder))
    $run += '--mount', "type=bind,$(Get-Field "src=$folder"),dst=$place,readonly", '--workdir', $place
    $run += '--env', "CFN_REVIEW_FOLDER=$typed"
  }
  $run += $image

  if ($printed) {
    $code = Invoke-Docker ($run + $options + $subject)
    Test-Started $code
    exit $code
  }

  # --- where the report goes --------------------------------------------------------------

  # Before the review, so that nobody waits for a report that can't be saved.
  $reports = ''; $own = ''
  if (-not $output) {
    $user = $env:HOME
    if ($onWindows) { $user = $env:USERPROFILE }
    if (-not $user -or -not (Test-Path -LiteralPath $user -PathType Container)) {
      Stop-WithError 'there is no home folder for the report. Choose a place with --output'
    }
    if (-not $isFolder) { $name = [IO.Path]::GetFileNameWithoutExtension($name) }
    if (-not $name -or $name.StartsWith('.')) { $name = "project$name" }
    $reports = Join-Path $user 'cfn-reviews'
  }
  else { $output = Get-FullPath $output }

  function Test-Writable([string]$folder) { # leaves nothing behind
    try {
      $file = Join-Path $folder ('.cfn-review-' + [Guid]::NewGuid().ToString('N'))
      (New-Object IO.FileStream $file, 'CreateNew', 'Write', 'None').Dispose()
      Remove-Item -LiteralPath $file -Force
      $true
    }
    catch { $false }
  }

  # Two projects can have the same name, so each folder says whose it is.
  function Test-Own([string]$folder) {
    $note = Join-Path $folder 'project.txt'
    if (-not (Test-Path -LiteralPath $note -PathType Leaf)) { return $false }
    $owner = [IO.File]::ReadAllText($note)
    if ($onWindows) { $owner -ieq "$full`n" } else { $owner -ceq "$full`n" }
  }

  function Get-LastReport { # what the last review of this project found, if there was one
    $folder = Join-Path $reports $name
    for ($number = 2; Test-Path -LiteralPath $folder; $number++) {
      if (Test-Own $folder) {
        $last = Join-Path $folder 'last.json'
        if (Test-Path -LiteralPath $last -PathType Leaf) { $last }
        return
      }
      $folder = Join-Path $reports "$name-$number"
    }
  }

  function Get-OwnFolder { # finds the folder of this project, or makes one that nobody has
    $null = [IO.Directory]::CreateDirectory($reports)
    $folder = Join-Path $reports $name
    for ($number = 2; -not (Test-Own $folder); $number++) {
      try {
        $null = New-Item -ItemType Directory -Path $folder
        [IO.File]::WriteAllText((Join-Path $folder 'project.txt'), "$full`n", $utf8)
        return $folder
      }
      catch { if (-not (Test-Path -LiteralPath $folder)) { throw } }
      $folder = Join-Path $reports "$name-$number"
    }
    $folder
  }

  if ($reports) {
    $parent = $reports
    if (-not (Test-Path -LiteralPath $reports)) { $parent = $user }
    if (-not (Test-Writable $parent)) {
      Stop-WithError "reports can't be saved in $reports. Choose another place with --output"
    }
  }
  elseif ((Test-Path -LiteralPath $output -PathType Container) -or
    ($onWindows -and (Get-Name $output) -match '^(con|prn|aux|nul|com\d|lpt\d)(\.|$)')) {
    Stop-WithError "$output isn't a file. Choose another name with --output"
  }
  elseif (Test-Path -LiteralPath $output) {
    $before = [IO.File]::ReadAllText($output)
    if ($before -and -not $before.Contains('Made by cfn-review')) {
      Stop-WithError "$output exists and isn't a report of this tool. Choose another name with --output"
    }
    try { [IO.File]::OpenWrite($output).Dispose() }
    catch { Stop-WithError "$output can't be changed. Choose another name with --output" }
  }
  elseif (-not (Test-Writable ([IO.Path]::GetDirectoryName($output)))) {
    Stop-WithError "the report can't be saved as $output. Choose another place with --output"
  }

  # --- the review -------------------------------------------------------------------------

  if ($isFolder) {
    # Without the options: they are for the review, and --check only looks at the files.
    $code = Invoke-Docker ($run + '--check' + '.')
    Test-Started $code
    if ($code -ne 0) { exit 2 }
    if (-not $yes -and $toPerson -and -not [Console]::IsInputRedirected) {
      [Console]::Write("`nReview this? [Y/n] ")
      $answer = $Host.UI.ReadLine()
      if ($null -eq $answer) { exit 130 } # Ctrl-C, when that didn't end the script already
      if ($answer -and $answer -notmatch '^y') { exit 0 }
    }
    [Console]::Out.WriteLine()
  }

  # The options of a person come last, so their own --since wins.
  $since = @()
  if ($reports) {
    $last = Get-LastReport
    if ($last) {
      $mount = "type=bind,$(Get-Field "src=$last"),dst=/last.json,readonly"
      $run = $run[0..($run.Count - 2)] + '--mount' + $mount + $image # the image comes last
      $since = @('--since', '/last.json')
    }
  }
  $review = $since + $options + $subject

  Write-Busy 'Reviewing' "`n"
  $said = Join-Path $temporary 'said.txt'
  $code = Invoke-Docker ($run + '--format' + 'summary' + $review) $null $said
  if ($code -gt 1) {
    [Console]::Error.Write([IO.File]::ReadAllText($said))
    Test-Started $code
    if ($code -eq 137) { Stop-WithError 'the review needed more than 2 GB of memory. Give a smaller folder' }
    exit $code
  }
  Write-BusyHere 'Saving the full report'
  $page = Join-Path $temporary 'page.html'
  $data = Join-Path $temporary 'data.json'
  $html = Start-Docker ($run + '--format' + 'html' + $review) $page ''
  $jobs += $html
  if ($reports) { # at the same time as the HTML report, so that nobody waits longer
    $json = Start-Docker ($run + '--format' + 'json' + $review) $data ''
    $jobs += $json
  }
  $made = Wait-Docker $html
  $stored = 0
  if ($reports) { $stored = Wait-Docker $json }
  if ($made -gt 1) { Stop-WithError 'the HTML report can''t be made' }

  if ($reports) {
    try { $own = Get-OwnFolder }
    catch { Stop-WithError "reports can't be saved in $reports. Choose another place with --output" }
    $output = Join-Path $own 'report.html'
  }
  try { [IO.File]::Copy($page, $output, $true) }
  catch { Stop-WithError "the report can't be saved as $output" }
  if ($own) {
    # Only a whole file takes the place of the last one. Without it, the next review can't compare.
    try {
      if ($stored -gt 1) { throw 'no result' }
      $next = Join-Path $own 'next.json'
      $last = Join-Path $own 'last.json'
      [IO.File]::Copy($data, $next, $true)
      if ([IO.File]::Exists($last)) { [IO.File]::Replace($next, $last, [NullString]::Value) }
      else { [IO.File]::Move($next, $last) }
    }
    catch {
      Clear-Line
      [Console]::Error.WriteLine('warning: this result can''t be saved, so the next review can''t be compared with it')
    }
  }
  Clear-Line
  [Console]::Out.WriteLine("$(Paint '2' 'Full report:')        $output")
  exit $code
}
finally {
  foreach ($job in $jobs) { # still open only after Ctrl-C
    foreach ($copy in $job.Copies) { if ($copy.File -ne [IO.Stream]::Null) { $copy.File.Dispose() } }
  }
  Remove-Item -LiteralPath $temporary -Recurse -Force -ErrorAction SilentlyContinue
}
