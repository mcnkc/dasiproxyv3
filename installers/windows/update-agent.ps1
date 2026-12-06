# dasiiproxy update agent for Windows. Registered by the installers as the
# scheduled task "dasiiproxy-update", started every minute:
#   - install.ps1 (git + PM2): runs as the installing administrator (S4U,
#     highest privileges), the account PM2 runs under: -Kind ps1
#   - dasiiproxy-setup.exe: runs as SYSTEM, like the service: -Kind exe
#
# It does nothing unless the dashboard wrote
# C:\ProgramData\dasiiproxy\update\request.json. Then it takes the release
# tag from it, checks it against a strict pattern, and runs what an admin
# would run by hand with that tag:
#   ps1: DASIIPROXY_REF=<tag> DASIIPROXY_YES=1 installers\windows\install.ps1
#        (backup, checkout, npm ci, PM2 restart, rollback on failure)
#   exe: download the tag's source zip from GitHub, build the installer
#        from it (installers\windows\exe\build.ps1) and run it with /yes;
#        the previous code is copied aside first and put back on failure.
# Progress goes to update\status.json for the dashboard.
# Messages are Turkish (shown in the dashboard); comments are English. The
# file is saved as UTF-8 with a BOM so Windows PowerShell 5.1 reads them
# right.

param(
    [ValidateSet('ps1', 'exe')]
    [string]$Kind = 'ps1'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Same pattern as src/update/releases.js (TAG_RE).
$TagPattern = '^v[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-[0-9A-Za-z.]{1,32})?$'
$MinMajor   = 3
$MinMinor   = 5
$Repo       = if ($env:DASIIPROXY_UPDATE_REPO) { $env:DASIIPROXY_UPDATE_REPO } else { 'mcnkc/dasiproxyv3' }
$CodeDir    = Join-Path $env:ProgramFiles 'dasiiproxy'
$DataDir    = Join-Path $env:ProgramData 'dasiiproxy'
$UpdDir     = Join-Path $DataDir 'update'
$WorkRoot   = Join-Path (Join-Path $env:ProgramData 'dasiiproxy-backups') 'update'
$RequestFile = Join-Path $UpdDir 'request.json'
$StatusFile  = Join-Path $UpdDir 'status.json'
$Utf8 = New-Object System.Text.UTF8Encoding $false

function Remove-Request { Remove-Item -LiteralPath $RequestFile -Force -ErrorAction SilentlyContinue }

if (-not (Test-Path -LiteralPath $RequestFile)) { exit 0 }

$script:Id = ''
$script:Tag = 'v0.0.0'
$script:From = ''
$script:Started = (Get-Date).ToUniversalTime().ToString('o')
$script:LogLines = New-Object System.Collections.Generic.List[string]

function Add-Log([string]$Line) {
    foreach ($l in ($Line -split "`r?`n")) { if ($l.Trim()) { $script:LogLines.Add($l) } }
}

# status.json for the dashboard, written atomically.
function Write-Status([string]$State, [string]$Message) {
    $tail = @($script:LogLines | Select-Object -Last 60)
    $obj = [ordered]@{
        id         = $script:Id
        tag        = $script:Tag
        from       = $script:From
        state      = $State
        startedAt  = $script:Started
        finishedAt = $(if ($State -eq 'running') { $null } else { (Get-Date).ToUniversalTime().ToString('o') })
        message    = $Message
        log        = $tail
    }
    $tmp = "$StatusFile.tmp"
    [IO.File]::WriteAllText($tmp, (ConvertTo-Json -InputObject $obj -Depth 3 -Compress), $Utf8)
    Move-Item -LiteralPath $tmp -Destination $StatusFile -Force
}

function Get-CodeVersion {
    try { 'v' + ((Get-Content -Raw -LiteralPath (Join-Path $CodeDir 'package.json')) | ConvertFrom-Json).version } catch { '' }
}

# Runs a program, collecting its output into the log; returns the exit code.
function Invoke-Logged([string]$File, [string[]]$Arguments) {
    $out = [IO.Path]::GetTempFileName()
    $err = [IO.Path]::GetTempFileName()
    try {
        $quoted = $Arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }
        $p = Start-Process -FilePath $File -ArgumentList $quoted -Wait -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError $err
        Add-Log (Get-Content -Raw -LiteralPath $out -ErrorAction SilentlyContinue | Out-String)
        Add-Log (Get-Content -Raw -LiteralPath $err -ErrorAction SilentlyContinue | Out-String)
        return $p.ExitCode
    } finally {
        Remove-Item -LiteralPath $out, $err -Force -ErrorAction SilentlyContinue
    }
}

$PowerShellExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

# The work dir holds the installer copy, the downloaded source and the
# built setup exe that this (elevated) agent runs, so it must sit in a tree
# only administrators can write. Users may create folders in ProgramData:
# the backup dir must already exist (both installers create it admin-only),
# be no link, be owned by Administrators or SYSTEM and grant write access to
# no one else; the update dir below it is created the same way.
$TrustedSids = @('S-1-5-32-544', 'S-1-5-18', [Security.Principal.WindowsIdentity]::GetCurrent().User.Value)
$WriteRights = [Security.AccessControl.FileSystemRights]'Write, Delete, DeleteSubdirectoriesAndFiles, ChangePermissions, TakeOwnership'
# -Strict: no access at all for anyone else, not even read. For the work
# root, which holds the lock file: a user who can read it could open the
# lock first and hold it (the same block the mutex had).
function Test-AdminOnlyDir([string]$Dir, [switch]$Strict) {
    $item = Get-Item -LiteralPath $Dir -Force -ErrorAction SilentlyContinue
    if (-not $item -or -not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $false }
    # The .NET call, not Get-Acl: no module autoload to depend on.
    $acl = if ($PSVersionTable.PSEdition -eq 'Core') { [IO.FileSystemAclExtensions]::GetAccessControl([IO.DirectoryInfo]$item) } else { $item.GetAccessControl() }
    if ($acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -notin $TrustedSids) { return $false }
    foreach ($ace in $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        if ($ace.AccessControlType -ne 'Allow' -or $ace.IdentityReference.Value -in $TrustedSids) { continue }
        if ($Strict -or ($ace.FileSystemRights -band $WriteRights)) { return $false }
    }
    return $true
}
function New-AdminOnlyDir([string]$Dir) {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in ($TrustedSids | Select-Object -Unique)) {
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $sid), 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    # Created with its ACL in one step (Windows PowerShell 5.1 / .NET
    # Framework; FileSystemAclExtensions on PowerShell 7).
    if ($PSVersionTable.PSEdition -eq 'Core') { $null = [IO.FileSystemAclExtensions]::Create([IO.DirectoryInfo]::new($Dir), $acl) }
    else { $null = [IO.Directory]::CreateDirectory($Dir, $acl) }
}

# One run at a time (the task also ignores overlapping starts): a lock file
# in the admin-only work root, held open with no sharing for the whole run.
# Not a named Global\ mutex: any local user can create that one first and
# hold it, which blocks every update. The file outlives a crashed run, so
# only the open handle counts, never whether the file exists; Windows closes
# the handle when the process ends. .NET opens it non-inheritable, so the
# installer and the service it starts do not keep holding it.
function Enter-AgentLock([string]$Path) {
    try {
        return [IO.File]::Open($Path, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
    } catch [IO.IOException] {
        # ERROR_SHARING_VIOLATION or ERROR_LOCK_VIOLATION: another run has it.
        if (($_.Exception.HResult -band 0xFFFF) -in 32, 33) { return $null }
        throw
    }
}

$lock = $null
$script:DirRefused = $false
try {
    $backupRoot = Split-Path -Parent $WorkRoot
    # A fresh install may not have made it yet; created admin-only here, and
    # an existing one (perhaps planted by a user) must already be admin-only.
    # Checked before the lock: the lock file lives in it.
    if (-not (Test-Path -LiteralPath $backupRoot)) { New-AdminOnlyDir $backupRoot }
    if (-not (Test-AdminOnlyDir $backupRoot)) { $script:DirRefused = $true; throw "$backupRoot yalnızca yöneticilerin yazabildiği bir klasör değil; kurulum programını yeniden çalıştırın." }
    if (-not (Test-Path -LiteralPath $WorkRoot)) { New-AdminOnlyDir $WorkRoot }
    if (-not (Test-AdminOnlyDir $WorkRoot -Strict)) { $script:DirRefused = $true; throw "$WorkRoot yalnızca yöneticilerin erişebildiği bir klasör değil." }
    # Taken before the request is read: a run that does not hold it reads
    # and writes nothing (status, request).
    $lock = Enter-AgentLock (Join-Path $WorkRoot 'agent.lock')
    if (-not $lock) { exit 0 }
    # The run that held the lock before may have taken the request already.
    if (-not (Test-Path -LiteralPath $RequestFile)) { exit 0 }

    # The request is read once and removed as soon as status.json says what
    # happens to it (a broken request is not retried every minute, and the
    # dashboard never sees neither a request nor a running job).
    $item = Get-Item -LiteralPath $RequestFile -Force
    $raw = $null
    if (-not ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $item.Length -le 4096) {
        $raw = [IO.File]::ReadAllText($RequestFile)
    }
    $script:From = Get-CodeVersion
    $req = $null
    if ($raw) { try { $req = $raw | ConvertFrom-Json } catch { $req = $null } }
    $tag = if ($req -and ($req.PSObject.Properties.Name -contains 'tag')) { [string]$req.tag } else { '' }
    $id = if ($req -and ($req.PSObject.Properties.Name -contains 'id')) { [string]$req.id } else { '' }
    if ($id -match '^[a-f0-9]{1,32}$') { $script:Id = $id }

    if ($tag -cnotmatch $TagPattern) {
        Write-Status 'failed' 'Geçersiz sürüm etiketi; istek yok sayıldı.'
        Remove-Request
        exit 1
    }
    $script:Tag = $tag
    # Oldest release that ships this agent (MIN_TARGET in
    # src/update/manager.js), checked here too: the request file is written
    # by the service, so the dashboard's checks alone do not bind this agent.
    $parts = $tag.Substring(1).Split('-')[0].Split('.') | ForEach-Object { [int]$_ }
    if ($parts[0] -lt $MinMajor -or ($parts[0] -eq $MinMajor -and $parts[1] -lt $MinMinor)) {
        Write-Status 'failed' "$tag güncelleme aracısını içermiyor; en az v$MinMajor.$MinMinor.0 kurulabilir."
        Remove-Request
        exit 1
    }
    Write-Status 'running' "Kuruluyor: $tag"
    Remove-Request

    $work = Join-Path $WorkRoot ((Get-Date).ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0, 8))
    New-AdminOnlyDir $work

    if ($Kind -eq 'ps1') {
        # A copy of the installer: it checks out another commit of the code
        # dir while it runs.
        $src = Join-Path $CodeDir 'installers\windows\install.ps1'
        if (-not (Test-Path -LiteralPath $src)) { $src = Join-Path $CodeDir 'install.ps1' }
        $copy = Join-Path $work 'install.ps1'
        Copy-Item -LiteralPath $src -Destination $copy
        $env:DASIIPROXY_REF = $tag
        $env:DASIIPROXY_YES = '1'
        $code = Invoke-Logged $PowerShellExe @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $copy)
        if ($code -eq 0) {
            Write-Status 'done' "$($script:From) -> $tag kuruldu."
        } elseif ($code -eq 3) {
            # install.ps1 (3.5.0+) exits 3 after it rolled back on its own.
            Write-Status 'rolledBack' "$tag başlamadı; $(Get-CodeVersion) sürümüne geri dönüldü."
        } else {
            # install.ps1 rolls back on its own when the new version does not
            # start; its output is in the console code page, so the code dir
            # decides what is running now, not the text.
            $now = Get-CodeVersion
            Write-Status 'failed' "Kurulum tamamlanamadı (çıkış kodu $code); çalışan sürüm: $now."
        }
    } else {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $zip = Join-Path $work 'source.zip'
        Add-Log "İndiriliyor: https://codeload.github.com/$Repo/zip/refs/tags/$tag"
        Invoke-WebRequest -UseBasicParsing -Uri "https://codeload.github.com/$Repo/zip/refs/tags/$tag" -OutFile $zip
        $srcRoot = Join-Path $work 'source'
        Expand-Archive -LiteralPath $zip -DestinationPath $srcRoot
        $project = @(Get-ChildItem -LiteralPath $srcRoot -Directory)[0].FullName
        $build = Join-Path $project 'installers\windows\exe\build.ps1'
        if (-not (Test-Path -LiteralPath $build)) { throw "build.ps1 bulunamadı: $tag bu güncelleme yöntemini desteklemiyor." }
        $dist = Join-Path $work 'dist'
        Add-Log 'Kurulum programı derleniyor...'
        $code = Invoke-Logged $PowerShellExe @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $build, '-Project', $project, '-Out', $dist)
        if ($code -ne 0) { throw "Derleme başarısız oldu (çıkış kodu $code)." }
        # The running code, kept until the new version is up.
        $prev = Join-Path $work 'previous'
        $null = & robocopy $CodeDir $prev /MIR /NFL /NDL /NJH /NJS /NP /R:1 /W:1
        if ($LASTEXITCODE -ge 8) { throw "Önceki sürüm yedeklenemedi (robocopy $LASTEXITCODE)." }
        $code = Invoke-Logged (Join-Path $dist 'dasiiproxy-setup.exe') @('/yes')
        if ($code -eq 0) {
            Write-Status 'done' "$($script:From) -> $tag kuruldu."
            Remove-Item -LiteralPath $srcRoot, $zip, $dist -Recurse -Force -ErrorAction SilentlyContinue
        } else {
            Add-Log "Yeni sürüm başlamadı; önceki sürüme ($($script:From)) geri dönülüyor..."
            & (Join-Path $env:SystemRoot 'System32\schtasks.exe') /End /TN dasiiproxy | Out-Null
            Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object { $_.CommandLine -like "*$CodeDir\server.js*" } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
            Start-Sleep -Seconds 1
            $null = & robocopy $prev $CodeDir /MIR /NFL /NDL /NJH /NJS /NP /R:2 /W:1
            & (Join-Path $env:SystemRoot 'System32\schtasks.exe') /Run /TN dasiiproxy | Out-Null
            Write-Status 'rolledBack' "$tag başlamadı (çıkış kodu $code); $($script:From) sürümüne geri dönüldü."
        }
    }
    # Keep only the newest work dirs (they hold a copy of the old code).
    Get-ChildItem -LiteralPath $WorkRoot -Directory | Sort-Object Name -Descending | Select-Object -Skip 2 | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
} catch {
    # Without the lock this run owns neither the status nor the request (a
    # running agent may be writing them); a refused dir is still reported.
    if (-not $lock -and -not $script:DirRefused) { exit 0 }
    Add-Log $_.Exception.Message
    try { Write-Status 'failed' $_.Exception.Message } catch { }
    Remove-Request
    exit 1
} finally {
    # The file stays: deleting it would race the next run's open.
    if ($lock) { $lock.Dispose() }
}
