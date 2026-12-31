<#
.SYNOPSIS
    RevSSH v0.2.0 release build (spec v1.1, section 3 / T2).

.DESCRIPTION
    1. Cleans the Go build environment. Every go invocation runs with an explicit
       environment (CGO_ENABLED=0, target GOOS/GOARCH, no inherited GOFLAGS /
       GOEXPERIMENT, GOTOOLCHAIN=local so no toolchain download, GOWORK=off); the
       calling shell's variables are never mutated.
    2. Builds into a clean staging directory and verifies every artifact:
       zero third-party modules, go version -m (CGO_ENABLED=0, GOOS, GOARCH,
       -trimpath=true, exact buildinfo path, no external dep), symbol stripping via
       go tool nm (the message is checked, never the exit code), and no local build
       path inside the bytes.
    3. Stages outside the Git worktree (system temp) so build scratch files can
       never dirty the tree; git revision and dirty state are captured before any
       staging directory exists.
    4. Emits exactly 4 binaries + SHA256SUMS + BUILDINFO and runs
       scripts/check_gates.ps1 against the staged set. Any failure exits non-zero
       and leaves the previous OutDir untouched (nothing is published).
    5. Publishes with an atomic directory swap: the complete staged set is copied
       to a sibling publish directory, the old OutDir is moved to a backup
       directory, the publish directory is renamed into place and the final set
       (exactly 4 binaries + SHA256SUMS + BUILDINFO) plus checksums are verified;
       any failure restores the previous OutDir. Legacy single-binary names and
       stray files disappear with the old directory.

    go1.27.0 records -trimpath=true in the build info but never records -ldflags, so
    -s / -w are proven structurally (go tool nm finds no symbol table).

    Exit codes: 0 published, 1 build, verification or gate failure.
#>
[CmdletBinding()]
param(
    [string]$OutDir = ""
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$script:CleanEnvNames = @("CGO_ENABLED", "GOOS", "GOARCH", "GOFLAGS", "GOEXPERIMENT", "GOTOOLCHAIN", "GOWORK")

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function Find-Go {
    foreach ($name in @("go.exe", "go")) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($null -ne $cmd) { return $cmd.Source }
    }
    throw "go executable not found in PATH"
}

# Quotes one argument for a Windows command line (CommandLineToArgvW rules).
function ConvertTo-ArgvToken {
    param([string]$Argument)
    if ($Argument.Length -gt 0 -and $Argument -notmatch '[\s"]') { return $Argument }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('"')
    $backslashes = 0
    foreach ($ch in $Argument.ToCharArray()) {
        if ($ch -eq [char]'\') { $backslashes = $backslashes + 1; continue }
        if ($ch -eq [char]'"') {
            [void]$sb.Append(('\' * (2 * $backslashes + 1)))
            [void]$sb.Append('"')
            $backslashes = 0
            continue
        }
        if ($backslashes -gt 0) {
            [void]$sb.Append(('\' * $backslashes))
            $backslashes = 0
        }
        [void]$sb.Append($ch)
    }
    if ($backslashes -gt 0) { [void]$sb.Append(('\' * (2 * $backslashes))) }
    [void]$sb.Append('"')
    return $sb.ToString()
}

# Runs a native command with stdout/stderr captured separately (async reads avoid
# pipe deadlocks) under a temporary environment. A $null value removes the variable
# for the child only; the caller's process environment is restored afterwards.
function Invoke-Native {
    param(
        [string]$Exe,
        [string[]]$Arguments,
        [string]$WorkDir,
        [hashtable]$Environment = @{},
        [switch]$InheritEnvironment
    )
    $env = @{}
    foreach ($key in $Environment.Keys) { $env[$key] = $Environment[$key] }
    if (-not $InheritEnvironment) {
        # Always strip the build-relevant variables unless an override is given.
        foreach ($key in $script:CleanEnvNames) {
            if (-not $env.ContainsKey($key)) { $env[$key] = $null }
        }
    }
    $saved = @{}
    foreach ($key in $env.Keys) {
        $saved[$key] = [System.Environment]::GetEnvironmentVariable($key, [System.EnvironmentVariableTarget]::Process)
    }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $tokens = @($Arguments | ForEach-Object { ConvertTo-ArgvToken ([string]$_) })
    $psi.Arguments = ($tokens -join " ")
    $psi.WorkingDirectory = $WorkDir
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $exitCode = -1
    $stdout = ""
    $stderr = ""
    try {
        foreach ($key in $env.Keys) {
            [System.Environment]::SetEnvironmentVariable($key, [string]$env[$key], [System.EnvironmentVariableTarget]::Process)
        }
        if (-not $proc.Start()) { throw "failed to start $Exe" }
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()
        $proc.WaitForExit()
        $stdout = $stdoutTask.Result
        $stderr = $stderrTask.Result
        $exitCode = $proc.ExitCode
    } finally {
        foreach ($key in $saved.Keys) {
            [System.Environment]::SetEnvironmentVariable($key, $saved[$key], [System.EnvironmentVariableTarget]::Process)
        }
        $proc.Dispose()
    }
    return @{ ExitCode = $exitCode; StdOut = $stdout; StdErr = $stderr }
}

# Host-flavoured clean environment (no GOOS/GOARCH override).
function Get-CleanEnvironment {
    $env = @{}
    foreach ($key in $script:CleanEnvNames) { $env[$key] = $null }
    $env["CGO_ENABLED"] = "0"
    $env["GOTOOLCHAIN"] = "local"
    $env["GOWORK"] = "off"
    return $env
}

# Clean environment for one cross-compilation target.
function Get-TargetEnvironment {
    param([string]$Goos, [string]$Goarch)
    $env = Get-CleanEnvironment
    $env["GOOS"] = $Goos
    $env["GOARCH"] = $Goarch
    return $env
}

function Read-ArtifactText {
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    # Latin-1 keeps a strict 1 byte <-> 1 char mapping so searches are byte-exact.
    return [System.Text.Encoding]::GetEncoding(28591).GetString($bytes)
}

function Write-AsciiFile {
    param([string]$Path, [string[]]$Lines)
    $text = (($Lines -join "`n") + "`n")
    [System.IO.File]::WriteAllText($Path, $text, [System.Text.Encoding]::ASCII)
}

function Get-Sha256Hex {
    param([string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

# Parses `go version -m` output into @{ Path; Build (set of "key=value"); Deps }.
function Read-BuildInfo {
    param([string[]]$Lines)
    $info = @{ Path = ""; Build = @{}; Deps = 0 }
    foreach ($line in $Lines) {
        if (-not $line.StartsWith("`t")) { continue }
        $parts = $line.TrimStart("`t").Split("`t")
        if ($parts.Length -lt 2) { continue }
        $key = $parts[0]
        if ($key -eq "path") { $info.Path = $parts[1].Trim() }
        elseif ($key -eq "build") { $info.Build[$parts[1].Trim()] = $true }
        elseif ($key -eq "dep") { $info.Deps = $info.Deps + 1 }
    }
    return $info
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
$staging = ""
$publishDir = ""
$exitCode = 1
try {
    $scriptsDir = $PSScriptRoot
    if ([string]::IsNullOrEmpty($scriptsDir)) { $scriptsDir = (Get-Location).Path }
    $repoRoot = Split-Path -Parent $scriptsDir
    $codeDir = Join-Path $repoRoot "code"
    $gateScript = Join-Path $scriptsDir "check_gates.ps1"
    if ([string]::IsNullOrEmpty($OutDir)) {
        $OutDir = Join-Path $repoRoot "dist"
    } elseif (-not [System.IO.Path]::IsPathRooted($OutDir)) {
        $OutDir = Join-Path $repoRoot $OutDir
    }
    $goPath = Find-Go
    if (-not (Test-Path -LiteralPath $codeDir -PathType Container)) { throw "code directory not found: $codeDir" }
    if (-not (Test-Path -LiteralPath (Join-Path $codeDir "go.mod") -PathType Leaf)) { throw "go.mod not found in $codeDir" }
    if (-not (Test-Path -LiteralPath $gateScript -PathType Leaf)) { throw "gate script not found: $gateScript" }

    $targets = @(
        @{ Name = "revssh-linux-amd64";              GOOS = "linux";   GOARCH = "amd64"; Package = "./cmd/revssh";         Path = "revssh/cmd/revssh" },
        @{ Name = "revssh-client-windows-amd64.exe"; GOOS = "windows"; GOARCH = "amd64"; Package = "./cmd/revssh-client"; Path = "revssh/cmd/revssh-client" },
        @{ Name = "revssh-client-linux-amd64";       GOOS = "linux";   GOARCH = "amd64"; Package = "./cmd/revssh-client"; Path = "revssh/cmd/revssh-client" },
        @{ Name = "revssh-client-linux-arm64";       GOOS = "linux";   GOARCH = "arm64"; Package = "./cmd/revssh-client"; Path = "revssh/cmd/revssh-client" }
    )
    $textFiles = @("SHA256SUMS", "BUILDINFO")
    $binaryNames = @($targets | ForEach-Object { $_.Name })

    # Capture VCS state BEFORE staging (or any other scratch file) exists, so a
    # clean worktree is always reported as clean.
    $gitRevision = "unknown"
    $gitDirtyText = "unknown"
    $git = Get-Command git -ErrorAction SilentlyContinue
    if ($null -ne $git) {
        $rev = Invoke-Native -Exe $git.Source -Arguments @("-C", $repoRoot, "rev-parse", "HEAD") -WorkDir $repoRoot -Environment @{} -InheritEnvironment
        if ($rev.ExitCode -eq 0) { $gitRevision = $rev.StdOut.Trim() }
        $st = Invoke-Native -Exe $git.Source -Arguments @("-C", $repoRoot, "status", "--porcelain") -WorkDir $repoRoot -Environment @{} -InheritEnvironment
        if ($st.ExitCode -eq 0) { $gitDirtyText = ([string](-not [string]::IsNullOrWhiteSpace($st.StdOut))).ToLowerInvariant() }
    }

    # Hard gate: zero third-party modules.
    $mods = Invoke-Native -Exe $goPath -Arguments @("list", "-m", "all") -WorkDir $codeDir -Environment (Get-CleanEnvironment)
    if ($mods.ExitCode -ne 0) { throw ("go list -m all failed: " + $mods.StdErr.Trim()) }
    $modLines = @($mods.StdOut -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
    if ($modLines.Count -ne 1 -or $modLines[0] -ne "revssh") {
        throw ("go.mod must have zero third-party dependencies; go list -m all yielded: " + ($modLines -join ", "))
    }

    $goVersion = Invoke-Native -Exe $goPath -Arguments @("version") -WorkDir $codeDir -Environment (Get-CleanEnvironment)
    if ($goVersion.ExitCode -ne 0) { throw ("go version failed: " + $goVersion.StdErr.Trim()) }
    $goVersionText = $goVersion.StdOut.Trim()

    # Staging must live outside the Git worktree: a scratch directory inside the
    # repository is an untracked entry, which makes Go stamp vcs.modified=true on
    # later builds and makes git status report a dirty tree.
    $outParent = Split-Path -Parent $OutDir
    $staging = Join-Path ([System.IO.Path]::GetTempPath()) ("revssh-build-staging-" + [guid]::NewGuid().ToString("N"))
    $repoRootPrefix = [System.IO.Path]::GetFullPath($repoRoot).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    if ([System.IO.Path]::GetFullPath($staging).StartsWith($repoRootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw ("staging directory must be outside the Git worktree: " + $staging)
    }
    if (Test-Path -LiteralPath $staging) { throw "staging directory already exists: $staging" }
    New-Item -ItemType Directory -Path $staging -Force | Out-Null

    $pathNeedles = @($repoRoot, ($repoRoot -replace '\\', '/'), $codeDir, ($codeDir -replace '\\', '/')) | Sort-Object -Unique
    $artifactRows = @()
    foreach ($t in $targets) {
        $artifact = Join-Path $staging $t.Name
        Write-Host "[build] $($t.Name) (GOOS=$($t.GOOS) GOARCH=$($t.GOARCH) CGO_ENABLED=0 -trimpath -ldflags=-s -w)"
        $r = Invoke-Native -Exe $goPath -Arguments @("build", "-trimpath", "-ldflags", "-s -w", "-o", $artifact, $t.Package) -WorkDir $codeDir -Environment (Get-TargetEnvironment -Goos $t.GOOS -Goarch $t.GOARCH)
        if ($r.ExitCode -ne 0) {
            throw ("go build failed for " + $t.Name + " (exit " + $r.ExitCode + "): " + $r.StdErr.Trim())
        }
        $item = Get-Item -LiteralPath $artifact -ErrorAction Stop
        if ($item.Length -le 0) { throw "empty artifact produced: $artifact" }

        # go version -m: build settings, exact main-package path, zero external deps.
        $meta = Invoke-Native -Exe $goPath -Arguments @("version", "-m", $artifact) -WorkDir $codeDir -Environment (Get-CleanEnvironment)
        if ($meta.ExitCode -ne 0) {
            throw ("go version -m failed for " + $t.Name + ": " + $meta.StdErr.Trim())
        }
        $info = Read-BuildInfo -Lines @($meta.StdOut -split "`r?`n")
        $required = @{
            "CGO_ENABLED" = "0"
            "GOOS"        = $t.GOOS
            "GOARCH"      = $t.GOARCH
            "-trimpath"   = "true"
        }
        foreach ($key in @("CGO_ENABLED", "GOOS", "GOARCH", "-trimpath")) {
            $want = $key + "=" + $required[$key]
            if (-not $info.Build.ContainsKey($want)) {
                throw ("artifact verification failed for " + $t.Name + ": build info lacks '" + $want + "'`n" + $meta.StdOut.Trim())
            }
        }
        if ($info.Path -ne $t.Path) {
            throw ("artifact verification failed for " + $t.Name + ": build info path is '" + $info.Path + "', want exactly '" + $t.Path + "'")
        }
        if ($info.Deps -ne 0) {
            throw ("artifact verification failed for " + $t.Name + ": external module dependency detected`n" + $meta.StdOut.Trim())
        }
        $dirty = $info.Build.ContainsKey("vcs.modified=true")

        # Symbol stripping: trust the message, never the exit code.
        $nm = Invoke-Native -Exe $goPath -Arguments @("tool", "nm", $artifact) -WorkDir $codeDir -Environment (Get-CleanEnvironment)
        $nmText = ($nm.StdOut + "`n" + $nm.StdErr)
        if ($nmText -notmatch 'no symbols|no symbol section') {
            throw ("symbol stripping check failed for " + $t.Name + " (go tool nm exit " + $nm.ExitCode + "): " + $nmText.Trim())
        }

        # No local build path inside the bytes (trimpath proof independent of build info).
        $text = Read-ArtifactText -Path $artifact
        foreach ($needle in $pathNeedles) {
            if ($needle.Length -ge 4 -and $text.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                throw ("artifact verification failed for " + $t.Name + ": embeds local build path '" + $needle + "'")
            }
        }

        $sha = Get-Sha256Hex -Path $artifact
        $artifactRows += @{ Name = $t.Name; GOOS = $t.GOOS; GOARCH = $t.GOARCH; Path = $t.Path; Sha256 = $sha; Bytes = $item.Length; Dirty = $dirty }
        if ($dirty) { Write-Host "[warn] $($t.Name): built from a modified working tree (vcs.modified=true)" }
        Write-Host "[ok] $($t.Name) ($($item.Length) bytes, CGO_ENABLED=0, GOOS=$($t.GOOS), GOARCH=$($t.GOARCH), -trimpath=true, symbols stripped, path=$($t.Path), sha256=$sha)"
    }

    # BUILDINFO (text, LF, ASCII; no local paths).
    $buildTime = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
    $infoLines = @(
        "# RevSSH build info (generated by scripts/build.ps1)",
        ("build_time_utc=" + $buildTime),
        ("go_version=" + ($goVersionText -replace '^go version\s+', '')),
        ("git_revision=" + $gitRevision),
        ("git_dirty=" + $gitDirtyText),
        "build_flags=-trimpath -ldflags=-s -w CGO_ENABLED=0",
        ("artifacts=" + ($binaryNames -join ",")),
        "# name|goos/goarch|main_package_path|sha256|bytes"
    )
    foreach ($row in $artifactRows) {
        $infoLines += ($row.Name + "|" + $row.GOOS + "/" + $row.GOARCH + "|" + $row.Path + "|" + $row.Sha256 + "|" + $row.Bytes)
    }
    Write-AsciiFile -Path (Join-Path $staging "BUILDINFO") -Lines $infoLines

    # SHA256SUMS: "<64 lowercase hex>  <relative name>" for binaries + BUILDINFO.
    $sumLines = @()
    foreach ($name in ($binaryNames + @("BUILDINFO"))) {
        $sumLines += ((Get-Sha256Hex -Path (Join-Path $staging $name)) + "  " + $name)
    }
    Write-AsciiFile -Path (Join-Path $staging "SHA256SUMS") -Lines $sumLines

    # Mechanical gates against the staged set (same code path as a standalone run).
    Write-Host "[gate] running scripts/check_gates.ps1 against staging"
    $hostExe = (Get-Process -Id $PID).Path
    $gate = Invoke-Native -Exe $hostExe -Arguments @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $gateScript, "-RepoRoot", $repoRoot, "-DistDir", $staging) -WorkDir $repoRoot -Environment @{} -InheritEnvironment
    if ($gate.StdOut.Trim().Length -gt 0) { Write-Host $gate.StdOut.TrimEnd() }
    if ($gate.StdErr.Trim().Length -gt 0) { Write-Host $gate.StdErr.TrimEnd() }
    if ($gate.ExitCode -ne 0) {
        throw ("check_gates.ps1 failed (exit " + $gate.ExitCode + "); nothing published")
    }

    # Publish with an atomic directory swap: copy the complete verified set into a
    # sibling publish directory, move the old OutDir aside, rename the publish
    # directory into place, then re-verify the final set and checksums. Any failure
    # restores the old OutDir; the final directory is exactly the 4 binaries +
    # SHA256SUMS + BUILDINFO (legacy single-binary names and stray files disappear
    # together with the old directory).
    $expectedSet = @($binaryNames + $textFiles)
    $stagedEntries = @(Get-ChildItem -LiteralPath $staging -Force | ForEach-Object { $_.Name } | Sort-Object)
    $stagedDelta = @(Compare-Object -ReferenceObject @($expectedSet | Sort-Object) -DifferenceObject $stagedEntries)
    if ($stagedDelta.Count -ne 0) {
        throw ("staging must contain exactly the 4 binaries + SHA256SUMS + BUILDINFO; delta: " + (($stagedDelta | ForEach-Object { $_.SideIndicator + " " + $_.InputObject }) -join ", "))
    }
    if (-not (Test-Path -LiteralPath $outParent -PathType Container)) {
        New-Item -ItemType Directory -Path $outParent -Force | Out-Null
    }
    $hadOutDir = Test-Path -LiteralPath $OutDir
    if ($hadOutDir -and -not (Test-Path -LiteralPath $OutDir -PathType Container)) {
        throw ("OutDir exists but is not a directory: " + $OutDir)
    }
    $swapId = [guid]::NewGuid().ToString("N")
    $publishDir = Join-Path $outParent (".revssh-publish-" + $swapId)
    $backupOut = Join-Path $outParent (".revssh-old-" + $swapId)
    $outSwapped = $false
    $backupMoved = $false
    try {
        New-Item -ItemType Directory -Path $publishDir -Force | Out-Null
        foreach ($name in $expectedSet) {
            $src = Join-Path $staging $name
            $dst = Join-Path $publishDir $name
            Copy-Item -LiteralPath $src -Destination $dst -Force
            if ((Get-Sha256Hex -Path $dst) -ne (Get-Sha256Hex -Path $src)) {
                throw ("publish staging copy checksum mismatch for " + $name)
            }
        }
        $publishEntries = @(Get-ChildItem -LiteralPath $publishDir -Force | ForEach-Object { $_.Name } | Sort-Object)
        $publishDelta = @(Compare-Object -ReferenceObject @($expectedSet | Sort-Object) -DifferenceObject $publishEntries)
        if ($publishDelta.Count -ne 0) {
            throw ("publish directory must contain exactly the 4 binaries + SHA256SUMS + BUILDINFO; delta: " + (($publishDelta | ForEach-Object { $_.SideIndicator + " " + $_.InputObject }) -join ", "))
        }

        if ($hadOutDir) {
            Move-Item -LiteralPath $OutDir -Destination $backupOut
            $backupMoved = $true
        }
        Move-Item -LiteralPath $publishDir -Destination $OutDir
        $outSwapped = $true

        $finalEntries = @(Get-ChildItem -LiteralPath $OutDir -Force | ForEach-Object { $_.Name } | Sort-Object)
        $finalDelta = @(Compare-Object -ReferenceObject @($expectedSet | Sort-Object) -DifferenceObject $finalEntries)
        if ($finalDelta.Count -ne 0) {
            throw ("OutDir after publish must contain exactly the 4 binaries + SHA256SUMS + BUILDINFO; delta: " + (($finalDelta | ForEach-Object { $_.SideIndicator + " " + $_.InputObject }) -join ", "))
        }
        foreach ($row in $artifactRows) {
            $publishedSha = Get-Sha256Hex -Path (Join-Path $OutDir $row.Name)
            if ($publishedSha -ne $row.Sha256) { throw ("published artifact checksum mismatch for " + $row.Name) }
        }
        foreach ($name in $textFiles) {
            if ((Get-Sha256Hex -Path (Join-Path $OutDir $name)) -ne (Get-Sha256Hex -Path (Join-Path $staging $name))) {
                throw ("published " + $name + " checksum mismatch")
            }
        }
    } catch {
        $publishError = $_.Exception.Message
        if (Test-Path -LiteralPath $publishDir) { Remove-Item -LiteralPath $publishDir -Recurse -Force -ErrorAction SilentlyContinue }
        if ($outSwapped -and (Test-Path -LiteralPath $OutDir)) { Remove-Item -LiteralPath $OutDir -Recurse -Force -ErrorAction SilentlyContinue }
        if ($backupMoved -and (Test-Path -LiteralPath $backupOut)) {
            try {
                Move-Item -LiteralPath $backupOut -Destination $OutDir
            } catch {
                Write-Host ("[build] FAILED to restore previous OutDir from " + $backupOut + ": " + $_.Exception.Message)
            }
        }
        throw ("publish failed, previous OutDir restored: " + $publishError)
    }
    if ($backupMoved -and (Test-Path -LiteralPath $backupOut)) {
        Remove-Item -LiteralPath $backupOut -Recurse -Force -ErrorAction SilentlyContinue
    }

    Write-Host "[done] artifacts in $OutDir"
    foreach ($name in ($binaryNames + $textFiles)) {
        Write-Host ("        " + $name)
    }
    $exitCode = 0
} catch {
    Write-Host ("[build] FAILED: " + $_.Exception.Message)
    $exitCode = 1
} finally {
    if (-not [string]::IsNullOrEmpty($staging) -and (Test-Path -LiteralPath $staging)) {
        Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (-not [string]::IsNullOrEmpty($publishDir) -and (Test-Path -LiteralPath $publishDir)) {
        Remove-Item -LiteralPath $publishDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
exit $exitCode
