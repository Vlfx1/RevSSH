<#
.SYNOPSIS
    RevSSH v0.2.0 mechanical gates (spec v1.1, section 3 / T2).

.DESCRIPTION
    gate 1  dependency whitelist
            Non-stdlib deps of ./cmd/revssh-client on windows/amd64, linux/amd64 and
            linux/arm64 must be a subset of {revssh/cmd/revssh-client,
            revssh/internal/client(/...), revssh/internal/contract}. linux/amd64
            ./cmd/revssh is checked against the server allowlist and must never depend
            on internal/client. go list failures and empty output fail closed.
    gate 2  artifact leak scan + same-batch server self-red anchor + dist closure
            The dist directory must contain EXACTLY the 4 binaries + SHA256SUMS +
            BUILDINFO (legacy single-binary leftovers or stray entries fail).
            The three client artifacts must contain none of the embedded server needles
            and every revssh/internal/* token must fall inside the client allowlist
            (file-name suffixes such as revssh/internal/contract/wire are accepted).
            The same-batch server artifact must hit EVERY needle (>0) and carry the
            server buildinfo path marker; otherwise the scanner itself is broken and
            the gate fails.
            BUILDINFO must carry every required field and, per artifact, the exact
            name|goos/goarch|main_package_path|sha256|bytes row matching the file on
            disk. SHA256SUMS must use the strict "<64 lowercase hex>  <name>"
            two-space form, reject duplicate entries and cover exactly the 4 binaries
            + BUILDINFO. Every binary is additionally checked with go version -m for
            the exact main package path, GOOS and GOARCH.
    gate 3  zero Defender tampering / zero Run-key persistence + schtasks whitelist
            Code, deploy and script sources must not contain the Defender exclusion
            cmdlets/attributes or the Run registry key. The Task Scheduler command line
            tool may only be referenced from code/internal/client/service_*.go and from
            this script. Markdown is out of scope.
    gate 4  active docs migration
            README.md, deploy/README.md, docs/guides/client-guide.md and
            android/README.md must exist and must not contain the legacy
            second-level client command form or the legacy single-binary Windows
            artifact name.
    gate 5  Android N-0 isolation
            Every scannable source/script/resource under android/ (build caches
            and generated outputs excluded) must contain none of the 13 embedded
            server needles, any server package path (code/internal/{server,gate,
            registry,sshconfig}) or the real cloud IP address. Missing android/
            source fails closed. SelfTest5 covers clean/green, red injection,
            excluded build cache and missing-tree anchors.

    -SelfTest runs red-anchor self-tests through the very same code paths as the real
    gates (overlay dependency injection, injected artifact bytes, injected source files,
    injected docs) and then the real gates. -SelfTestOnly skips the real gates, so it
    needs no dist/ directory.

    All needles are built in memory and never travel through a shell command line:
    Git Bash / MSYS rewrites arguments such as /etc/revssh/ into Windows paths, which
    would silently turn the scan into an always-zero false green.

    Exit codes: 0 all gates passed, 1 any gate or self-test failed.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot = "",
    [string]$DistDir = "",
    [switch]$SelfTest,
    [switch]$SelfTestOnly
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

$script:PassCount = 0
$script:FailCount = 0
$script:Failures = New-Object System.Collections.Generic.List[string]

function Add-Pass {
    param([string]$Message)
    $script:PassCount = $script:PassCount + 1
    Write-Host ("  [PASS] " + $Message)
}

function Add-Fail {
    param([string]$Message)
    $script:FailCount = $script:FailCount + 1
    $script:Failures.Add($Message)
    Write-Host ("  [FAIL] " + $Message)
}

function Write-Section {
    param([string]$Message)
    Write-Host $Message
}

# ---------------------------------------------------------------------------
# Embedded needle tables (memory only; never passed as command-line arguments).
# Wire-protocol words (tunnel-r, enroll, get-slot, 127.0.1., 2222) are not needles.
# Cloud paths carry a trailing delimiter so the Linux client's own
# /etc/revssh-client/ and /var/lib/revssh-client/ paths can never trip them.
# ---------------------------------------------------------------------------
$script:ServerNeedles = @(
    "/etc/revssh/",
    "/var/lib/revssh/",
    "/var/spool/revssh/",
    "revssh-shell",
    "revssh-gate",
    "blacklist_fps",
    "sync-config",
    "fleet_pubkeys",
    "pending_ttl_seconds",
    "revssh/internal/server",
    "revssh/internal/gate",
    "revssh/internal/registry",
    "revssh/internal/sshconfig"
)
$script:ClientAllowedPackages = @("revssh/internal/client", "revssh/internal/contract")
$script:TokenPattern = [regex]"revssh/internal/[a-z0-9_/]+"
$script:ServerPathMarkerNL  = "path`trevssh/cmd/revssh`n"
$script:ServerPathMarkerTAB = "path`trevssh/cmd/revssh`n" -replace "`n", "`t"
$script:ClientPathMarker    = "path`trevssh/cmd/revssh-client"
$script:ClientTargets = @(
    @{ Goos = "windows"; Goarch = "amd64"; File = "revssh-client-windows-amd64.exe" },
    @{ Goos = "linux";   Goarch = "amd64"; File = "revssh-client-linux-amd64" },
    @{ Goos = "linux";   Goarch = "arm64"; File = "revssh-client-linux-arm64" }
)
$script:ServerArtifact = "revssh-linux-amd64"
$script:DistTextFiles = @("SHA256SUMS", "BUILDINFO")

# Defender / persistence needles are assembled at runtime so this script's own
# source (which gate 3 scans) can never match itself.
$script:DefenderNeedles = @(
    ("Add-" + "MpPreference"),
    ("Set-" + "MpPreference"),
    ("Exclusion" + "Path"),
    ("CurrentVersion\" + "Run")
)
$script:SchtasksToken = "schtasks"
$script:SchtasksWhitelist = @(
    "scripts/check_gates.ps1"
)
$script:SchtasksWhitelistPattern = '^code/internal/client/service_[^/]*\.go$'

$script:ActiveDocs = @("README.md", "deploy/README.md", "docs/guides/client-guide.md", "android/README.md")
$script:DocNeedles = @("revssh client ", "revssh-windows-amd64.exe")

# Gate 5 (Android N-0 isolation): the 13 server needles above plus server package
# source paths and the real cloud IP. The IP is assembled at runtime so this
# script itself never carries a contiguous cloud address.
$script:AndroidExtraNeedles = @(
    ("198." + "51." + "100." + "42"),
    "code/internal/server",
    "code/internal/gate",
    "code/internal/registry",
    "code/internal/sshconfig"
)
$script:AndroidSkipDirs = @(
    "android/.gradle",
    "android/.kotlin",
    "android/build",
    "android/app/build",
    "android/.cxx",
    "android/captures"
)
$script:AndroidBinaryExtensions = @(
    ".jar", ".png", ".jpg", ".jpeg", ".webp", ".ttf", ".otf", ".ico",
    ".aar", ".apk", ".aab", ".class", ".so"
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function Resolve-Root {
    param([string]$Path)
    if (-not [string]::IsNullOrEmpty($Path)) {
        return (Resolve-Path -LiteralPath $Path).Path
    }
    $base = $PSScriptRoot
    if ([string]::IsNullOrEmpty($base)) { $base = (Get-Location).Path }
    return (Split-Path -Parent $base)
}

function Find-Go {
    foreach ($name in @("go.exe", "go")) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($null -ne $cmd) { return $cmd.Source }
    }
    throw "go executable not found in PATH"
}

function Get-RelativePathCompat {
    param([string]$Root, [string]$FullPath)
    $rootTrim = $Root.TrimEnd('\', '/')
    if ($FullPath.StartsWith($rootTrim, [System.StringComparison]::OrdinalIgnoreCase)) {
        return ($FullPath.Substring($rootTrim.Length).TrimStart('\', '/') -replace '\\', '/')
    }
    return ($FullPath -replace '\\', '/')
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

# Runs a native command with stdout/stderr captured separately (async reads, so a
# chatty stderr can never deadlock the pipe) and a temporary process environment.
# A hashtable value of $null removes the variable for the child only.
function Invoke-Native {
    param(
        [string]$Exe,
        [string[]]$Arguments,
        [string]$WorkDir,
        [hashtable]$Environment = @{}
    )
    $saved = @{}
    foreach ($key in $Environment.Keys) {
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
    try {
        foreach ($key in $Environment.Keys) {
            [System.Environment]::SetEnvironmentVariable($key, [string]$Environment[$key], [System.EnvironmentVariableTarget]::Process)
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

# Deterministic environment for every go invocation: no inherited GOFLAGS /
# GOEXPERIMENT, no toolchain downloads, no go.work, CGO off.
function Get-GoEnvironment {
    param([string]$Goos, [string]$Goarch)
    return @{
        CGO_ENABLED  = "0"
        GOOS         = $Goos
        GOARCH       = $Goarch
        GOFLAGS      = $null
        GOEXPERIMENT = $null
        GOTOOLCHAIN  = "local"
        GOWORK       = "off"
    }
}

function Read-ArtifactText {
    param([string]$Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    # Latin-1 keeps a strict 1 byte <-> 1 char mapping, so offsets and counts are byte-exact.
    return [System.Text.Encoding]::GetEncoding(28591).GetString($bytes)
}

function Get-NeedleCount {
    param([string]$Text, [string]$Needle)
    return [regex]::Matches($Text, [regex]::Escape($Needle)).Count
}

function New-TempDir {
    param([string]$Tag)
    $dir = Join-Path ([System.IO.Path]::GetTempPath()) ("revssh-gates-" + $Tag + "-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    return $dir
}

function Write-AsciiFile {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, [System.Text.Encoding]::ASCII)
}

# ---------------------------------------------------------------------------
# Gate 1: dependency whitelist
# ---------------------------------------------------------------------------
function Test-ClientDepAllowed {
    param([string]$Package)
    if ($Package -eq "revssh/cmd/revssh-client") { return $true }
    if ($Package -eq "revssh/internal/contract") { return $true }
    if ($Package -eq "revssh/internal/client") { return $true }
    return $Package.StartsWith("revssh/internal/client/", [System.StringComparison]::Ordinal)
}

function Test-ServerDepAllowed {
    param([string]$Package)
    foreach ($exact in @("revssh/cmd/revssh", "revssh/internal/contract", "revssh/internal/server", "revssh/internal/registry", "revssh/internal/gate", "revssh/internal/sshconfig")) {
        if ($Package -eq $exact) { return $true }
    }
    foreach ($prefix in @("revssh/internal/server/", "revssh/internal/registry/", "revssh/internal/gate/", "revssh/internal/sshconfig/")) {
        if ($Package.StartsWith($prefix, [System.StringComparison]::Ordinal)) { return $true }
    }
    return $false
}

# Non-stdlib import paths of one package for one target. Throws (fail-closed) when
# go list fails or yields nothing.
function Get-NonStdDeps {
    param([string]$GoExe, [string]$CodeDir, [string]$Goos, [string]$Goarch, [string]$Package, [string]$Overlay = "")
    $argv = @("list")
    if (-not [string]::IsNullOrEmpty($Overlay)) { $argv += ("-overlay=" + $Overlay) }
    $argv += @("-deps", "-f={{if not .Standard}}{{.ImportPath}}{{end}}", $Package)
    $r = Invoke-Native -Exe $GoExe -Arguments $argv -WorkDir $CodeDir -Environment (Get-GoEnvironment $Goos $Goarch)
    $label = $Package + " (" + $Goos + "/" + $Goarch + ")"
    if ($r.ExitCode -ne 0) {
        throw ("go list failed for " + $label + ", exit " + $r.ExitCode + ": " + $r.StdErr.Trim())
    }
    $pkgs = @($r.StdOut -split "`r?`n" | ForEach-Object { $_.Trim() } | Where-Object { $_ -ne "" })
    if ($pkgs.Count -eq 0) {
        throw ("go list returned no non-stdlib packages for " + $label + " (fail-closed)")
    }
    return ,@($pkgs)
}

function Get-DepViolations {
    param([string[]]$Packages, [scriptblock]$Allowed)
    # Returns List[string] (never $null, never nested) so callers can use .Count under StrictMode.
    $bad = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    foreach ($p in $Packages) {
        if ($seen.ContainsKey($p)) { continue }
        $seen[$p] = $true
        if (-not $p.StartsWith("revssh/", [System.StringComparison]::Ordinal) -or -not (& $Allowed $p)) { $bad.Add($p) }
    }
    $sorted = @($bad | Sort-Object)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($p in $sorted) { $out.Add($p) }
    return ,$out
}

function Invoke-Gate1 {
    param([string]$Root, [string]$GoExe)
    Write-Section "gate 1: dependency whitelist (3-platform client, linux/amd64 server)"
    $codeDir = Join-Path $Root "code"
    foreach ($tg in $script:ClientTargets) {
        $label = $tg.Goos + "/" + $tg.Goarch
        try {
            $pkgs = Get-NonStdDeps -GoExe $GoExe -CodeDir $codeDir -Goos $tg.Goos -Goarch $tg.Goarch -Package "./cmd/revssh-client"
        } catch {
            Add-Fail ("gate 1 client " + $label + ": " + $_.Exception.Message)
            continue
        }
        $missing = @(@("revssh/cmd/revssh-client", "revssh/internal/client", "revssh/internal/contract") | Where-Object { -not ($pkgs -contains $_) })
        if ($missing.Count -gt 0) {
            Add-Fail ("gate 1 client " + $label + ": expected package(s) missing from go list output: " + ($missing -join ", ") + " (got " + ($pkgs -join ", ") + ")")
            continue
        }
        $bad = Get-DepViolations -Packages $pkgs -Allowed ${function:Test-ClientDepAllowed}
        if ($bad.Count -gt 0) {
            Add-Fail ("gate 1 client " + $label + ": non-stdlib dependency outside the client allowlist: " + ($bad -join ", "))
        } else {
            Add-Pass ("gate 1 client " + $label + ": non-stdlib deps within allowlist (" + $pkgs.Count + " package(s))")
        }
    }
    try {
        $pkgs = Get-NonStdDeps -GoExe $GoExe -CodeDir $codeDir -Goos "linux" -Goarch "amd64" -Package "./cmd/revssh"
    } catch {
        Add-Fail ("gate 1 server linux/amd64: " + $_.Exception.Message)
        return
    }
    if ($pkgs -contains "revssh/internal/client") {
        Add-Fail "gate 1 server linux/amd64: server binary depends on revssh/internal/client"
        return
    }
    $missing = @(@("revssh/cmd/revssh", "revssh/internal/server", "revssh/internal/gate", "revssh/internal/registry") | Where-Object { -not ($pkgs -contains $_) })
    if ($missing.Count -gt 0) {
        Add-Fail ("gate 1 server linux/amd64: expected package(s) missing from go list output: " + ($missing -join ", "))
        return
    }
    $bad = Get-DepViolations -Packages $pkgs -Allowed ${function:Test-ServerDepAllowed}
    if ($bad.Count -gt 0) {
        Add-Fail ("gate 1 server linux/amd64: non-stdlib dependency outside the server allowlist: " + ($bad -join ", "))
    } else {
        Add-Pass ("gate 1 server linux/amd64: no internal/client dependency, deps within allowlist (" + $pkgs.Count + " package(s))")
    }
}

# Red anchors for gate 1: an -overlay virtual file that makes internal/client import
# internal/gate must turn the same gate red (valid dependency graph, allowlist
# violation naming the package); a non-existent package must fail closed.
function Invoke-SelfTest1 {
    param([string]$Root, [string]$GoExe)
    Write-Section "self-test 1: dependency gate red anchors"
    $codeDir = Join-Path $Root "code"
    $tmp = New-TempDir -Tag "selftest1"
    try {
        $virtual = Join-Path $codeDir (Join-Path "internal" (Join-Path "client" "zz_gate_selftest_inject.go"))
        if (Test-Path -LiteralPath $virtual) {
            Add-Fail "self-test 1: virtual injection path already exists on disk (test bug)"
            return
        }
        $backing = Join-Path $tmp "inject.go"
        Write-AsciiFile -Path $backing -Text ("package client`n`nimport _ `"revssh/internal/gate`"`n")
        $overlay = Join-Path $tmp "overlay.json"
        $json = @{ Replace = @{ $virtual = $backing } } | ConvertTo-Json -Depth 4 -Compress
        Write-AsciiFile -Path $overlay -Text $json
        try {
            $pkgs = Get-NonStdDeps -GoExe $GoExe -CodeDir $codeDir -Goos "windows" -Goarch "amd64" -Package "./cmd/revssh-client" -Overlay $overlay
        } catch {
            Add-Fail ("self-test 1: -overlay injection produced an invalid dependency graph instead of an allowlist violation: " + $_.Exception.Message)
            return
        }
        if (-not ($pkgs -contains "revssh/internal/gate")) {
            Add-Fail ("self-test 1: -overlay was ineffective (revssh/internal/gate not in dependency graph): " + ($pkgs -join ", "))
            return
        }
        $bad = Get-DepViolations -Packages $pkgs -Allowed ${function:Test-ClientDepAllowed}
        if ($bad.Count -eq 0 -or -not ($bad -contains "revssh/internal/gate")) {
            Add-Fail ("self-test 1: dependency gate ACCEPTED the injected internal/gate import (false green)")
            return
        }
        Add-Pass "self-test 1: -overlay injected internal/gate import is rejected by the client allowlist"

        $threw = $false
        try {
            $null = Get-NonStdDeps -GoExe $GoExe -CodeDir $codeDir -Goos "linux" -Goarch "amd64" -Package "./cmd/does-not-exist-selftest"
        } catch {
            $threw = $true
        }
        if ($threw) { Add-Pass "self-test 1: go list failure on a non-existent package fails closed" }
        else { Add-Fail "self-test 1: go list failure was swallowed as a green result" }

        $empty = Get-DepViolations -Packages @() -Allowed ${function:Test-ClientDepAllowed}
        # An empty list never reaches the allowlist in the real gate (Get-NonStdDeps throws
        # first); this only documents that the helper itself does not invent violations.
        if ($empty.Count -eq 0) { Add-Pass "self-test 1: helper returns no violations for an empty list (empty input is rejected upstream)" }
        else { Add-Fail "self-test 1: helper reported violations for an empty package list (test bug)" }
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# ---------------------------------------------------------------------------
# Gate 2: artifact leak scan + same-batch server self-red anchor
# ---------------------------------------------------------------------------
function Test-TokenAllowed {
    param([string]$Token)
    foreach ($pkg in $script:ClientAllowedPackages) {
        if ($Token -eq $pkg) { return $true }
        if ($Token.StartsWith($pkg + "/", [System.StringComparison]::Ordinal)) { return $true }
    }
    return $false
}

function Get-DisallowedTokens {
    param([string]$Text)
    # Returns List[string] (never $null, never nested) so callers can use .Count under StrictMode.
    $bad = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    foreach ($m in $script:TokenPattern.Matches($Text)) {
        $token = $m.Value
        if ($seen.ContainsKey($token)) { continue }
        $seen[$token] = $true
        if (-not (Test-TokenAllowed $token)) { $bad.Add($token) }
    }
    return ,$bad
}

# Evaluates a whole artifact set through one code path (real gate and self-test
# both call this). Returns the list of problems (empty = clean).
function Get-ArtifactProblems {
    param([hashtable[]]$Clients, [string]$ServerName, [string]$ServerText)
    $problems = New-Object System.Collections.Generic.List[string]
    foreach ($c in $Clients) {
        foreach ($needle in $script:ServerNeedles) {
            $count = Get-NeedleCount -Text $c.Text -Needle $needle
            if ($count -ne 0) { $problems.Add($c.Name + ": forbidden server needle '" + $needle + "' x" + $count) }
        }
        $bad = Get-DisallowedTokens -Text $c.Text
        if ($bad.Count -gt 0) { $problems.Add($c.Name + ": package token(s) outside the client allowlist: " + ($bad -join ", ")) }
        if ((Get-NeedleCount -Text $c.Text -Needle $script:ClientPathMarker) -lt 1) {
            $problems.Add($c.Name + ": missing client buildinfo path marker (wrong artifact or buildinfo stripped)")
        }
        $serverMarkers = (Get-NeedleCount -Text $c.Text -Needle $script:ServerPathMarkerNL) + (Get-NeedleCount -Text $c.Text -Needle $script:ServerPathMarkerTAB)
        if ($serverMarkers -ne 0) { $problems.Add($c.Name + ": carries the SERVER buildinfo path marker") }
    }
    foreach ($needle in $script:ServerNeedles) {
        $count = Get-NeedleCount -Text $ServerText -Needle $needle
        if ($count -lt 1) {
            $problems.Add($ServerName + ": self-red anchor missing - needle '" + $needle + "' not found in the same-batch server artifact (scanner or build is broken)")
        }
    }
    $serverMarkers = (Get-NeedleCount -Text $ServerText -Needle $script:ServerPathMarkerNL) + (Get-NeedleCount -Text $ServerText -Needle $script:ServerPathMarkerTAB)
    if ($serverMarkers -lt 1) { $problems.Add($ServerName + ": missing server buildinfo path marker (wrong artifact or buildinfo stripped)") }
    if ((Get-NeedleCount -Text $ServerText -Needle $script:ClientPathMarker) -ne 0) {
        $problems.Add($ServerName + ": carries the client buildinfo path marker (client build named as the server artifact)")
    }
    return ,$problems
}

# Ordered artifact specs for a dist directory (server first, then the 3 clients).
function Get-DistBinarySpecs {
    $specs = @()
    $specs += @{ Name = $script:ServerArtifact; Goos = "linux"; Goarch = "amd64"; Path = "revssh/cmd/revssh" }
    foreach ($tg in $script:ClientTargets) {
        $specs += @{ Name = $tg.File; Goos = $tg.Goos; Goarch = $tg.Goarch; Path = "revssh/cmd/revssh-client" }
    }
    return ,$specs
}

# Strict dist file-set check: top-level entries must be exactly the 4 binaries +
# SHA256SUMS + BUILDINFO (no legacy leftovers, no stray files or directories).
function Get-DistSetProblems {
    param([string]$Dir)
    $problems = New-Object System.Collections.Generic.List[string]
    if (-not (Test-Path -LiteralPath $Dir -PathType Container)) {
        $problems.Add("dist directory does not exist: " + $Dir)
        return ,$problems
    }
    $expected = @((Get-DistBinarySpecs | ForEach-Object { $_.Name }) + @("SHA256SUMS", "BUILDINFO"))
    foreach ($name in $expected) {
        if (-not (Test-Path -LiteralPath (Join-Path $Dir $name) -PathType Leaf)) {
            $problems.Add("dist entry missing or not a file: " + $name)
        }
    }
    $actual = @(Get-ChildItem -LiteralPath $Dir -Force | ForEach-Object { $_.Name })
    foreach ($name in @($actual | Sort-Object)) {
        if ($expected -notcontains $name) {
            $problems.Add("unexpected entry in dist directory (must be exactly the 4 binaries + SHA256SUMS + BUILDINFO): " + $name)
        }
    }
    return ,$problems
}

function Get-SumsProblems {
    param([string]$Dir, [string[]]$RequiredNames)
    $problems = New-Object System.Collections.Generic.List[string]
    $sumsPath = Join-Path $Dir "SHA256SUMS"
    if (-not (Test-Path -LiteralPath $sumsPath -PathType Leaf)) {
        $problems.Add("SHA256SUMS missing in " + $Dir)
        return ,$problems
    }
    $listed = @{}
    $lineNo = 0
    foreach ($line in [System.IO.File]::ReadAllLines($sumsPath)) {
        $lineNo = $lineNo + 1
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        # Strict standard form: 64 lowercase hex, exactly TWO spaces, then the name.
        if ($line -notmatch '^([0-9a-f]{64})  (.+)$') {
            $problems.Add("SHA256SUMS line " + $lineNo + " is not strictly '<64 lowercase hex>  <name>' (two spaces)")
            continue
        }
        $expected = $Matches[1]
        $name = $Matches[2]
        if ($name -ne $name.Trim()) {
            $problems.Add("SHA256SUMS line " + $lineNo + " has leading/trailing whitespace in the file name")
            continue
        }
        if ($name -match '[\\/]' -or $name -eq ".." -or $name -eq ".") {
            $problems.Add("SHA256SUMS line " + $lineNo + " names a path instead of a plain file name: " + $name)
            continue
        }
        if ($listed.ContainsKey($name)) {
            $problems.Add("SHA256SUMS duplicate entry for " + $name)
            continue
        }
        $listed[$name] = $true
        if ($RequiredNames -notcontains $name) {
            $problems.Add("SHA256SUMS lists an unexpected file: " + $name)
            continue
        }
        $target = Join-Path $Dir $name
        if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
            $problems.Add("SHA256SUMS lists missing file: " + $name)
            continue
        }
        $actual = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            $problems.Add("SHA256SUMS mismatch for " + $name + " (expected " + $expected + ", got " + $actual + ")")
        }
    }
    foreach ($name in $RequiredNames) {
        if (-not $listed.ContainsKey($name)) { $problems.Add("SHA256SUMS has no entry for " + $name) }
    }
    return ,$problems
}

# BUILDINFO field/row validation: every required field present, the artifact list
# exact, and per-artifact rows matching the file on disk in sha256 and byte size.
function Get-BuildInfoProblems {
    param([string]$Dir)
    $problems = New-Object System.Collections.Generic.List[string]
    $infoPath = Join-Path $Dir "BUILDINFO"
    if (-not (Test-Path -LiteralPath $infoPath -PathType Leaf)) {
        $problems.Add("BUILDINFO missing in " + $Dir)
        return ,$problems
    }
    $fields = @{}
    $rows = @{}
    $lineNo = 0
    foreach ($line in [System.IO.File]::ReadAllLines($infoPath)) {
        $lineNo = $lineNo + 1
        if ($line -eq "") { continue }
        if ($line.StartsWith("#")) { continue }
        if ($line.Contains("|")) {
            $parts = $line.Split("|")
            if ($parts.Length -ne 5) {
                $problems.Add("BUILDINFO line " + $lineNo + " is not 'name|goos/goarch|main_package_path|sha256|bytes'")
                continue
            }
            $rowName = $parts[0]
            if ($rows.ContainsKey($rowName)) {
                $problems.Add("BUILDINFO duplicate artifact row: " + $rowName)
                continue
            }
            $rows[$rowName] = $parts
            continue
        }
        $eq = $line.IndexOf("=")
        if ($eq -le 0) {
            $problems.Add("BUILDINFO line " + $lineNo + " is malformed: " + $line)
            continue
        }
        $key = $line.Substring(0, $eq)
        if ($fields.ContainsKey($key)) {
            $problems.Add("BUILDINFO duplicate field: " + $key)
            continue
        }
        $fields[$key] = $line.Substring($eq + 1)
    }
    foreach ($required in @("build_time_utc", "go_version", "git_revision", "git_dirty", "build_flags", "artifacts")) {
        if (-not $fields.ContainsKey($required) -or [string]::IsNullOrWhiteSpace($fields[$required])) {
            $problems.Add("BUILDINFO missing required field: " + $required)
        }
    }
    if ($fields.ContainsKey("git_dirty")) {
        if (@("true", "false", "unknown") -notcontains $fields["git_dirty"]) {
            $problems.Add("BUILDINFO git_dirty must be true, false or unknown (got '" + $fields["git_dirty"] + "')")
        }
    }
    if ($fields.ContainsKey("build_time_utc") -and -not [string]::IsNullOrWhiteSpace($fields["build_time_utc"])) {
        if ($fields["build_time_utc"] -notmatch '^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$') {
            $problems.Add("BUILDINFO build_time_utc is not UTC yyyy-MM-ddTHH:mm:ssZ: " + $fields["build_time_utc"])
        }
    }
    $specs = Get-DistBinarySpecs
    $expectedNames = @($specs | ForEach-Object { $_.Name })
    if ($fields.ContainsKey("artifacts")) {
        $wantArtifacts = ($expectedNames -join ",")
        if ($fields["artifacts"] -ne $wantArtifacts) {
            $problems.Add("BUILDINFO artifacts field is '" + $fields["artifacts"] + "', want '" + $wantArtifacts + "'")
        }
    }
    foreach ($spec in $specs) {
        if (-not $rows.ContainsKey($spec.Name)) {
            $problems.Add("BUILDINFO missing artifact row: " + $spec.Name)
            continue
        }
        $p = $rows[$spec.Name]
        if ($p[1] -ne ($spec.Goos + "/" + $spec.Goarch)) {
            $problems.Add("BUILDINFO " + $spec.Name + ": target '" + $p[1] + "' does not match '" + $spec.Goos + "/" + $spec.Goarch + "'")
        }
        if ($p[2] -ne $spec.Path) {
            $problems.Add("BUILDINFO " + $spec.Name + ": main package path '" + $p[2] + "' does not match '" + $spec.Path + "'")
        }
        if ($p[3] -notmatch '^[0-9a-f]{64}$') {
            $problems.Add("BUILDINFO " + $spec.Name + ": sha256 is not 64 lowercase hex")
        }
        if ($p[4] -notmatch '^\d+$') {
            $problems.Add("BUILDINFO " + $spec.Name + ": bytes is not a non-negative integer: '" + $p[4] + "'")
        }
        $file = Join-Path $Dir $spec.Name
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
            $problems.Add("BUILDINFO row refers to missing artifact: " + $spec.Name)
            continue
        }
        $item = Get-Item -LiteralPath $file
        if ($p[3] -match '^[0-9a-f]{64}$') {
            $actualSha = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualSha -ne $p[3]) {
                $problems.Add("BUILDINFO " + $spec.Name + ": sha256 mismatch (recorded " + $p[3] + ", actual " + $actualSha + ")")
            }
        }
        if ($p[4] -match '^\d+$') {
            $recordedBytes = [long]$p[4]
            if ($item.Length -ne $recordedBytes) {
                $problems.Add("BUILDINFO " + $spec.Name + ": bytes mismatch (recorded " + $recordedBytes + ", actual " + $item.Length + ")")
            }
        }
    }
    foreach ($name in @($rows.Keys)) {
        if ($expectedNames -notcontains $name) {
            $problems.Add("BUILDINFO unexpected artifact row: " + $name)
        }
    }
    return ,$problems
}

# Validates `go version -m` text for one artifact: exact main package path, GOOS
# and GOARCH. Kept text-pure so self-tests exercise the identical assertion logic.
function Test-GoMetaText {
    param([string]$Name, [string]$Text, [string]$WantPath, [string]$WantGoos, [string]$WantGoarch)
    $problems = New-Object System.Collections.Generic.List[string]
    $gotPath = ""
    $build = @{}
    foreach ($line in ($Text -split "`r?`n")) {
        if (-not $line.StartsWith("`t")) { continue }
        $parts = $line.TrimStart("`t").Split("`t")
        if ($parts.Length -lt 2) { continue }
        if ($parts[0] -eq "path") { $gotPath = $parts[1].Trim() }
        elseif ($parts[0] -eq "build") { $build[$parts[1].Trim()] = $true }
    }
    if ($gotPath -ne $WantPath) {
        $problems.Add($Name + ": go version -m path is '" + $gotPath + "', want exactly '" + $WantPath + "'")
    }
    foreach ($kv in @(("GOOS=" + $WantGoos), ("GOARCH=" + $WantGoarch))) {
        if (-not $build.ContainsKey($kv)) {
            $problems.Add($Name + ": go version -m build settings lack '" + $kv + "'")
        }
    }
    return ,$problems
}

# Evaluates a whole artifact set through one code path (real gate and self-test
# both call this). -GoExe invokes go version -m on every binary; -MetaTexts
# injects synthetic go version -m text for the byte-synthetic self-tests.
function Test-DistArtifacts {
    param([string]$Dir, [string]$GoExe = "", [hashtable]$MetaTexts = $null)
    $problems = New-Object System.Collections.Generic.List[string]
    foreach ($p in (Get-DistSetProblems -Dir $Dir)) { $problems.Add($p) }
    $serverPath = Join-Path $Dir $script:ServerArtifact
    if (-not (Test-Path -LiteralPath $serverPath -PathType Leaf)) {
        $problems.Add("server artifact missing: " + $serverPath)
        return ,$problems
    }
    $clients = @()
    foreach ($tg in $script:ClientTargets) {
        $path = Join-Path $Dir $tg.File
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            $problems.Add("client artifact missing: " + $path)
            continue
        }
        $clients += @{ Name = $tg.File; Text = (Read-ArtifactText -Path $path) }
    }
    if ($clients.Count -ne $script:ClientTargets.Count) { return ,$problems }
    $serverText = Read-ArtifactText -Path $serverPath
    foreach ($p in (Get-ArtifactProblems -Clients $clients -ServerName $script:ServerArtifact -ServerText $serverText)) { $problems.Add($p) }
    foreach ($p in (Get-BuildInfoProblems -Dir $Dir)) { $problems.Add($p) }
    $requiredSums = @((Get-DistBinarySpecs | ForEach-Object { $_.Name }) + @("BUILDINFO"))
    foreach ($p in (Get-SumsProblems -Dir $Dir -RequiredNames $requiredSums)) { $problems.Add($p) }

    foreach ($spec in (Get-DistBinarySpecs)) {
        $path = Join-Path $Dir $spec.Name
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
        $metaText = $null
        if ($null -ne $MetaTexts) {
            if (-not $MetaTexts.ContainsKey($spec.Name)) {
                $problems.Add($spec.Name + ": self-test go metadata missing (test bug)")
                continue
            }
            $metaText = [string]$MetaTexts[$spec.Name]
        } elseif (-not [string]::IsNullOrEmpty($GoExe)) {
            $meta = Invoke-Native -Exe $GoExe -Arguments @("version", "-m", $path) -WorkDir $Dir -Environment @{}
            if ($meta.ExitCode -ne 0) {
                $problems.Add($spec.Name + ": go version -m failed (exit " + $meta.ExitCode + "): " + $meta.StdErr.Trim())
                continue
            }
            $metaText = [string]$meta.StdOut
        } else {
            $problems.Add($spec.Name + ": go version -m check was not run (missing GoExe; fail-closed)")
            continue
        }
        foreach ($p in (Test-GoMetaText -Name $spec.Name -Text $metaText -WantPath $spec.Path -WantGoos $spec.Goos -WantGoarch $spec.Goarch)) { $problems.Add($p) }
    }
    return ,$problems
}

# Synthetic metadata helpers for self-test 2 (same checker path, fake bytes).
function New-SyntheticMetaText {
    param([hashtable]$Spec)
    return ("`tpath`t" + $Spec.Path + "`n`tbuild`tGOOS=" + $Spec.Goos + "`n`tbuild`tGOARCH=" + $Spec.Goarch + "`n")
}

function Get-SyntheticMetaMap {
    $map = @{}
    foreach ($spec in (Get-DistBinarySpecs)) { $map[$spec.Name] = (New-SyntheticMetaText -Spec $spec) }
    return $map
}

function Write-SyntheticSums {
    param([string]$Dir)
    $names = @((Get-DistBinarySpecs | ForEach-Object { $_.Name }) + @("BUILDINFO"))
    $sumLines = @()
    foreach ($name in $names) {
        $sumLines += ((Get-FileHash -LiteralPath (Join-Path $Dir $name) -Algorithm SHA256).Hash.ToLowerInvariant() + "  " + $name)
    }
    Write-AsciiFile -Path (Join-Path $Dir "SHA256SUMS") -Text (($sumLines -join "`n") + "`n")
}

function Write-SyntheticBuildInfoAndSums {
    param([string]$Dir)
    $specs = Get-DistBinarySpecs
    $names = @($specs | ForEach-Object { $_.Name })
    $lines = @(
        "# RevSSH build info (selftest)",
        "build_time_utc=2026-01-01T00:00:00Z",
        "go_version=go-selftest",
        "git_revision=selftest",
        "git_dirty=false",
        "build_flags=-trimpath -ldflags=-s -w CGO_ENABLED=0",
        ("artifacts=" + ($names -join ","))
    )
    foreach ($spec in $specs) {
        $file = Join-Path $Dir $spec.Name
        $sha = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
        $len = (Get-Item -LiteralPath $file).Length
        $lines += ($spec.Name + "|" + $spec.Goos + "/" + $spec.Goarch + "|" + $spec.Path + "|" + $sha + "|" + $len)
    }
    Write-AsciiFile -Path (Join-Path $Dir "BUILDINFO") -Text (($lines -join "`n") + "`n")
    Write-SyntheticSums -Dir $Dir
}

function Invoke-Gate2 {
    param([string]$Dir, [string]$GoExe)
    Write-Section ("gate 2: artifact leak scan + same-batch server self-red anchor + dist closure (" + $Dir + ")")
    try {
        $problems = Test-DistArtifacts -Dir $Dir -GoExe $GoExe
    } catch {
        Add-Fail ("gate 2: " + $_.Exception.Message)
        return
    }
    if ($problems.Count -gt 0) {
        foreach ($p in $problems) { Add-Fail ("gate 2: " + $p) }
        return
    }
    $serverText = Read-ArtifactText -Path (Join-Path $Dir $script:ServerArtifact)
    $hits = @()
    foreach ($needle in $script:ServerNeedles) { $hits += ("'" + $needle + "'=" + (Get-NeedleCount -Text $serverText -Needle $needle)) }
    Add-Pass ("gate 2: dist set exact (4 binaries + SHA256SUMS + BUILDINFO); 3 client artifacts clean (13 needles x 0, tokens within allowlist); server self-red anchor hits every needle: " + ($hits -join " "))
    Add-Pass "gate 2: BUILDINFO fields/rows, strict SHA256SUMS and go version -m path/GOOS/GOARCH verified for all 4 binaries"
}

function Invoke-SelfTest2 {
    Write-Section "self-test 2: artifact scan red anchors"
    $marker = "path`trevssh/cmd/revssh-client`n revssh/internal/client/run revssh/internal/client/key_windows revssh/internal/contract/wire tunnel-r enroll get-slot 127.0.1.9:2222"
    $serverOk = "path`trevssh/cmd/revssh`n revssh/internal/server/cli revssh/internal/gate/commands revssh/internal/registry/store revssh/internal/sshconfig/render /etc/revssh/ /var/lib/revssh/ /var/spool/revssh/ revssh-shell revssh-gate blacklist_fps sync-config fleet_pubkeys pending_ttl_seconds"

    # A) Positive control: a clean set must produce zero problems.
    $clean = @(
        @{ Name = "c-win"; Text = $marker }, @{ Name = "c-lin"; Text = $marker }, @{ Name = "c-arm"; Text = $marker }
    )
    $p = Get-ArtifactProblems -Clients $clean -ServerName "srv" -ServerText $serverOk
    if ($p.Count -eq 0) { Add-Pass "self-test 2: clean artifact set is accepted (positive control)" }
    else { Add-Fail ("self-test 2: clean artifact set reported problems (checker broken): " + ($p -join " | ")) }

    # B) Injected server bytes into one client must be reported, naming each needle.
    $poisoned = $marker + " revssh/internal/server/cli revssh/internal/gate/gate /etc/revssh/config.json revssh-gate blacklist_fps"
    $set = @(
        @{ Name = "c-win"; Text = $poisoned }, @{ Name = "c-lin"; Text = $marker }, @{ Name = "c-arm"; Text = $marker }
    )
    $p = Get-ArtifactProblems -Clients $set -ServerName "srv" -ServerText $serverOk
    $text = ($p -join "`n")
    $expected = @("/etc/revssh/", "revssh-gate", "blacklist_fps", "revssh/internal/server", "revssh/internal/gate")
    $missing = @($expected | Where-Object { $text.IndexOf("'" + $_ + "'", [System.StringComparison]::Ordinal) -lt 0 -and $text.IndexOf($_, [System.StringComparison]::Ordinal) -lt 0 })
    if ($p.Count -ge 5 -and $missing.Count -eq 0) {
        Add-Pass ("self-test 2: injected server bytes are reported with the needle names (" + $p.Count + " problem(s))")
    } else {
        Add-Fail ("self-test 2: injected server bytes were not fully reported; missing: " + ($missing -join ", ") + "; got: " + $text)
    }

    # B2) Independent package-token anchor: a token that matches none of the 13
    # server needles must still be rejected by the client package allowlist.
    $tokenOnly = $marker + " revssh/internal/unknownpkg"
    $needleHit = $false
    foreach ($needle in $script:ServerNeedles) {
        if ($tokenOnly.IndexOf($needle, [System.StringComparison]::Ordinal) -ge 0) { $needleHit = $true }
    }
    $tokenSet = @(
        @{ Name = "c-win"; Text = $tokenOnly }, @{ Name = "c-lin"; Text = $marker }, @{ Name = "c-arm"; Text = $marker }
    )
    $tp = Get-ArtifactProblems -Clients $tokenSet -ServerName "srv" -ServerText $serverOk
    $ttext = ($tp -join "`n")
    if (-not $needleHit -and $ttext.IndexOf("package token(s) outside the client allowlist", [System.StringComparison]::Ordinal) -ge 0 -and $ttext.IndexOf("revssh/internal/unknownpkg", [System.StringComparison]::Ordinal) -ge 0) {
        Add-Pass "self-test 2: independent package token anchor rejects revssh/internal/unknownpkg (not in the 13-needle table) with 'package token(s) outside the client allowlist'"
    } else {
        Add-Fail ("self-test 2: independent package token anchor failed (needleHit=" + $needleHit + "): " + $ttext)
    }

    # C) The server self-red anchor must fire when the "server" artifact lacks needles.
    $p = Get-ArtifactProblems -Clients $clean -ServerName "srv" -ServerText $marker
    $joined = ($p -join "`n")
    $missing = @($script:ServerNeedles | Where-Object { $joined.IndexOf("'" + $_ + "'", [System.StringComparison]::Ordinal) -lt 0 })
    if ($p.Count -ge $script:ServerNeedles.Count -and $missing.Count -eq 0) {
        Add-Pass ("self-test 2: server without needles trips the self-red anchor for all " + $script:ServerNeedles.Count + " needles")
    } else {
        Add-Fail ("self-test 2: self-red anchor did not cover every needle; missing: " + ($missing -join ", "))
    }

    # D) Identity markers: client carrying the server marker / server carrying the client marker.
    $set = @(@{ Name = "c-win"; Text = ($marker + " " + $script:ServerPathMarkerNL) }, @{ Name = "c-lin"; Text = $marker }, @{ Name = "c-arm"; Text = $marker })
    $p = Get-ArtifactProblems -Clients $set -ServerName "srv" -ServerText $serverOk
    if (($p -join "`n").IndexOf("SERVER buildinfo path marker", [System.StringComparison]::Ordinal) -ge 0) { Add-Pass "self-test 2: client carrying the server buildinfo marker is rejected" }
    else { Add-Fail "self-test 2: client carrying the server buildinfo marker was accepted" }
    $p = Get-ArtifactProblems -Clients $clean -ServerName "srv" -ServerText ($serverOk + " " + $script:ClientPathMarker)
    if (($p -join "`n").IndexOf("client buildinfo path marker", [System.StringComparison]::Ordinal) -ge 0) { Add-Pass "self-test 2: server carrying the client buildinfo marker is rejected" }
    else { Add-Fail "self-test 2: server carrying the client buildinfo marker was accepted" }

    # E) Dist-directory level: synthetic file set through the same Test-DistArtifacts
    # code path (BUILDINFO schema, strict SHA256SUMS, go version -m path/GOOS/GOARCH).
    $tmp = New-TempDir -Tag "selftest2"
    $meta = Get-SyntheticMetaMap
    try {
        $srvPath = Join-Path $tmp $script:ServerArtifact
        Write-AsciiFile -Path $srvPath -Text $serverOk
        # Inject every needle across two of the three client artifacts (spread, not stacked).
        foreach ($tg in $script:ClientTargets) {
            $body = $marker
            if ($tg.File -eq "revssh-client-windows-amd64.exe") {
                $body = $marker + " /etc/revssh/ revssh-gate blacklist_fps revssh/internal/server revssh/internal/gate"
            }
            if ($tg.File -eq "revssh-client-linux-amd64") {
                $body = $marker + " sync-config fleet_pubkeys pending_ttl_seconds /var/lib/revssh/ /var/spool/revssh/ revssh/internal/registry revssh/internal/sshconfig revssh-shell"
            }
            Write-AsciiFile -Path (Join-Path $tmp $tg.File) -Text $body
        }
        Write-SyntheticBuildInfoAndSums -Dir $tmp
        $problems = Test-DistArtifacts -Dir $tmp -MetaTexts $meta
        $text = ($problems -join "`n")
        $needles = @($script:ServerNeedles)
        $missing = @($needles | Where-Object { $text.IndexOf("'" + $_ + "'", [System.StringComparison]::Ordinal) -lt 0 })
        if ($problems.Count -ge 13 -and $missing.Count -eq 0 -and $text.IndexOf("revssh-client-linux-amd64: forbidden server needle", [System.StringComparison]::Ordinal) -ge 0) {
            Add-Pass ("self-test 2: on-disk dist with injected bytes fails the real dist check naming every needle (" + $problems.Count + " problem(s))")
        } else {
            Add-Fail ("self-test 2: on-disk injected dist was not fully reported; missing: " + ($missing -join ", ") + "; got: " + $text)
        }

        # E2) Tampered BUILDINFO must be caught by both sums and schema checks.
        Write-AsciiFile -Path (Join-Path $tmp "BUILDINFO") -Text "go_version=selftest-tampered`n"
        $problems = Test-DistArtifacts -Dir $tmp -MetaTexts $meta
        $text = ($problems -join "`n")
        if ($text.IndexOf("SHA256SUMS mismatch for BUILDINFO", [System.StringComparison]::Ordinal) -ge 0 -and $text.IndexOf("BUILDINFO missing required field", [System.StringComparison]::Ordinal) -ge 0) {
            Add-Pass "self-test 2: tampered BUILDINFO is caught by both the SHA256SUMS check and BUILDINFO schema validation"
        } else {
            Add-Fail ("self-test 2: tampered BUILDINFO was not fully reported: " + $text)
        }

        # E3) Clean dist must pass end to end (positive control), including go metadata.
        foreach ($tg in $script:ClientTargets) { Write-AsciiFile -Path (Join-Path $tmp $tg.File) -Text $marker }
        Write-AsciiFile -Path $srvPath -Text $serverOk
        Write-SyntheticBuildInfoAndSums -Dir $tmp
        $problems = Test-DistArtifacts -Dir $tmp -MetaTexts $meta
        if ($problems.Count -eq 0) { Add-Pass "self-test 2: clean on-disk dist passes the real dist check (positive control)" }
        else { Add-Fail ("self-test 2: clean on-disk dist reported problems: " + ($problems -join " | ")) }

        # E4) Arbitrary BUILDINFO content must fail the schema check even when
        # SHA256SUMS was recomputed to match that arbitrary file.
        Write-AsciiFile -Path (Join-Path $tmp "BUILDINFO") -Text "totally arbitrary build info`n"
        Write-SyntheticSums -Dir $tmp
        $problems = Test-DistArtifacts -Dir $tmp -MetaTexts $meta
        $text = ($problems -join "`n")
        if ($text.IndexOf("BUILDINFO missing required field", [System.StringComparison]::Ordinal) -ge 0 -and $text.IndexOf("SHA256SUMS mismatch", [System.StringComparison]::Ordinal) -lt 0) {
            Add-Pass "self-test 2: arbitrary BUILDINFO is rejected by schema validation even with matching SHA256SUMS"
        } else {
            Add-Fail ("self-test 2: arbitrary BUILDINFO was not rejected by schema validation: " + $text)
        }
        Write-SyntheticBuildInfoAndSums -Dir $tmp

        # E5) Extra legacy artifact in dist must be rejected by the exact file-set check.
        Write-AsciiFile -Path (Join-Path $tmp "revssh-windows-amd64.exe") -Text $marker
        $problems = Test-DistArtifacts -Dir $tmp -MetaTexts $meta
        $text = ($problems -join "`n")
        if ($text.IndexOf("unexpected entry in dist directory", [System.StringComparison]::Ordinal) -ge 0 -and $text.IndexOf("revssh-windows-amd64.exe", [System.StringComparison]::Ordinal) -ge 0) {
            Add-Pass "self-test 2: extra legacy file revssh-windows-amd64.exe in dist is rejected"
        } else {
            Add-Fail ("self-test 2: extra legacy file in dist was not rejected: " + $text)
        }
        Remove-Item -LiteralPath (Join-Path $tmp "revssh-windows-amd64.exe") -Force

        # E6) Wrong-target artifact red anchor: the arm64 name carrying amd64 go
        # metadata must be rejected by the go version -m GOARCH check.
        $wrongMeta = Get-SyntheticMetaMap
        $wrongMeta["revssh-client-linux-arm64"] = ("`tpath`trevssh/cmd/revssh-client`n`tbuild`tGOOS=linux`n`tbuild`tGOARCH=amd64`n")
        $problems = Test-DistArtifacts -Dir $tmp -MetaTexts $wrongMeta
        $text = ($problems -join "`n")
        if ($text.IndexOf("revssh-client-linux-arm64: go version -m build settings lack 'GOARCH=arm64'", [System.StringComparison]::Ordinal) -ge 0) {
            Add-Pass "self-test 2: wrong-target artifact (arm64 name with amd64 go metadata) is rejected by go version -m GOARCH validation"
        } else {
            Add-Fail ("self-test 2: wrong-target artifact was not rejected by GOARCH validation: " + $text)
        }

        # E7) BUILDINFO per-artifact sha256/bytes consistency red anchors (with
        # SHA256SUMS recomputed so only the BUILDINFO row check can catch it).
        $biPath = Join-Path $tmp "BUILDINFO"
        $biLines = [System.IO.File]::ReadAllLines($biPath)
        $tampered = @()
        foreach ($ln in $biLines) {
            if ($ln.StartsWith("revssh-linux-amd64|", [System.StringComparison]::Ordinal)) {
                $parts = $ln.Split("|")
                $parts[3] = (New-Object System.String('0', 64))
                $tampered += ($parts -join "|")
            } else { $tampered += $ln }
        }
        Write-AsciiFile -Path $biPath -Text (($tampered -join "`n") + "`n")
        Write-SyntheticSums -Dir $tmp
        $problems = Test-DistArtifacts -Dir $tmp -MetaTexts $meta
        $text = ($problems -join "`n")
        if ($text.IndexOf("BUILDINFO revssh-linux-amd64: sha256 mismatch", [System.StringComparison]::Ordinal) -ge 0) {
            Add-Pass "self-test 2: BUILDINFO row sha256 mismatch is rejected even when SHA256SUMS matches the BUILDINFO file"
        } else {
            Add-Fail ("self-test 2: BUILDINFO row sha256 mismatch was not rejected: " + $text)
        }
        $tampered = @()
        foreach ($ln in $biLines) {
            if ($ln.StartsWith("revssh-linux-amd64|", [System.StringComparison]::Ordinal)) {
                $parts = $ln.Split("|")
                $parts[4] = "1"
                $tampered += ($parts -join "|")
            } else { $tampered += $ln }
        }
        Write-AsciiFile -Path $biPath -Text (($tampered -join "`n") + "`n")
        Write-SyntheticSums -Dir $tmp
        $problems = Test-DistArtifacts -Dir $tmp -MetaTexts $meta
        $text = ($problems -join "`n")
        if ($text.IndexOf("BUILDINFO revssh-linux-amd64: bytes mismatch", [System.StringComparison]::Ordinal) -ge 0) {
            Add-Pass "self-test 2: BUILDINFO row bytes mismatch is rejected even when SHA256SUMS matches the BUILDINFO file"
        } else {
            Add-Fail ("self-test 2: BUILDINFO row bytes mismatch was not rejected: " + $text)
        }
        Write-SyntheticBuildInfoAndSums -Dir $tmp

        # E8) Strict SHA256SUMS format: duplicate entry and single-space lines fail.
        $sumsPath = Join-Path $tmp "SHA256SUMS"
        $origSums = [System.IO.File]::ReadAllText($sumsPath)
        $sumLines = @($origSums -split "`r?`n" | Where-Object { $_ -ne "" })
        Write-AsciiFile -Path $sumsPath -Text ((@($sumLines + @($sumLines[0])) -join "`n") + "`n")
        $problems = Test-DistArtifacts -Dir $tmp -MetaTexts $meta
        $text = ($problems -join "`n")
        if ($text.IndexOf("SHA256SUMS duplicate entry", [System.StringComparison]::Ordinal) -ge 0) {
            Add-Pass "self-test 2: duplicate SHA256SUMS entry is rejected"
        } else {
            Add-Fail ("self-test 2: duplicate SHA256SUMS entry was not rejected: " + $text)
        }
        $singleSpace = @()
        foreach ($ln in $sumLines) { $singleSpace += ($ln -replace '  ', ' ') }
        Write-AsciiFile -Path $sumsPath -Text (($singleSpace -join "`n") + "`n")
        $problems = Test-DistArtifacts -Dir $tmp -MetaTexts $meta
        $text = ($problems -join "`n")
        if ($text.IndexOf("is not strictly '<64 lowercase hex>  <name>' (two spaces)", [System.StringComparison]::Ordinal) -ge 0) {
            Add-Pass "self-test 2: SHA256SUMS single-space (non-standard) lines are rejected"
        } else {
            Add-Fail ("self-test 2: SHA256SUMS single-space lines were not rejected: " + $text)
        }
        Write-SyntheticSums -Dir $tmp
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# ---------------------------------------------------------------------------
# Gate 3: zero Defender tampering / zero Run key + schtasks whitelist
# ---------------------------------------------------------------------------
function Get-Gate3SourceFiles {
    param([string]$Root)
    $files = @()
    $codeDir = Join-Path $Root "code"
    if (Test-Path -LiteralPath $codeDir -PathType Container) {
        $files += @(Get-ChildItem -LiteralPath $codeDir -Recurse -File -Filter *.go | ForEach-Object { $_.FullName })
    }
    foreach ($pair in @(@{ Dir = "deploy"; Filter = "*.sh" }, @{ Dir = "scripts"; Filter = "*.ps1" })) {
        $dir = Join-Path $Root $pair.Dir
        if (Test-Path -LiteralPath $dir -PathType Container) {
            $files += @(Get-ChildItem -LiteralPath $dir -File -Filter $pair.Filter | ForEach-Object { $_.FullName })
        }
    }
    return ,@($files | Sort-Object -Unique)
}

function Get-SourceProblems {
    param([string]$Root)
    $problems = New-Object System.Collections.Generic.List[string]
    foreach ($file in (Get-Gate3SourceFiles -Root $Root)) {
        $rel = Get-RelativePathCompat -Root $Root -FullPath $file
        $text = [System.IO.File]::ReadAllText($file)
        foreach ($needle in $script:DefenderNeedles) {
            if ($text.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                $problems.Add($rel + ": forbidden Defender/Run-key token '" + $needle + "'")
            }
        }
        if ($text.IndexOf($script:SchtasksToken, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $allowed = $false
            foreach ($w in $script:SchtasksWhitelist) { if ($rel -eq $w) { $allowed = $true } }
            if ($rel -match $script:SchtasksWhitelistPattern) { $allowed = $true }
            if (-not $allowed) { $problems.Add($rel + ": '" + $script:SchtasksToken + "' referenced outside the service management whitelist") }
        }
    }
    return ,$problems
}

function Invoke-Gate3 {
    param([string]$Root)
    Write-Section "gate 3: zero Defender tampering / zero Run key + schtasks whitelist (code, deploy, scripts)"
    $files = Get-Gate3SourceFiles -Root $Root
    if ($files.Count -eq 0) {
        Add-Fail "gate 3: no source files found to scan (fail-closed)"
        return
    }
    try {
        $problems = Get-SourceProblems -Root $Root
    } catch {
        Add-Fail ("gate 3: " + $_.Exception.Message)
        return
    }
    if ($problems.Count -gt 0) {
        foreach ($p in $problems) { Add-Fail ("gate 3: " + $p) }
        return
    }
    Add-Pass ("gate 3: " + $files.Count + " source file(s) scanned; no Defender/Run-key token; task scheduler CLI only in whitelisted files")
}

function Invoke-SelfTest3 {
    Write-Section "self-test 3: source scan red anchors"
    $tmp = New-TempDir -Tag "selftest3"
    try {
        foreach ($d in @("code\internal\client", "deploy", "scripts", "code\internal\server")) {
            New-Item -ItemType Directory -Path (Join-Path $tmp $d) -Force | Out-Null
        }
        $defender = $script:DefenderNeedles[0]
        Write-AsciiFile -Path (Join-Path $tmp "code\internal\client\elevate_windows.go") -Text ("package client`n// uses " + $script:SchtasksToken + " here`n")
        Write-AsciiFile -Path (Join-Path $tmp "code\internal\client\service_windows.go") -Text ("package client`n// " + $script:SchtasksToken + " /Create is allowed here`n")
        Write-AsciiFile -Path (Join-Path $tmp "code\internal\server\cli.go") -Text ("package server`nconst x = `"no tokens here`"`n")
        Write-AsciiFile -Path (Join-Path $tmp "deploy\install.sh") -Text ("#!/usr/bin/env bash`n# " + $defender + "`n")
        Write-AsciiFile -Path (Join-Path $tmp "deploy\smoke.sh") -Text ("#!/usr/bin/env bash`n# " + $script:DefenderNeedles[3] + "Once`n")
        Write-AsciiFile -Path (Join-Path $tmp "scripts\tool.ps1") -Text ("# " + $script:DefenderNeedles[2] + "`n")
        Write-AsciiFile -Path (Join-Path $tmp "README.md") -Text ("# doc mentioning " + $defender + " is out of scope`n")
        $problems = Get-SourceProblems -Root $tmp
        $text = ($problems -join "`n")
        $expect = @(
            "code/internal/client/elevate_windows.go: 'schtasks'",
            "deploy/install.sh: forbidden Defender/Run-key token",
            "deploy/smoke.sh: forbidden Defender/Run-key token",
            "scripts/tool.ps1: forbidden Defender/Run-key token"
        )
        $missing = @($expect | Where-Object { $text.IndexOf($_, [System.StringComparison]::Ordinal) -lt 0 })
        $falseHits = @($problems | Where-Object { $_.StartsWith("code/internal/client/service_windows.go") -or $_.StartsWith("code/internal/server/cli.go") -or $_.StartsWith("README.md") })
        if ($missing.Count -eq 0 -and $falseHits.Count -eq 0) {
            Add-Pass ("self-test 3: injected tokens are reported (" + $problems.Count + " problem(s)); whitelisted service file and Markdown are not flagged")
        } else {
            Add-Fail ("self-test 3: source scan red anchors wrong; missing: " + ($missing -join "; ") + "; false hits: " + ($falseHits -join "; "))
        }
        foreach ($d in @("code\internal\client\elevate_windows.go", "deploy\install.sh", "deploy\smoke.sh", "scripts\tool.ps1")) {
            Write-AsciiFile -Path (Join-Path $tmp $d) -Text "clean`n"
        }
        $problems = Get-SourceProblems -Root $tmp
        if ($problems.Count -eq 0) { Add-Pass "self-test 3: clean tree passes (positive control)" }
        else { Add-Fail ("self-test 3: clean tree reported problems: " + ($problems -join " | ")) }
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# ---------------------------------------------------------------------------
# Gate 4: active docs migration
# ---------------------------------------------------------------------------
function Get-DocProblems {
    param([string]$Root)
    $problems = New-Object System.Collections.Generic.List[string]
    foreach ($rel in $script:ActiveDocs) {
        $path = Join-Path $Root ($rel -replace '/', '\')
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            $problems.Add($rel + ": active document is missing")
            continue
        }
        $text = [System.IO.File]::ReadAllText($path)
        foreach ($needle in $script:DocNeedles) {
            if ($text.IndexOf($needle, [System.StringComparison]::Ordinal) -ge 0) {
                $problems.Add($rel + ": legacy reference '" + $needle.TrimEnd() + "'")
            }
        }
    }
    return ,$problems
}

function Invoke-Gate4 {
    param([string]$Root)
    Write-Section "gate 4: active docs migration scan (README.md, deploy/README.md, docs/guides/client-guide.md, android/README.md)"
    try {
        $problems = Get-DocProblems -Root $Root
    } catch {
        Add-Fail ("gate 4: " + $_.Exception.Message)
        return
    }
    if ($problems.Count -gt 0) {
        foreach ($p in $problems) { Add-Fail ("gate 4: " + $p) }
        return
    }
    Add-Pass "gate 4: active docs present and free of the legacy client command form and legacy single-binary name"
}

function Invoke-SelfTest4 {
    Write-Section "self-test 4: active docs red anchors"
    $tmp = New-TempDir -Tag "selftest4"
    try {
        New-Item -ItemType Directory -Path (Join-Path $tmp "deploy") -Force | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $tmp "docs\guides") -Force | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $tmp "android") -Force | Out-Null
        $problems = Get-DocProblems -Root $tmp
        if ($problems.Count -eq $script:ActiveDocs.Count) { Add-Pass "self-test 4: missing active documents fail closed" }
        else { Add-Fail ("self-test 4: missing documents not reported: " + ($problems -join " | ")) }
        Write-AsciiFile -Path (Join-Path $tmp "README.md") -Text ("quick start: " + $script:DocNeedles[0] + "run`n")
        Write-AsciiFile -Path (Join-Path $tmp "deploy\README.md") -Text ("copy " + $script:DocNeedles[1] + " to the PC`n")
        Write-AsciiFile -Path (Join-Path $tmp "docs\guides\client-guide.md") -Text ("the old form " + $script:DocNeedles[0] + "is gone; revssh-client run replaces it`n")
        Write-AsciiFile -Path (Join-Path $tmp "android\README.md") -Text ("android legacy form " + $script:DocNeedles[0] + "is gone`n")
        $problems = Get-DocProblems -Root $tmp
        $text = ($problems -join "`n")
        if ($problems.Count -eq 4 -and $text.IndexOf("README.md: legacy reference", [System.StringComparison]::Ordinal) -ge 0 -and $text.IndexOf("deploy/README.md: legacy reference", [System.StringComparison]::Ordinal) -ge 0 -and $text.IndexOf("android/README.md: legacy reference", [System.StringComparison]::Ordinal) -ge 0) {
            Add-Pass "self-test 4: legacy references are reported per document"
        } else {
            Add-Fail ("self-test 4: legacy references not reported correctly: " + $text)
        }
        Write-AsciiFile -Path (Join-Path $tmp "README.md") -Text "revssh-client run`n"
        Write-AsciiFile -Path (Join-Path $tmp "deploy\README.md") -Text "revssh-client-windows-amd64.exe`n"
        Write-AsciiFile -Path (Join-Path $tmp "docs\guides\client-guide.md") -Text "RevSSH client guide`n"
        Write-AsciiFile -Path (Join-Path $tmp "android\README.md") -Text "RevSSH Android client guide`n"
        $problems = Get-DocProblems -Root $tmp
        if ($problems.Count -eq 0) { Add-Pass "self-test 4: migrated docs pass (positive control)" }
        else { Add-Fail ("self-test 4: clean docs reported problems: " + ($problems -join " | ")) }
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# ---------------------------------------------------------------------------
# Gate 5: Android N-0 isolation
# ---------------------------------------------------------------------------
function Get-AndroidSourceFiles {
    param([string]$Root)
    $files = @()
    $androidDir = Join-Path $Root "android"
    if (-not (Test-Path -LiteralPath $androidDir -PathType Container)) { return ,@() }
    foreach ($f in @(Get-ChildItem -LiteralPath $androidDir -Recurse -File -Force)) {
        $rel = Get-RelativePathCompat -Root $Root -FullPath $f.FullName
        $skip = $false
        foreach ($d in $script:AndroidSkipDirs) {
            if ($rel -eq $d -or $rel.StartsWith($d + "/", [System.StringComparison]::OrdinalIgnoreCase)) {
                $skip = $true
                break
            }
        }
        if ($skip) { continue }
        if ($script:AndroidBinaryExtensions -notcontains $f.Extension.ToLowerInvariant()) {
            $files += $f.FullName
        }
    }
    return ,@($files | Sort-Object -Unique)
}

function Get-AndroidProblems {
    param([string]$Root)
    $problems = New-Object System.Collections.Generic.List[string]
    $files = Get-AndroidSourceFiles -Root $Root
    if ($files.Count -eq 0) {
        $problems.Add("android/: no scannable source files found (fail-closed)")
        return ,$problems
    }
    $tokens = @($script:ServerNeedles) + @($script:AndroidExtraNeedles)
    foreach ($file in $files) {
        $rel = Get-RelativePathCompat -Root $Root -FullPath $file
        $text = [System.IO.File]::ReadAllText($file)
        foreach ($needle in $tokens) {
            if ($text.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
                $problems.Add($rel + ": forbidden Android N-0 token '" + $needle + "'")
            }
        }
    }
    return ,$problems
}

function Invoke-Gate5 {
    param([string]$Root)
    Write-Section "gate 5: Android N-0 isolation (13 server needles, server package paths, cloud IP)"
    try {
        $problems = Get-AndroidProblems -Root $Root
    } catch {
        Add-Fail ("gate 5: " + $_.Exception.Message)
        return
    }
    if ($problems.Count -gt 0) {
        foreach ($p in $problems) { Add-Fail ("gate 5: " + $p) }
        return
    }
    Add-Pass "gate 5: android/ sources contain zero server needles, server package paths or cloud IP"
}

function Invoke-SelfTest5 {
    Write-Section "self-test 5: Android N-0 isolation red anchors"
    $tmp = New-TempDir -Tag "selftest5"
    try {
        $problems = Get-AndroidProblems -Root $tmp
        if ($problems.Count -eq 1 -and $problems[0].IndexOf("no scannable source files", [System.StringComparison]::Ordinal) -ge 0) {
            Add-Pass "self-test 5: missing Android sources fail closed"
        } else {
            Add-Fail ("self-test 5: missing Android tree not reported fail-closed: " + ($problems -join " | "))
        }

        $clean = Join-Path $tmp "android\app\src\main\java\dev\revssh\android\MainActivity.kt"
        New-Item -ItemType Directory -Path (Split-Path -Parent $clean) -Force | Out-Null
        Write-AsciiFile -Path $clean -Text "package dev.revssh.android`n// clean source`n"
        $skipFile = Join-Path $tmp "android\app\build\generated\Bad.kt"
        New-Item -ItemType Directory -Path (Split-Path -Parent $skipFile) -Force | Out-Null
        Write-AsciiFile -Path $skipFile -Text ("package bad`n// " + $script:ServerNeedles[0] + "`n")
        $binarySkip = Join-Path $tmp "android\app\src\main\assets\icon.png"
        New-Item -ItemType Directory -Path (Split-Path -Parent $binarySkip) -Force | Out-Null
        Write-AsciiFile -Path $binarySkip -Text ("PNG-like binary bytes containing " + $script:ServerNeedles[0] + "`n")
        $problems = Get-AndroidProblems -Root $tmp
        if ($problems.Count -eq 0) {
            Add-Pass "self-test 5: clean Android source passes, build cache and binary extensions are skipped"
        } else {
            Add-Fail ("self-test 5: clean Android source reported problems: " + ($problems -join " | "))
        }

        $allNeedles = @($script:ServerNeedles) + @($script:AndroidExtraNeedles)
        $missingAll = New-Object System.Collections.Generic.List[string]
        foreach ($needle in $allNeedles) {
            Write-AsciiFile -Path $clean -Text ("package dev.revssh.android`nval t = `"" + $needle + "`"`n")
            $problems = Get-AndroidProblems -Root $tmp
            $text = ($problems -join "`n")
            if ($problems.Count -lt 1 -or $text.IndexOf($needle, [System.StringComparison]::OrdinalIgnoreCase) -lt 0) {
                $missingAll.Add($needle)
            }
        }
        if ($missingAll.Count -eq 0) {
            Add-Pass ("self-test 5: all " + $allNeedles.Count + " N-0 needles (13 server + " + $script:AndroidExtraNeedles.Count + " extra) are reported")
        } else {
            Add-Fail ("self-test 5: N-0 needles not reported: " + ($missingAll -join ", "))
        }

        $tomlFile = Join-Path $tmp "android\app\src\main\res\values\config.toml"
        New-Item -ItemType Directory -Path (Split-Path -Parent $tomlFile) -Force | Out-Null
        Write-AsciiFile -Path $tomlFile -Text ("note = `"" + $script:ServerNeedles[0] + "`"`n")
        $extensionless = Join-Path $tmp "android\config"
        Write-AsciiFile -Path $extensionless -Text ("extensionless " + $script:ServerNeedles[3] + "`n")
        Write-AsciiFile -Path $clean -Text "package dev.revssh.android`n// clean again`n"
        $problems = Get-AndroidProblems -Root $tmp
        $text = ($problems -join "`n")
        $extraMissing = @()
        if ($text.IndexOf("config.toml", [System.StringComparison]::OrdinalIgnoreCase) -lt 0 -or $text.IndexOf($script:ServerNeedles[0], [System.StringComparison]::OrdinalIgnoreCase) -lt 0) {
            $extraMissing += "config.toml"
        }
        if ($text.IndexOf("android/config", [System.StringComparison]::OrdinalIgnoreCase) -lt 0 -or $text.IndexOf($script:ServerNeedles[3], [System.StringComparison]::OrdinalIgnoreCase) -lt 0) {
            $extraMissing += "extensionless config"
        }
        if ($extraMissing.Count -eq 0) {
            Add-Pass "self-test 5: .toml and extensionless files are scanned for N-0 needles"
        } else {
            Add-Fail ("self-test 5: non-whitelist text files not scanned: " + ($extraMissing -join ", ") + "; problems: " + $text)
        }

        Remove-Item -LiteralPath $tomlFile -Force
        Remove-Item -LiteralPath $extensionless -Force
        Write-AsciiFile -Path $clean -Text "package dev.revssh.android`n// clean again`n"
        $problems = Get-AndroidProblems -Root $tmp
        if ($problems.Count -eq 0) {
            Add-Pass "self-test 5: clean tree passes (positive control)"
        } else {
            Add-Fail ("self-test 5: clean tree reported problems: " + ($problems -join " | "))
        }
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
try {
    $root = Resolve-Root -Path $RepoRoot
    if (-not (Test-Path -LiteralPath (Join-Path $root "code\go.mod") -PathType Leaf)) {
        throw "repo root has no code/go.mod: $root (pass -RepoRoot)"
    }
    if ([string]::IsNullOrEmpty($DistDir)) { $DistDir = Join-Path $root "dist" }

    if ($SelfTest -or $SelfTestOnly) {
        $goExe = Find-Go
        Invoke-SelfTest1 -Root $root -GoExe $goExe
        Invoke-SelfTest2
        Invoke-SelfTest3
        Invoke-SelfTest4
        Invoke-SelfTest5
    }
    if (-not $SelfTestOnly) {
        $goExe = Find-Go
        Invoke-Gate1 -Root $root -GoExe $goExe
        Invoke-Gate2 -Dir $DistDir -GoExe $goExe
        Invoke-Gate3 -Root $root
        Invoke-Gate4 -Root $root
        Invoke-Gate5 -Root $root
    }
} catch {
    Add-Fail ("check_gates: unexpected error: " + $_.Exception.Message)
}

Write-Host ""
Write-Host ("check_gates: PASS=" + $script:PassCount + " FAIL=" + $script:FailCount)
if ($script:FailCount -gt 0) {
    Write-Host "Failed items:"
    foreach ($f in $script:Failures) { Write-Host ("  - " + $f) }
    exit 1
}
exit 0
