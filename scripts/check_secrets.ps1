[CmdletBinding()]
param(
    [string]$RepoPath = "",
    [switch]$SelfTest,
    [switch]$Quiet
)

Set-StrictMode -Version 2.0
$ErrorActionPreference = "Stop"

# Build the private-key header pattern at runtime so this script itself never
# contains a literal key header (otherwise the full-history scan would match
# the gate script's own blob).
$dash5 = ('-' * 5)
$privKeyHeaderPattern = $dash5 + 'BEGIN (OPENSSH |RSA |EC |DSA |ENCRYPTED )?PRIVATE KEY' + $dash5

$sensitiveExtPattern  = '\.(pem|key|p12|pfx|ppk|kdbx|jks|keystore)$'
$sensitiveNamePattern = '(?i)(^|/)(id_rsa|id_dsa|id_ecdsa|id_ed25519|authorized_keys|known_hosts|\.env|\.env\..*|secrets?\.(json|ya?ml|toml|txt)|credentials(\..*)?|[^/]*_ed25519|[^/]*_rsa|[^/]*_ecdsa|[^/]*_dsa)$'
$sensitiveDirPattern  = '(?i)(^|/)(\.ssh|secrets|keys|private)(/|$)'

# Generated Android build caches/artifacts are not source: skip them during the
# worktree walk so Gradle output never slows the scan or causes fixture-name
# false positives. Source/resources and git history remain fully scanned.
$script:WorktreeSkipDirs = @(
    "android/.gradle",
    "android/build",
    "android/app/build",
    "android/.cxx",
    "android/.kotlin"
)

function Test-SensitivePath {
    param([string]$RelPath)
    $p = $RelPath -replace '\\', '/'
    if ($p -match $sensitiveExtPattern) { return $true }
    if ($p -match $sensitiveNamePattern) { return $true }
    if ($p -match $sensitiveDirPattern) { return $true }
    return $false
}

function Test-PrivateKeyText {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $false }
    return [regex]::IsMatch($Text, $privKeyHeaderPattern)
}

function Get-RelativePathCompat {
    param([string]$Root, [string]$FullPath)
    $rootTrim = $Root.TrimEnd('\', '/')
    if ($FullPath.StartsWith($rootTrim, [System.StringComparison]::OrdinalIgnoreCase)) {
        return ($FullPath.Substring($rootTrim.Length).TrimStart('\', '/') -replace '\\', '/')
    }
    return ($FullPath -replace '\\', '/')
}

function Resolve-RepoRoot {
    param([string]$Path)
    if (-not [string]::IsNullOrEmpty($Path)) {
        $resolved = (Resolve-Path -LiteralPath $Path).Path
        return $resolved
    }
    $base = $PSScriptRoot
    if ([string]::IsNullOrEmpty($base)) { $base = (Get-Location).Path }
    $out = & git -C $base rev-parse --show-toplevel 2>$null
    if ($LASTEXITCODE -eq 0 -and $out) {
        return ((@($out) | Select-Object -First 1) -as [string]).Trim()
    }
    return (Get-Location).Path
}

function Get-GitHistoryHits {
    param([string]$Root)
    $hits = @()
    $commitsOut = & git -C $Root rev-list --all 2>$null
    if ($LASTEXITCODE -ne 0) {
        throw "git rev-list --all failed in $Root (exit $LASTEXITCODE)"
    }
    $commits = @($commitsOut | Where-Object { $_ -and $_.Trim() -ne "" })
    foreach ($c in $commits) {
        $out = & git -C $Root grep -I -n -E -e $privKeyHeaderPattern $c -- 2>$null
        $rc = $LASTEXITCODE
        if ($rc -eq 0) {
            foreach ($line in @($out)) {
                if ($null -ne $line -and $line -ne "") {
                    $hits += ("history blob: " + $line)
                }
            }
        } elseif ($rc -gt 1) {
            throw "git grep failed in $Root at $c (exit $rc)"
        }
    }
    return $hits
}

function Get-TrackedNameHits {
    param([string]$Root)
    $hits = @()
    $out = & git -C $Root ls-files 2>$null
    if ($LASTEXITCODE -ne 0) {
        throw "git ls-files failed in $Root (exit $LASTEXITCODE)"
    }
    foreach ($line in @($out)) {
        $p = $line -as [string]
        if ([string]::IsNullOrEmpty($p)) { continue }
        if (Test-SensitivePath $p) {
            $hits += ("tracked filename: " + $p)
        }
    }
    return $hits
}

function Get-WorktreeHits {
    param([string]$Root)
    $hits = @()
    $rootFull = (Resolve-Path -LiteralPath $Root).Path
    $stack = New-Object System.Collections.Stack
    $stack.Push((Get-Item -LiteralPath $rootFull))

    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        foreach ($child in @(Get-ChildItem -LiteralPath $dir.FullName -Force -ErrorAction Stop)) {
            if ($child.Name -eq '.git') { continue }
            $isReparse = ($child.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0
            if ($child.PSIsContainer) {
                $relDir = Get-RelativePathCompat -Root $rootFull -FullPath $child.FullName
                $skipDir = $false
                foreach ($skip in $script:WorktreeSkipDirs) {
                    if ($relDir -eq $skip) { $skipDir = $true; break }
                }
                if (-not $isReparse -and -not $skipDir) { $stack.Push($child) }
                continue
            }
            $rel = Get-RelativePathCompat -Root $rootFull -FullPath $child.FullName
            if (Test-SensitivePath $rel) {
                $hits += ("worktree filename: " + $rel)
            }
            if ($child.Length -gt (16MB)) { continue }
            try {
                $text = [System.IO.File]::ReadAllText($child.FullName)
            } catch {
                continue
            }
            if (Test-PrivateKeyText $text) {
                $hits += ("worktree content: " + $rel)
            }
        }
    }
    return $hits
}

function Invoke-Scan {
    param([string]$Root)
    $hits = @()
    $hits += @(Get-GitHistoryHits -Root $Root)
    $hits += @(Get-TrackedNameHits -Root $Root)
    $hits += @(Get-WorktreeHits -Root $Root)
    $unique = @($hits | Where-Object { $_ } | Select-Object -Unique)
    return $unique
}

function Invoke-SelfTest {
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("revssh-secrets-selftest-" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        & git -C $tmp init -q | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "git init failed" }
        & git -C $tmp config user.email "selftest@example.invalid"
        & git -C $tmp config user.name "selftest"

        $sample = $dash5 + 'BEGIN OPENSSH PRIVATE KEY' + $dash5 + "`nAAAA`n" + $dash5 + 'END OPENSSH PRIVATE KEY' + $dash5 + "`n"
        $leak = Join-Path $tmp "sample-leak.txt"

        # 1) Untracked worktree private key sample: red, then green after cleanup.
        [System.IO.File]::WriteAllText($leak, $sample)
        $red = @(Invoke-Scan -Root $tmp)
        if ($red.Count -eq 0) { throw "self-test failed: private key sample was not detected" }
        Remove-Item -LiteralPath $leak -Force
        $green = @(Invoke-Scan -Root $tmp)
        if ($green.Count -ne 0) {
            throw ("self-test failed: scan not green after cleanup: " + ($green -join '; '))
        }

        # 2) Sensitive filename in worktree: red, then green after cleanup.
        $keyFile = Join-Path $tmp "id_ed25519"
        [System.IO.File]::WriteAllText($keyFile, "dummy")
        $redName = @(Invoke-Scan -Root $tmp)
        if ($redName.Count -eq 0) { throw "self-test failed: sensitive filename was not detected" }
        Remove-Item -LiteralPath $keyFile -Force
        $greenName = @(Invoke-Scan -Root $tmp)
        if ($greenName.Count -ne 0) {
            throw ("self-test failed: scan not green after filename cleanup: " + ($greenName -join '; '))
        }

        # 3) Committed private key blob in history: must stay red.
        [System.IO.File]::WriteAllText($leak, $sample)
        & git -C $tmp add sample-leak.txt | Out-Null
        & git -C $tmp commit -q -m "selftest leak" | Out-Null
        Remove-Item -LiteralPath $leak -Force
        $histRed = @(Invoke-Scan -Root $tmp)
        if ($histRed.Count -eq 0) { throw "self-test failed: committed private key not detected in history" }

        # 4) Android generated build caches are skipped, while Android source is
        # still scanned for private-key headers.
        $skipFiles = @(
            "android/app/build/intermediates/known_hosts",
            "android/.gradle/caches/id_ed25519",
            "android/.kotlin/sessions/leak.txt",
            "android/.cxx/relwithdebinfo/leak.txt"
        )
        foreach ($sf in $skipFiles) {
            $full = Join-Path $tmp ($sf -replace '/', '\')
            New-Item -ItemType Directory -Path (Split-Path -Parent $full) -Force | Out-Null
            [System.IO.File]::WriteAllText($full, $(if ($sf.EndsWith('.txt')) { $sample } else { "dummy" }))
        }
        $skipGreen = @(Get-WorktreeHits -Root $tmp)
        if ($skipGreen.Count -ne 0) {
            throw ("self-test failed: Android build cache was not skipped: " + ($skipGreen -join '; '))
        }
        $srcLeak = Join-Path $tmp "android\app\src\main\java\Leak.kt"
        New-Item -ItemType Directory -Path (Split-Path -Parent $srcLeak) -Force | Out-Null
        [System.IO.File]::WriteAllText($srcLeak, $sample)
        $srcRed = @(Get-WorktreeHits -Root $tmp)
        if ($srcRed.Count -eq 0) { throw "self-test failed: Android source private key was not detected" }
        Remove-Item -LiteralPath $srcLeak -Force
        $srcGreen = @(Get-WorktreeHits -Root $tmp)
        if ($srcGreen.Count -ne 0) {
            throw ("self-test failed: scan not green after Android source cleanup: " + ($srcGreen -join '; '))
        }

        Write-Host "[OK] check_secrets self-test passed (worktree red/green, filename red/green, history red, Android build-cache skip red/green)"
        return $true
    } finally {
        Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($SelfTest) {
    try {
        Invoke-SelfTest | Out-Null
        exit 0
    } catch {
        Write-Host ("[FAIL] check_secrets self-test: " + $_.Exception.Message)
        exit 1
    }
}

try {
    $root = Resolve-RepoRoot -Path $RepoPath
    $hits = @(Invoke-Scan -Root $root)
} catch {
    Write-Host ("[FAIL] check_secrets scan error: " + $_.Exception.Message)
    exit 2
}

if ($hits.Count -gt 0) {
    Write-Host ("[FAIL] check_secrets: " + $hits.Count + " hit(s)")
    foreach ($h in $hits) {
        Write-Host ("  - " + $h)
    }
    exit 1
}

if (-not $Quiet) {
    Write-Host ("[OK] check_secrets: no private key headers or sensitive filenames in " + $root)
}
exit 0
