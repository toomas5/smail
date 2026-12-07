# Fuzz smail on Windows (see README.md).
#   .\fuzz.ps1 contact           one target, until Ctrl+C
#   .\fuzz.ps1 contact 600       one target, ten minutes
#   .\fuzz.ps1 all 1800          every target at once, half an hour each
param([Parameter(Mandatory)][string]$Target, [int]$Seconds = 0)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
$all = "frame", "session", "contact", "text", "code"
$targets = if ($Target -eq "all") { $all } elseif ($all -contains $Target) { @($Target) } else {
    throw "No target called $Target. Targets: $($all -join ', '), or all."
}

# iroh-relay also builds as a DLL that smail never uses, and that DLL can't
# reach the fuzzer's coverage hooks: let it link anyway.
$env:RUSTFLAGS = "-C link-arg=/FORCE:UNRESOLVED"
if ($targets.Count -eq 1) { cargo +nightly fuzz build -s none $Target } else { cargo +nightly fuzz build -s none }
if ($LASTEXITCODE) { exit $LASTEXITCODE }

$bin = "target\x86_64-pc-windows-msvc\release"
New-Item -ItemType Directory -Force logs | Out-Null
$runs = foreach ($t in $targets) {
    New-Item -ItemType Directory -Force "corpus\$t", "artifacts\$t" | Out-Null
    $fuzzArgs = @("corpus\$t", "seeds\$t", "-timeout=10", "-rss_limit_mb=2048", "-artifact_prefix=artifacts/$t/")
    if ($Seconds) { $fuzzArgs += "-max_total_time=$Seconds" }
    if ($targets.Count -eq 1) {
        & "$bin\$t.exe" @fuzzArgs
        exit $LASTEXITCODE
    }
    $p = Start-Process "$bin\$t.exe" -ArgumentList $fuzzArgs -NoNewWindow -PassThru -RedirectStandardError "logs\$t.log" -RedirectStandardOutput "logs\$t.out"
    [pscustomobject]@{ Target = $t; Process = $p }
}
"Fuzzing $($targets -join ', '); progress in logs\<target>.log. Ctrl+C stops them all."
try {
    $runs | ForEach-Object { $_.Process.WaitForExit() }
}
finally {
    $runs | Where-Object { -not $_.Process.HasExited } | ForEach-Object { Stop-Process -Id $_.Process.Id -Force }
}
foreach ($r in $runs) {
    $last = Get-Content "logs\$($r.Target).log" | Select-String "DONE|pulse|INITED" | Select-Object -Last 1
    $found = @(Get-ChildItem "artifacts\$($r.Target)" -File -ErrorAction SilentlyContinue)
    $verdict = if ($found.Count) { "FOUND $($found.Count): $($found.Name -join ', ')" } else { "nothing found" }
    "{0,-8} {1}  ({2})" -f $r.Target, $verdict, ("$last" -replace '^#(\d+)\s+\w+\s+', '$1 runs, ')
}
