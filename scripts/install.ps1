# Run with PowerShell on Windows. Options: --tag v0.3.3, --cn, --from-source, --with-cli
$ErrorActionPreference = 'Stop'
$tag = 'v0.3.3'
$repo = 'https://github.com/shilu-rs/shilu'
$mirror = $env:SHILU_MIRROR
$sourceBuild = $false
$withCli = $false
for ($i = 0; $i -lt $args.Count; $i++) {
    switch ($args[$i]) {
        '--with-cli' { $withCli = $true }
        '--cn' { if (!$mirror) { $mirror = 'https://ghfast.top' } }
        { $_ -clike 'v*' } { $tag = $_ }
        '--tag' { $i++; $tag = $args[$i] }
        '--from-source' { $sourceBuild = $true }
        default { throw "Unknown option: $_" }
    }
}
if ($tag -cnotmatch '\Av[0-9]+\.[0-9]+\.[0-9]+\z') { throw 'Invalid tag' }
$prefix = Join-Path $env:USERPROFILE '.local'
$bin = Join-Path $prefix 'bin'
$tmp = Join-Path $bin ('.shilu.' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
$share = Join-Path $prefix 'share/shilu'
$helpers = @('scripts/connect.py', 'scripts/import_sessions.py', 'scripts/litmus_benchmark.py', 'skills/shilu-memory/SKILL.md')
$optionalHelpers = @('skills/shilu-setup/SKILL.md', 'docs/SETUP.md')
if ($tag -eq 'v0.2.0') { $helpers = @() }
try {
    $cli = Join-Path $tmp 'shilu-cli.pyz'
    if ($withCli) {
        & python (Join-Path $PSScriptRoot 'package_cli.py') $cli
        if ($LASTEXITCODE -ne 0) { throw 'CLI build failed' }
    }
    if ($sourceBuild) {
        $name = 'source'
        & git clone --quiet --depth 1 --branch $tag $repo (Join-Path $tmp $name)
        if ($LASTEXITCODE -ne 0) { throw 'Checkout failed' }
        & cargo install --locked --path (Join-Path $tmp "$name/crates/shilu") --root $prefix
        if ($LASTEXITCODE -ne 0) { throw 'Cargo installation failed' }
    } else {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
        if ($arch -ne 'X64') { throw 'Windows x64 required. Try --from-source.' }
        $name = "shilu-$tag-x86_64-pc-windows-msvc"
        $archive = "$name.zip"
        $release = "$repo/releases/download/$tag"
        $url = "$release/$archive"
        if ($mirror) {
            if ($mirror -notmatch '^https://.+') { throw 'SHILU_MIRROR must be an HTTPS prefix' }
            $url = $mirror.TrimEnd('/') + '/' + $url
        }
        $sums = Join-Path $tmp 'SHA256SUMS.txt'
        $zip = Join-Path $tmp $archive
        Invoke-WebRequest -UseBasicParsing -Uri "$release/SHA256SUMS.txt" -OutFile $sums
        $pattern = '^([0-9a-f]{64})\s+' + [regex]::Escape($archive) + '$'
        $entries = @(Select-String -LiteralPath $sums -Pattern $pattern -CaseSensitive)
        if ($entries.Count -ne 1) { throw 'Missing or ambiguous SHA-256' }
        $expected = $entries[0].Matches[0].Groups[1].Value
        Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zip
        if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $expected) {
            throw 'SHA-256 mismatch'
        }
        Expand-Archive -LiteralPath $zip -DestinationPath $tmp
        foreach ($file in $helpers) {
            if (!(Test-Path -LiteralPath (Join-Path $tmp "$name/$file") -PathType Leaf)) {
                throw "Missing archive member: $file"
            }
        }
        $dest = Join-Path $bin 'shilu.exe'
        Move-Item -LiteralPath (Join-Path $tmp "$name/shilu.exe") -Destination $dest -Force
    }
    $bundled = Join-Path $tmp "$name/shilu-cli.pyz"
    $builder = Join-Path $tmp "$name/scripts/package_cli.py"
    if ($withCli) {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'connect.py') -Destination (Join-Path $tmp "$name/scripts/connect.py") -Force
    } elseif (Test-Path -LiteralPath $bundled -PathType Leaf) {
        Move-Item -LiteralPath $bundled -Destination $cli
    } elseif ($sourceBuild -and (Test-Path -LiteralPath $builder -PathType Leaf)) {
        & python $builder $cli
        if ($LASTEXITCODE -ne 0) { throw 'CLI build failed' }
    }
    if (Test-Path -LiteralPath $cli -PathType Leaf) {
        Move-Item -LiteralPath $cli -Destination (Join-Path $bin 'shilu-cli.pyz') -Force
        Set-Content -LiteralPath (Join-Path $bin 'shilu-cli.cmd') -Encoding ASCII -Value '@python "%~dp0shilu-cli.pyz" %*'
        Write-Output 'Installed shilu-cli (Python 3.11+). Try shilu-cli demo'
    }
    foreach ($file in $helpers) {
        $path = Join-Path $share $file
        New-Item -ItemType Directory -Path (Split-Path $path -Parent) -Force | Out-Null
        Move-Item -LiteralPath (Join-Path $tmp "$name/$file") -Destination $path -Force
    }
    foreach ($file in $optionalHelpers) {
        $src = Join-Path $tmp "$name/$file"
        $path = Join-Path $share $file
        if (Test-Path -LiteralPath $src -PathType Leaf) {
            New-Item -ItemType Directory -Path (Split-Path $path -Parent) -Force | Out-Null
            Move-Item -LiteralPath $src -Destination $path -Force
        } elseif (Test-Path -LiteralPath $path -PathType Leaf) {
            Remove-Item -LiteralPath $path -Force
        }
    }
    Write-Output "Installed Shilu $tag in $bin"
    if (($env:Path -split ';') -notcontains $bin) {
        Write-Output 'Add to PATH: $env:Path = "$env:USERPROFILE\.local\bin;$env:Path"'
    }
    if ($helpers.Count) {
        Write-Output 'python "$env:USERPROFILE\.local\share\shilu\scripts\connect.py" --host codex --init --write'
        Write-Output 'python "$env:USERPROFILE\.local\share\shilu\scripts\connect.py" --host codex --status'
        Write-Output 'Other --host choices: workbuddy, claude-code, cursor, claude-desktop, windsurf'
    }
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force
}
