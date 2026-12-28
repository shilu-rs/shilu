# Run with PowerShell on Windows. Options: --tag vX.Y.Z, --mirror HTTPS-URL, --from-source, --with-cli
$ErrorActionPreference = 'Stop'
$tag = ''
$repo = 'https://github.com/shilu-rs/shilu'
$mirror = $env:SHILU_MIRROR
$sourceBuild = $false
$withCli = $false
for ($i = 0; $i -lt $args.Count; $i++) {
    switch ($args[$i]) {
        '--with-cli' { $withCli = $true }
        '--mirror' { $i++; $mirror = $args[$i]; if (!$mirror) { throw 'Missing mirror' } }
        { $_ -clike 'v*' } { $tag = $_ }
        '--tag' { $i++; $tag = $args[$i]; if (!$tag) { throw 'Missing tag' } }
        '--from-source' { $sourceBuild = $true }
        default { throw "Unknown option: $_" }
    }
}
if ($mirror -and $mirror -notmatch '^https://.+') { throw 'Mirror must be an HTTPS prefix' }
if (!$tag) {
    $tag = (Invoke-RestMethod -Uri 'https://api.github.com/repos/shilu-rs/shilu/releases/latest').tag_name
}
if (!$tag -or $tag -cnotmatch '\Av[0-9]+\.[0-9]+\.[0-9]+\z') { throw 'Specify a published --tag vX.Y.Z' }
$prefix = Join-Path $env:USERPROFILE '.local'
$bin = Join-Path $prefix 'bin'
if ($withCli) {
    $ready = $false
    $detected = 'unavailable'
    try {
        $version = & python -c 'import sys; print(sys.version.split()[0]); sys.exit(sys.version_info < (3, 11))' 2>$null
        if ($version) {
            $detected = $version
            $ready = $LASTEXITCODE -eq 0
        }
    } catch {
        $ready = $false
    }
    if (!$ready) {
        Write-Warning "python $detected. Rust shilu works standalone with no Python dependency."
        Write-Warning 'shilu-cli requires Python 3.11+. Install Python 3.11+ or use uv and ensure python is on PATH.'
        throw 'Retry without --with-cli for the standalone binary.'
    }
}
$tmp = Join-Path $bin ('.shilu.' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
$share = Join-Path $prefix 'share/shilu'
$helpers = @('skills/shilu-memory/SKILL.md', 'skills/shilu-setup/SKILL.md', 'docs/SETUP.md', 'docs/recipes/G5_GATEHOOKS.md')
function Get-VerifiedAsset([string]$FileName) {
    $url = "$release/$FileName"
    if ($mirror) { $url = $mirror.TrimEnd('/') + '/' + $url }
    $pattern = '^([0-9a-f]{64})\s+' + [regex]::Escape($FileName) + '$'
    $entries = @(Select-String -LiteralPath $sums -Pattern $pattern -CaseSensitive)
    if ($entries.Count -ne 1) { throw 'Missing or ambiguous SHA-256' }
    $expected = $entries[0].Matches[0].Groups[1].Value
    $dest = Join-Path $tmp $FileName
    Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $dest
    if ((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash -ne $expected) {
        throw 'SHA-256 mismatch'
    }
}
try {
    $cli = Join-Path $tmp 'shilu-cli.pyz'
    if ($sourceBuild) {
        $name = 'source'
        & git clone --quiet --depth 1 --branch $tag $repo (Join-Path $tmp $name)
        if ($LASTEXITCODE -ne 0) { throw 'Checkout failed' }
        & cargo install --locked --path (Join-Path $tmp "$name/crates/shilu") --root $tmp
        if ($LASTEXITCODE -ne 0) { throw 'Cargo installation failed' }
        Move-Item -LiteralPath (Join-Path $tmp 'bin/shilu.exe') -Destination (Join-Path $tmp $name)
    } else {
        $arch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
        $cpu = switch ($arch.ToString()) {
            'Arm64' { 'aarch64' }
            'X64' { 'x86_64' }
            default { throw 'Windows x64 or ARM64 required. Try --from-source.' }
        }
        $name = "shilu-$tag-$cpu-pc-windows-msvc"
        $archive = "$name.zip"
        $release = "$repo/releases/download/$tag"
        $sums = Join-Path $tmp 'SHA256SUMS.txt'
        $zip = Join-Path $tmp $archive
        Invoke-WebRequest -UseBasicParsing -Uri "$release/SHA256SUMS.txt" -OutFile $sums
        Get-VerifiedAsset $archive
        if ($withCli) { Get-VerifiedAsset 'shilu-cli.pyz' }
        Expand-Archive -LiteralPath $zip -DestinationPath $tmp
        foreach ($file in $helpers) {
            if (!(Test-Path -LiteralPath (Join-Path $tmp "$name/$file") -PathType Leaf)) {
                throw "Missing archive member: $file"
            }
        }
    }
    $binary = Join-Path $tmp "$name/shilu.exe"
    $license = Join-Path $tmp "$name/LICENSE"
    if (!(Test-Path -LiteralPath $license -PathType Leaf)) { throw 'Missing LICENSE' }
    $actual = & $binary --version
    if ($LASTEXITCODE -ne 0 -or $actual -cne "shilu $($tag.Substring(1))") { throw 'Native version mismatch' }
    if ($withCli) {
        if ($sourceBuild) {
            & python (Join-Path $tmp "$name/scripts/package_cli.py") $cli
            if ($LASTEXITCODE -ne 0) { throw 'CLI build failed' }
        }
        $cliVersion = & python $cli --version
        if ($LASTEXITCODE -ne 0 -or $cliVersion -cne "shilu-cli $($tag.Substring(1))") {
            throw 'CLI version mismatch'
        }
        & python $cli demo --binary $binary
        if ($LASTEXITCODE -ne 0) { throw 'CLI probe failed' }
    }
    New-Item -ItemType Directory -Path $share -Force | Out-Null
    Move-Item -LiteralPath $binary -Destination (Join-Path $bin 'shilu.exe') -Force
    Move-Item -LiteralPath $license -Destination (Join-Path $share 'LICENSE') -Force
    Set-Content -LiteralPath (Join-Path $share 'SOURCE') -Value "$repo/tree/$tag"
    if ($withCli) {
        Move-Item -LiteralPath $cli -Destination (Join-Path $bin 'shilu-cli.pyz') -Force
        Set-Content -LiteralPath (Join-Path $bin 'shilu-cli.cmd') -Encoding ASCII -Value '@python "%~dp0shilu-cli.pyz" %*'
        Write-Output "Installed shilu-cli $tag (Python 3.11+). Try shilu-cli demo"
    } elseif (Test-Path -LiteralPath (Join-Path $bin 'shilu-cli.cmd')) {
        Write-Output 'Retained existing shilu-cli. Version and compatibility unverified.'
    }
    foreach ($file in $helpers) {
        $path = Join-Path $share $file
        New-Item -ItemType Directory -Path (Split-Path $path -Parent) -Force | Out-Null
        Move-Item -LiteralPath (Join-Path $tmp "$name/$file") -Destination $path -Force
    }
    Write-Output "Installed Shilu $tag in $bin"
    if (($env:Path -split ';') -notcontains $bin) {
        Write-Output 'Add to PATH: $env:Path = "$env:USERPROFILE\.local\bin;$env:Path"'
    }
    Write-Output 'Next: shilu onboard --dry-run'
    Write-Output 'Then: shilu onboard'
    Write-Output 'Check: shilu status'
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force
}
