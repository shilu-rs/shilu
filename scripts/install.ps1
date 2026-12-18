# Run with PowerShell on Windows. Options: --tag v0.2.0, --cn, --from-source
$ErrorActionPreference = 'Stop'
$tag = 'v0.2.0'
$repo = 'https://github.com/shilu-rs/shilu'
$mirror = $env:SHILU_MIRROR
$sourceBuild = $false
for ($i = 0; $i -lt $args.Count; $i++) {
    switch ($args[$i]) {
        '--cn' { if (!$mirror) { $mirror = 'https://ghfast.top' } }
        { $_ -clike 'v*' } { $tag = $_ }
        '--tag' { $i++; $tag = $args[$i] }
        '--from-source' { $sourceBuild = $true }
        default { throw "Unknown option: $_" }
    }
}
if ($tag -cnotmatch '\Av[0-9]+\.[0-9]+\.[0-9]+\z') { throw 'Invalid tag' }
$prefix = Join-Path $env:USERPROFILE '.local'
if ($sourceBuild) {
    & cargo install --locked --git $repo --tag $tag --root $prefix shilu
    if ($LASTEXITCODE -ne 0) { throw 'Cargo installation failed' }
    return
}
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
$bin = Join-Path $prefix 'bin'
$tmp = Join-Path $bin ('.shilu.' + [guid]::NewGuid())
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
try {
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
    $dest = Join-Path $bin 'shilu.exe'
    Move-Item -LiteralPath (Join-Path $tmp "$name/shilu.exe") -Destination $dest -Force
    Write-Output "Installed $tag at $dest"
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force
}
