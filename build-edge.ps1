# Fillr Edge Builder (Windows)
# Builds a production Edge Add-ons package from .\chrome WITHOUT touching the Chrome build.
# Output: dist\edge\ (unpacked) and fillr-edge-v<version>.zip (for Partner Center)

$ErrorActionPreference = "Stop"
$ext    = Join-Path $PSScriptRoot "chrome"
$outDir = Join-Path $PSScriptRoot "dist\edge"

if (-not (Get-Command node -ErrorAction SilentlyContinue)) { Write-Host "[X] node is required" -ForegroundColor Red; exit 1 }

$version   = (Get-Content (Join-Path $ext "manifest.json") -Raw | ConvertFrom-Json).version
$outputZip = Join-Path $PSScriptRoot "fillr-edge-v$version.zip"
$files     = @("background.js","content.js","matcher.js","popup.html","popup.js","styles.css","env.js","icons")

foreach ($f in $files + "manifest.json") {
    if (-not (Test-Path (Join-Path $ext $f))) { Write-Host "[X] Missing: chrome\$f" -ForegroundColor Red; exit 1 }
}

# Guard: never ship a dev backend URL
if (Select-String -Path (Join-Path $ext "env.js") -Pattern "localhost|127\.0\.0\.1" -Quiet) {
    Write-Host "[X] chrome\env.js points to a local URL. Set the production API_URL first." -ForegroundColor Red; exit 1
}

if (Test-Path $outDir)    { Remove-Item $outDir -Recurse -Force }
if (Test-Path $outputZip) { Remove-Item $outputZip -Force }
New-Item -ItemType Directory -Path $outDir -Force | Out-Null

foreach ($f in $files) { Copy-Item (Join-Path $ext $f) $outDir -Recurse -Force }
node (Join-Path $PSScriptRoot "scripts\make-edge-manifest.js") (Join-Path $ext "manifest.json") (Join-Path $outDir "manifest.json")

if (Select-String -Path (Join-Path $outDir "manifest.json") -Pattern "localhost|127\.0\.0\.1" -Quiet) {
    Write-Host "[X] Dev host still present in Edge manifest" -ForegroundColor Red; exit 1
}

# tar.exe (built into Windows 10+) writes forward-slash zip entries; Compress-Archive in PS 5.1 does not.
Push-Location $outDir
tar.exe -a -cf $outputZip *
Pop-Location

Write-Host ""
Write-Host "[OK] Edge package ready" -ForegroundColor Green
Write-Host "     Unpacked: $outDir  (edge://extensions -> Developer mode -> Load unpacked)"
Write-Host "     ZIP:      $outputZip"
