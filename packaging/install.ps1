# Thocky one-line Windows installer (zero UAC / zero external DLLs)
# Usage: irm https://raw.githubusercontent.com/CodePlue/thocky/main/packaging/install.ps1 | iex
$ErrorActionPreference = "Stop"

$Repo = "CodePlue/thocky"
$AssetName = "thocky-windows-x64.exe"
$InstallDir = Join-Path $env:LOCALAPPDATA "Programs\Thocky"
$TargetExe = Join-Path $InstallDir "thocky.exe"

Write-Host "Fetching latest Thocky release from GitHub..." -ForegroundColor Cyan
$Release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{
    "Accept" = "application/vnd.github+json"
    "User-Agent" = "Thocky-Installer"
}

$Asset = $Release.assets | Where-Object { $_.name -eq $AssetName } | Select-Object -First 1
if (-not $Asset) {
    throw "Could not find $AssetName in release $($Release.tag_name)."
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$TempFile = Join-Path $env:TEMP "thocky-download-$($Release.tag_name).exe"

Write-Host "Downloading Thocky $($Release.tag_name)..." -ForegroundColor Cyan
Invoke-WebRequest -Uri $Asset.browser_download_url -OutFile $TempFile -UseBasicParsing

# Verify SHA-256 when SHA256SUMS.txt is published
$SumsAsset = $Release.assets | Where-Object { $_.name -eq "SHA256SUMS.txt" } | Select-Object -First 1
if ($SumsAsset) {
    $SumsText = (Invoke-WebRequest -Uri $SumsAsset.browser_download_url -UseBasicParsing).Content
    $Line = ($SumsText -split "`n") | Where-Object { $_ -match [regex]::Escape($AssetName) } | Select-Object -First 1
    if ($Line) {
        $Expected = ($Line.Trim() -split "\s+")[0].ToLowerInvariant()
        $Actual = (Get-FileHash -Path $TempFile -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($Actual -ne $Expected) {
            Remove-Item -Force -ErrorAction SilentlyContinue $TempFile
            throw "SHA-256 checksum mismatch! Expected $Expected, got $Actual."
        }
        Write-Host "Verified SHA-256 checksum." -ForegroundColor Green
    }
}

# Stop running Thocky processes before swapping binary
Get-Process -Name "thocky" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 250

Move-Item -Force -Path $TempFile -Destination $TargetExe

# Register Start Menu shortcut + Add/Remove Programs metadata
& $TargetExe --install | Out-Host

# Ensure install directory is on the user's PATH
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not ($UserPath -split ";" | Where-Object { $_ -ieq $InstallDir })) {
    $NewPath = if ([string]::IsNullOrWhiteSpace($UserPath)) { $InstallDir } else { "$UserPath;$InstallDir" }
    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
}

Write-Host ""
Write-Host "Thocky $($Release.tag_name) installed to $TargetExe" -ForegroundColor Green
Write-Host "Search for 'Thocky' in the Start Menu or run 'thocky' from a new terminal." -ForegroundColor Gray
