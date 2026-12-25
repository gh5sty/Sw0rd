Add-MpPreference -ExclusionPath "$env:LOCALAPPDATA\rust-script"
Add-MpPreference -ExclusionProcess "cargo.exe"
Add-MpPreference -ExclusionProcess "rustc.exe"
Add-MpPreference -ExclusionProcess "link.exe"
New-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem" -Name LongPathsEnabled -Value 1 -PropertyType DWORD -Force
cargo make
Set-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" -Name "Local AppData" -Value "%USERPROFILE%\AppData\Local"
$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$MntDir = Join-Path $ProjectRoot "mnt"
$OutputName = "Sw0rd"

if (-not (Test-Path $MntDir)) {
    New-Item -ItemType Directory -Path $MntDir | Out-Null
}

Set-Location $ProjectRoot

cargo make

$PossibleDllPaths = @(
    (Join-Path $ProjectRoot "target\debug\$OutputName.dll"),
    (Join-Path $ProjectRoot "target\release\$OutputName.dll")
)

$SourceDll = $null
foreach ($p in $PossibleDllPaths) {
    if (Test-Path $p) {
        $SourceDll = $p
        break
    }
}

if ($null -eq $SourceDll) {
    $Newest = Get-ChildItem -Path (Join-Path $ProjectRoot "target") -Filter "$OutputName.dll" -Recurse -ErrorAction SilentlyContinue |
              Sort-Object LastWriteTime -Descending |
              Select-Object -First 1
    if ($null -ne $Newest) {
        $SourceDll = $Newest.FullName
    }
}

if ($null -eq $SourceDll) {
    Write-Error "$OutputName.dll not found. Run cargo make first."
    exit 1
}

$DestSys = Join-Path $MntDir "$OutputName.sys"
Copy-Item -Path $SourceDll -Destination $DestSys -Force

Write-Host "Source: $SourceDll"
Write-Host "Target: $DestSys"