# Builds a signed release and records its hash.
param(
    [Parameter(Mandatory = $true)]
    [string]$Thumbprint
)
$ErrorActionPreference = "Stop"

$certificate = Get-ChildItem "Cert:\CurrentUser\My\$Thumbprint" -CodeSigningCert
if (-not $certificate) { throw "Code signing certificate $Thumbprint was not found." }

& (Join-Path $PSScriptRoot "quality.ps1")
& (Join-Path $PSScriptRoot "build.ps1")

$program = Join-Path $PSScriptRoot "..\dist\pc-hub.exe"
$signature = Set-AuthenticodeSignature -FilePath $program -Certificate $certificate -HashAlgorithm SHA256
if (-not $signature.SignerCertificate) { throw "Signing failed: $($signature.StatusMessage)" }

$hash = (Get-FileHash $program -Algorithm SHA256).Hash.ToLower()
Set-Content -Path (Join-Path $PSScriptRoot "..\dist\SHA256SUMS") -Value "$hash  pc-hub.exe" -Encoding ascii
Write-Host "Signed dist\pc-hub.exe"
Write-Host "SHA-256: $hash"
