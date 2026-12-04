#requires -Version 7
<#
.SYNOPSIS
    Builds and signs a release of BackupDepotSetup.exe.
.DESCRIPTION
    Once:         pwsh app\release.ps1 -NewKey
    Each release: pwsh app\release.ps1
    The private key is encrypted with your passphrase and kept outside the project. Back it up:
    without it you cannot publish updates that installed programs accept. Nothing is uploaded.
#>
param(
    [switch]$NewKey,
    [string]$KeyFile = (Join-Path $HOME 'BackupDepot-signing-key.pem'),
    [string]$PublicKeyFile = (Join-Path $PSScriptRoot 'update.pub.xml'),
    [string]$Program,                    # sign this file instead of building one
    [string]$Out = (Join-Path (Split-Path $PSScriptRoot) 'release'),
    [securestring]$Passphrase
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot

function Read-Passphrase($prompt) {
    [Net.NetworkCredential]::new('', (Read-Host $prompt -AsSecureString)).Password
}

$rsa = [Security.Cryptography.RSA]::Create(3072)

if ($NewKey) {
    if (Test-Path $KeyFile) { throw "$KeyFile already exists. Installed programs trust that key, so it is not replaced." }
    if ($Passphrase) { $secret = [Net.NetworkCredential]::new('', $Passphrase).Password }
    else {
        $secret = Read-Passphrase 'New passphrase for the signing key (at least 12 characters)'
        if ($secret -cne (Read-Passphrase 'Repeat it')) { throw 'The passphrases differ.' }
    }
    if ($secret.Length -lt 12) { throw 'Use at least 12 characters.' }
    $protection = [Security.Cryptography.PbeParameters]::new('Aes256Cbc', 'SHA256', 600000)
    Set-Content $KeyFile $rsa.ExportEncryptedPkcs8PrivateKeyPem([string]$secret, $protection)
    Set-Content $PublicKeyFile $rsa.ToXmlString($false)
    "Private key: $KeyFile  (keep it out of the project and make a backup)"
    "Public key:  $PublicKeyFile  (commit this one)"
    return
}

if (-not (Test-Path $KeyFile)) { throw "No signing key at $KeyFile. Run this once with -NewKey." }
$source = Get-Content (Join-Path $root 'guest\web\appversion.py') -Raw
if ($source -notmatch 'VERSION\s*=\s*"(\d+\.\d+\.\d+)"') { throw 'No version in appversion.py.' }
$version = $Matches[1]
if ((Get-Content (Join-Path $PSScriptRoot 'Program.cs') -Raw) -notmatch [regex]::Escape("AssemblyVersion(`"$version.0`")")) {
    throw "AssemblyVersion in Program.cs is not $version.0."
}
if (-not $Program) {
    & (Join-Path $PSScriptRoot 'build.cmd')
    if ($LASTEXITCODE) { throw 'The build failed. Close Backup Depot Setup and try again.' }
    $Program = Join-Path $root 'BackupDepotSetup.exe'
}

$secret = if ($Passphrase) { [Net.NetworkCredential]::new('', $Passphrase).Password } else { Read-Passphrase 'Passphrase of the signing key' }
$rsa.ImportFromEncryptedPem((Get-Content $KeyFile -Raw), [string]$secret)
if ($rsa.ToXmlString($false) -ne (Get-Content $PublicKeyFile -Raw).Trim()) { throw 'This key does not belong to update.pub.xml.' }

$null = New-Item -ItemType Directory -Force $Out
Copy-Item $Program (Join-Path $Out 'BackupDepotSetup.exe') -Force
$hash = (Get-FileHash $Program -Algorithm SHA256).Hash.ToLower()
$manifest = [Text.Encoding]::ASCII.GetBytes("version=$version`nsha256=$hash`n")
[IO.File]::WriteAllBytes((Join-Path $Out 'release.txt'), $manifest)
Set-Content (Join-Path $Out 'release.sig') ([Convert]::ToBase64String($rsa.SignData($manifest, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)))

"Release $version is in $Out"
"On GitHub: Releases > Draft a new release, tag v$version, attach BackupDepotSetup.exe, release.txt and release.sig, publish."
