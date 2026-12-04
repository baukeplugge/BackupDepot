#Requires -Version 7.0
<#
.SYNOPSIS
    Installs the web interface on an already deployed appliance (or updates it).
.DESCRIPTION
    Uses VMware Tools: your computer must be able to reach vCenter and the ESXi host.
    Values from settings.json are offered as defaults.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'BackupAppliance.psm1') -Force

$stored = @{}
$settingsPath = Join-Path $PSScriptRoot 'settings.json'
if (Test-Path -LiteralPath $settingsPath) { $stored = Get-Content -Raw -LiteralPath $settingsPath | ConvertFrom-Json -AsHashtable }

# Asks for a setting, offering the previous value.
function Read-Setting([string]$Prompt, [string]$Key, [string]$Pattern) {
    while ($true) {
        $default = [string]$stored[$Key]
        $value = (Read-Host $(if ($default) { "$Prompt [$default]" } else { $Prompt })).Trim()
        if (-not $value) { $value = $default }
        if ($value -match $Pattern) { return $value }
        Write-Warning 'Invalid input.'
    }
}

$cfg = @{
    VCenter   = Read-Setting 'vCenter server' VCenter '^[A-Za-z0-9.-]+$'
    VmName    = Read-Setting 'VM name of the appliance' VmName '.'
    HostName  = Read-Setting 'Host name (FQDN) of the appliance' HostName '^[A-Za-z0-9.-]+$'
    IPAddress = Read-Setting 'IP address of the appliance' IPAddress '^\d{1,3}(\.\d{1,3}){3}$'
    SftpUser  = Read-Setting 'SFTP user' SftpUser '^[a-z_][a-z0-9_-]{0,30}$'
    Folders   = Read-Setting 'Backup folders (space separated)' Folders '^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*( [A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*)*$'
}
$ops = (Read-Host "VCF Operations FQDN for embedding (empty = none)$(if ($stored['OpsServer']) { " [$($stored['OpsServer'])]" })").Trim()
if (-not $ops) { $ops = [string]$stored['OpsServer'] }
if ($ops -and $ops -notmatch '^[A-Za-z0-9.-]+$') { throw 'Invalid VCF Operations address (the name only, without https://).' }
$cfg.OpsServer = $ops
$vcUser = Read-Setting 'vCenter user name' VCenterUser '.'
$vcPassword = Read-Host 'vCenter password' -AsSecureString
while ($true) {
    $first = Read-Host "New password for the web interface (user 'admin', min. 12 characters)" -MaskInput
    if ($first.Length -ge 12 -and $first -ceq (Read-Host 'Repeat the password' -MaskInput)) { break }
    Write-Warning 'Too short or not the same.'
}
$cfg.WebHash = Get-WebPasswordHash $first
Remove-Variable first

Import-Module VMware.VimAutomation.Core
if ($stored['SkipCert'] -in 'y', 'j') { Set-PowerCLIConfiguration -Scope Session -InvalidCertificateAction Ignore -Confirm:$false | Out-Null }
$vi = Connect-VIServer -Server $cfg.VCenter -Credential ([pscredential]::new($vcUser, $vcPassword))
$package = Join-Path ([IO.Path]::GetTempPath()) "backupweb-$([guid]::NewGuid()).tar.gz"
try {
    $vm = @(Get-VM -Server $vi -Name $cfg.VmName | Where-Object Name -EQ $cfg.VmName)
    if ($vm.Count -ne 1) { throw "VM '$($cfg.VmName)' not found (or not unique)." }
    New-WebPackage -Config $cfg -WebPath (Join-Path $PSScriptRoot 'guest\web') -Destination $package | Out-Null

    if ($vm[0].PowerState -ne 'PoweredOn') { throw "VM '$($cfg.VmName)' is powered off." }

    # Test the login first. Few attempts, to avoid locking the account.
    for ($attempt = 1; ; $attempt++) {
        $rootPassword = Read-Host 'Root password of the appliance' -AsSecureString
        $guest = @{ VM = $vm[0]; GuestCredential = [pscredential]::new('root', $rootPassword); Server = $vi }
        try {
            Invoke-VMScript @guest -ScriptType Bash -ScriptText 'true' | Out-Null
            break
        }
        catch {
            if ($_.Exception.Message -notmatch 'authenticate') { throw }
            if ($attempt -ge 3) { throw "Root login on '$($cfg.VmName)' was refused three times. Test the password in the VM console." }
            Write-Warning "The VM refuses this root password (attempt $attempt of 3)."
        }
    }
    Write-Host 'Copying files to the appliance...'
    Copy-VMGuestFile @guest -LocalToGuest -Source $package -Destination '/root/backupweb.tar.gz' -Force
    Write-Host 'Installing (including self-test)...'
    $script = 'set -e; d=$(mktemp -d); trap "rm -rf $d /root/backupweb.tar.gz" EXIT; python3 -m tarfile -e /root/backupweb.tar.gz "$d"; bash "$d/install-web.sh" 2>&1'
    $result = Invoke-VMScript @guest -ScriptType Bash -ScriptText $script
    Write-Host $result.ScriptOutput
    if ($result.ExitCode -ne 0) { throw "Installation failed (exit code $($result.ExitCode))." }
}
finally {
    Remove-Item -LiteralPath $package -ErrorAction SilentlyContinue
    Disconnect-VIServer -Server $vi -Confirm:$false
}
