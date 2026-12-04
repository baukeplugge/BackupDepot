#Requires -Version 7.0
<#
.SYNOPSIS
    Registers the appliance as a remote plug-in of the vSphere Client (or removes it).
.DESCRIPTION
    Creates an Extension record in the ExtensionManager with type vsphere-client-remote.
    vCenter must be able to reach the appliance on port 443.
.EXAMPLE
    .\Register-VCenterPlugin.ps1 -VCenter vc.lab.local -Appliance backup01.lab.local
.EXAMPLE
    .\Register-VCenterPlugin.ps1 -VCenter vc.lab.local -Unregister
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][string]$VCenter,
    [ValidatePattern('^[A-Za-z0-9.-]+$')][string]$Appliance,
    [string]$Key = 'local.backupappliance.plugin',
    [string]$Version,
    [switch]$Unregister,
    [switch]$IgnoreVCenterCertificate
)

$ErrorActionPreference = 'Stop'
if (-not $Version) {
    # Same version as the application.
    $source = Get-Content (Join-Path $PSScriptRoot 'guest\web\appversion.py') -Raw
    if ($source -notmatch 'VERSION = "([0-9.]+)"') { throw 'Version number not found in appversion.py.' }
    $Version = $Matches[1]
}
if (-not $Unregister -and -not $Appliance) { throw 'Specify -Appliance.' }
Import-Module VMware.VimAutomation.Core
if ($IgnoreVCenterCertificate) { Set-PowerCLIConfiguration -Scope Session -InvalidCertificateAction Ignore -Confirm:$false | Out-Null }
$vi = Connect-VIServer -Server $VCenter -Credential (Get-Credential -Message "Sign in to $VCenter")
try {
    $manager = Get-View -Server $vi -Id 'ExtensionManager-ExtensionManager'
    $existing = $manager.FindExtension($Key)

    if ($Unregister) {
        if (-not $existing) { Write-Host 'The plug-in is not registered.'; return }
        if ($PSCmdlet.ShouldProcess($VCenter, "Remove plug-in $Key")) { $manager.UnregisterExtension($Key) }
        return
    }

    # Fetch the certificate and have the fingerprint confirmed before vCenter trusts it.
    $client = [Net.Sockets.TcpClient]::new($Appliance, 443)
    try {
        $tls = [Net.Security.SslStream]::new($client.GetStream(), $false, { $true })
        $tls.AuthenticateAsClient($Appliance)
        $certificate = [Security.Cryptography.X509Certificates.X509Certificate2]::new($tls.RemoteCertificate)
        $tls.Dispose()
    }
    finally { $client.Dispose() }
    $thumbprint = $certificate.GetCertHashString([Security.Cryptography.HashAlgorithmName]::SHA256) -replace '(..)(?!$)', '$1:'
    Write-Host "Certificate of $Appliance (SHA-256): $thumbprint"
    Write-Host 'Compare this with the fingerprint in the deployment output.'
    $url = "https://$Appliance/plugin.json"

    $description = [VMware.Vim.Description]@{ Label = 'Backup Depot'; Summary = 'SFTP backups and retention' }
    $server = [VMware.Vim.ExtensionServerInfo]@{
        Url = $url; Type = 'MANIFEST_SERVER'; Description = $description; Company = 'Local'
        ServerThumbprint = $thumbprint; AdminEmail = @('admin@localhost')
    }
    $clientInfo = [VMware.Vim.ExtensionClientInfo]@{
        Url = $url; Type = 'vsphere-client-remote'; Version = $Version; Description = $description; Company = 'Local'
    }
    $extension = [VMware.Vim.Extension]@{
        Key = $Key; Version = $Version; Description = $description; Company = 'Local'
        Server = @($server); Client = @($clientInfo); LastHeartbeatTime = [datetime]::UtcNow
    }
    $action = if ($existing) { 'Update' } else { 'Register' }
    if ($PSCmdlet.ShouldProcess($VCenter, "$action plug-in $Key")) {
        if ($existing) { $manager.UpdateExtension($extension) } else { $manager.RegisterExtension($extension) }
        Write-Host 'Done. Sign in to the vSphere Client again.'
    }
}
finally { Disconnect-VIServer -Server $vi -Confirm:$false }
