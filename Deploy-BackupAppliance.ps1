#Requires -Version 7.0
<#
.SYNOPSIS
    Deploys an SFTP backup appliance based on Photon OS to vCenter.
.DESCRIPTION
    Asks for the network configuration, passwords, disk sizes and vCenter details,
    deploys the official Photon OS OVA, adds a second disk and prepares it for SFTP
    backups on first boot.
.PARAMETER OvaPath
    Path to an already downloaded Photon OS OVA. Without this parameter the OVA is
    downloaded from packages.vmware.com and verified with SHA-512.
.PARAMETER KeepFailedVM
    Keeps the VM after a failed deployment so you can read the logs inside the VM.
    By default the VM created by this run is removed.
.PARAMETER Preset
    All answers up front (used by the graphical interface). The script then asks no
    questions and stops with an error if a value is missing or invalid.
.PARAMETER LogPath
    Path of the log file. Default: logs\deploy-<date-time>.log.
#>
[CmdletBinding()]
param(
    [string]$OvaPath,
    [switch]$KeepFailedVM,
    [hashtable]$Preset,
    [string]$LogPath
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot 'BackupAppliance.psm1') -Force

$OvaUrl = 'https://packages.vmware.com/photon/5.0/GA/ova/photon-hw15-5.0-dde71ec57.x86_64.ova'
$OvaSha512 = '6bd6a307745adb00b8452013f2c308c9abefd24a9d82611e8a1551afb965873388ebde81a34296dc0ad2fa7f0f7b4cd3924701abde0c963ea40b363c444bb037'

# ------------------------------------------------------------------- log file
$LogDir = Join-Path $PSScriptRoot 'logs'
New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
if (-not $LogPath) { $LogPath = Join-Path $LogDir ('deploy-{0:yyyyMMdd-HHmmss}.log' -f (Get-Date)) }

# Writes a line to the log file, without password hashes.
function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    # Never write password hashes or long base64 blocks (guestinfo).
    $clean = $Message -replace '\$6\$[./0-9A-Za-z$]+', '<hash>' -replace '[A-Za-z0-9+/=]{200,}', '<base64>'
    foreach ($line in $clean -split "`r?`n") {
        if ($line.Trim()) {
            Add-Content -LiteralPath $LogPath -Value ('{0:yyyy-MM-dd HH:mm:ss} {1,-5} {2}' -f (Get-Date), $Level, $line)
        }
    }
}

# Everything the script reports on screen also goes into the log file.
function Write-Host {
    param([Parameter(Position = 0)]$Object, [ConsoleColor]$ForegroundColor)
    Microsoft.PowerShell.Utility\Write-Host @PSBoundParameters
    Write-Log "$Object"
}
# Makes sure warnings also end up in the log file.
function Write-Warning {
    param([Parameter(Position = 0)][string]$Message)
    Microsoft.PowerShell.Utility\Write-Warning $Message
    Write-Log $Message 'WARN'
}

# Catches every terminating error, PowerCLI included, and then passes it on.
trap {
    Write-Log $_.Exception.Message 'ERROR'
    Write-Log $_.InvocationInfo.PositionMessage 'ERROR'
    Write-Log $_.ScriptStackTrace 'ERROR'
    Microsoft.PowerShell.Utility\Write-Host "Details are in $LogPath" -ForegroundColor Yellow
    break
}

Write-Log "Start deploy. PowerShell $($PSVersionTable.PSVersion)"
Microsoft.PowerShell.Utility\Write-Host "Logfile: $LogPath"

# ---------------------------------------------------------------- input helpers
function Read-Value {
    param([string]$Prompt, [string]$Default, [scriptblock]$Validate, [switch]$AllowEmpty, [string]$Key)
    if ($Key -and $saved.ContainsKey($Key)) {
        $value = [string]$saved[$Key]
        $saved.Remove($Key)   # use only once, so that asking again stays possible
        if (($AllowEmpty -and -not $value) -or ($value -and (-not $Validate -or ($value | ForEach-Object $Validate)))) {
            Write-Host "${Prompt}: $value" -ForegroundColor DarkGray
            $answers[$Key] = $value
            return $value
        }
        Write-Warning "The saved value for '$Prompt' is invalid."
    }
    if ($Preset) { throw "Invalid or missing value for '$Prompt'." }
    while ($true) {
        $label = if ($Default) { "$Prompt [$Default]" } else { $Prompt }
        $value = (Read-Host $label).Trim()
        if (-not $value) { $value = $Default }
        if (-not $value) {
            if ($AllowEmpty) { if ($Key) { $answers[$Key] = '' }; return '' }
            Write-Warning 'A value is required.'; continue
        }
        if ($Validate -and -not ($value | ForEach-Object $Validate)) { Write-Warning 'Invalid input.'; continue }
        if ($Key) { $answers[$Key] = $value }
        Write-Log "Input - ${Prompt}: $value"
        return $value
    }
}

function Save-Settings {
    # Contains only answers stored with -Key; never passwords.
    $answers | ConvertTo-Json | Set-Content -LiteralPath $SettingsPath
}

function Save-GuestLogs {
    # Copies the logs out of the VM with VMware Tools. Errors here are never fatal.
    param($VM, [pscredential]$Credential, $Server)
    $target = $LogPath -replace '\.log$', '-vm'
    New-Item -ItemType Directory -Path $target -Force | Out-Null
    Write-Host "Fetching logs from the VM to $target ..."
    $common = @{ VM = $VM; GuestCredential = $Credential; Server = $Server; ToolsWaitSecs = 30; ErrorAction = 'Stop' }
    foreach ($file in '/var/log/appliance-setup.log', '/var/log/cloud-init.log', '/var/log/cloud-init-output.log') {
        try {
            Copy-VMGuestFile @common -GuestToLocal -Source $file -Destination "$target\" -Force
            $local = Join-Path $target (Split-Path $file -Leaf)
            (Get-Content -Raw -LiteralPath $local) -replace '\$6\$[./0-9A-Za-z$]+', '<hash>' |
                Set-Content -LiteralPath $local -NoNewline
            Write-Host "  fetched: $(Split-Path $file -Leaf)"
        }
        catch { Write-Warning "Could not fetch ${file}: $($_.Exception.Message)" }
    }
    try {
        $diag = Invoke-VMScript @common -ScriptType Bash -ScriptText 'lsblk; echo ---; blkid; echo ---; ls -l /sys/block; echo ---; dmesg | grep -iE "scsi|sd[a-z]|nvme" | tail -n 60'
        Set-Content -LiteralPath (Join-Path $target 'disks.txt') -Value $diag.ScriptOutput
        Write-Host '  fetched: disks.txt'
    }
    catch { Write-Warning "Could not fetch the disk overview: $($_.Exception.Message)" }
}

# Asks for a password twice and checks the requirements.
function Read-NewPassword {
    param([string]$Prompt)
    while ($true) {
        $first = Read-Host "$Prompt (min. 12 characters, 3 character types)" -MaskInput
        $classes = @('[a-z]', '[A-Z]', '\d', '[^A-Za-z0-9]' | Where-Object { $first -cmatch $_ }).Count
        if ($first.Length -lt 12 -or $classes -lt 3) { Write-Warning 'The password is not complex enough.'; continue }
        if ($first -cne (Read-Host 'Repeat the password' -MaskInput)) { Write-Warning 'The passwords differ.'; continue }
        return $first
    }
}

# Lets the user pick from a list and remembers the choice.
function Select-Item {
    param([string]$Title, [object[]]$Items, [scriptblock]$Display = { $_.Name }, [string]$Key)
    if (-not $Items) { throw "Nothing found for: $Title" }
    if ($saved.ContainsKey($Key)) {
        $found = @($Items | Where-Object { $_.Id -eq $saved["${Key}Id"] })
        if (-not $found) { $found = @($Items | Where-Object { $_.Name -eq $saved[$Key] }) }
        if ($found.Count -eq 1) {
            Write-Host "${Title}: $($found[0].Name)" -ForegroundColor DarkGray
            $answers[$Key] = $found[0].Name; $answers["${Key}Id"] = $found[0].Id
            return $found[0]
        }
        Write-Warning "Saved choice '$($saved[$Key])' not found (or not unique)."
    }
    if ($Preset) { throw "The chosen value for '$Title' was not found (or is not unique) in vCenter." }
    Write-Host "`n$Title" -ForegroundColor Cyan
    for ($i = 0; $i -lt $Items.Count; $i++) {
        Write-Host ('  {0,3}. {1}' -f ($i + 1), ($Items[$i] | ForEach-Object $Display))
    }
    $choice = Read-Value 'Choice' -Validate { $_ -match '^\d+$' -and [int]$_ -ge 1 -and [int]$_ -le $Items.Count }
    $item = $Items[[int]$choice - 1]
    $answers[$Key] = $item.Name; $answers["${Key}Id"] = $item.Id
    return $item
}

if (-not (Get-Module -ListAvailable VMware.VimAutomation.Core)) {
    throw 'VMware PowerCLI is missing. Install it with: Install-Module VCF.PowerCLI -Scope CurrentUser'
}

# ------------------------------------------------------------------ questions
$cfg = @{}
$SettingsPath = Join-Path $PSScriptRoot 'settings.json'
$answers = [ordered]@{}
$saved = @{}
if ($Preset) { $saved = $Preset.Clone() }
elseif (Test-Path -LiteralPath $SettingsPath) {
    try {
        $stored = Get-Content -Raw -LiteralPath $SettingsPath | ConvertFrom-Json -AsHashtable
        Write-Host "`nSaved settings found:" -ForegroundColor Cyan
        $stored.GetEnumerator() | Where-Object Key -NotLike '*Id' | Sort-Object Key |
            ForEach-Object { Write-Host ('  {0,-13}: {1}' -f $_.Key, $_.Value) }
        if ((Read-Value 'Load these settings? (y/n)' -Validate { $_ -match '^[yjn]$' }) -ne 'n') { $saved = $stored }
    }
    catch { Write-Warning "settings.json cannot be read: $($_.Exception.Message)" }
}

Write-Host "`n=== Network configuration ===" -ForegroundColor Green
$cfg.HostName = Read-Value 'Host name (FQDN)' -Key HostName -Validate { $_ -match '^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$' }
$cfg.IPAddress = Read-Value 'IP address' -Key IPAddress -Validate { Test-IPv4 $_ }
$cfg.Prefix = [int](Read-Value 'Prefix length (e.g. 24)' -Key Prefix -Default '24' -Validate { $_ -match '^\d+$' -and [int]$_ -ge 8 -and [int]$_ -le 30 })
while ($true) {
    $cfg.Gateway = Read-Value 'Default gateway' -Key Gateway -Validate { Test-IPv4 $_ }
    if (Test-SameSubnet $cfg.IPAddress $cfg.Gateway $cfg.Prefix) { break }
    Write-Warning 'The gateway is not in the same subnet as the IP address.'
}
$dns = Read-Value 'DNS servers (comma separated)' -Key DnsServers -Validate { -not ($_ -split '[,\s]+' | Where-Object { $_ -and -not (Test-IPv4 $_) }) }
$cfg.DnsServers = @($dns -split '[,\s]+' | Where-Object { $_ })
$defaultDomain = if ($cfg.HostName.Contains('.')) { $cfg.HostName.Substring($cfg.HostName.IndexOf('.') + 1) } else { '' }
$cfg.SearchDomain = Read-Value 'DNS search domain' -Key SearchDomain -Default $defaultDomain -AllowEmpty -Validate { $_ -match '^[A-Za-z0-9.-]+$' }
$ntp = Read-Value 'NTP servers (comma separated)' -Key NtpServers -Default 'pool.ntp.org' -Validate { $_ -match '^[A-Za-z0-9., -]+$' }
$cfg.NtpServers = @($ntp -split '[,\s]+' | Where-Object { $_ }) -join ' '

Write-Host "`n=== Accounts ===" -ForegroundColor Green
$rootPlain = if ($Preset) { [Net.NetworkCredential]::new('', $Preset.RootPassword).Password } else { Read-NewPassword 'Root password' }
$cfg.RootHash = Get-Sha512Crypt $rootPlain
# Kept in memory only, to be able to fetch the logs from the VM after an error.
$rootCredential = [pscredential]::new('root', (ConvertTo-SecureString $rootPlain -AsPlainText -Force))
Remove-Variable rootPlain
$cfg.RootSsh = if ((Read-Value 'Allow root login over SSH? (y/n)' -Key RootSsh -Default 'n' -Validate { $_ -match '^[yjn]$' }) -ne 'n') { 'yes' } else { 'no' }
$cfg.SftpUser = Read-Value 'SFTP user for backups' -Key SftpUser -Default 'backup' -Validate { $_ -cmatch '^[a-z_][a-z0-9_-]{0,30}$' -and $_ -ne 'root' }
$sftpPlain = if ($Preset) { [Net.NetworkCredential]::new('', $Preset.SftpPassword).Password } else { Read-NewPassword "Password for '$($cfg.SftpUser)'" }
$cfg.SftpHash = Get-Sha512Crypt $sftpPlain
Remove-Variable sftpPlain
$webPlain = if ($Preset) { [Net.NetworkCredential]::new('', $Preset.WebPassword).Password } else { Read-NewPassword "Password for the web interface (user 'admin')" }
$cfg.WebHash = Get-WebPasswordHash $webPlain
Remove-Variable webPlain
$cfg.OpsServer = Read-Value 'VCF Operations FQDN for embedding (empty = none)' -Key OpsServer -AllowEmpty -Validate { $_ -match '^[A-Za-z0-9.-]+$' }

Write-Host "`n=== Storage and VM ===" -ForegroundColor Green
$cfg.Folders = (Read-Value 'Backup folders (space separated)' -Key Folders -Default 'vcf/sddc-manager vcf/nsx vcf/vcenter' -Validate {
        $_ -match '^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*( +[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*)*$'
    }) -replace ' +', ' '
$dataGB = [int](Read-Value 'Backup disk size in GB' -Key DataDiskGB -Default '500' -Validate { $_ -match '^\d+$' -and [int]$_ -ge 10 -and [int]$_ -le 63488 })
$cpu = [int](Read-Value 'Number of vCPUs' -Key Cpu -Default '2' -Validate { $_ -match '^\d+$' -and [int]$_ -ge 1 -and [int]$_ -le 64 })
$memGB = [int](Read-Value 'Memory in GB' -Key MemoryGB -Default '4' -Validate { $_ -match '^\d+$' -and [int]$_ -ge 2 -and [int]$_ -le 256 })
$vmName = Read-Value 'VM name in vCenter' -Key VmName -Default ($cfg.HostName -split '\.')[0]

Write-Host "`n=== vCenter ===" -ForegroundColor Green
$vcServer = Read-Value 'vCenter server (FQDN or IP)' -Key VCenter
$vcUser = Read-Value 'User name' -Key VCenterUser -Default 'administrator@vsphere.local'
$vcPassword = if ($Preset) { $Preset.VCenterPassword } else { Read-Host 'Password' -AsSecureString }
$skipCert = (Read-Value 'Accept an invalid/self-signed certificate? (y/n)' -Key SkipCert -Default 'n' -Validate { $_ -match '^[yjn]$' }) -ne 'n'

Save-Settings
Import-Module VMware.VimAutomation.Core
if ($skipCert) {
    Set-PowerCLIConfiguration -Scope Session -InvalidCertificateAction Ignore -Confirm:$false | Out-Null
}
Write-Host "Connecting to $vcServer..."
$vi = Connect-VIServer -Server $vcServer -Credential ([pscredential]::new($vcUser, $vcPassword))

$importStarted = $false   # only from the import on can a VM of this run exist
$deployed = $false
$vm = $null
try {
    $cluster = Select-Item 'Cluster or host' -Key Cluster @(
        @(Get-Cluster -Server $vi | Sort-Object Name)
        @(Get-VMHost -Server $vi | Where-Object { $_.Parent -isnot [VMware.VimAutomation.ViCore.Types.V1.Inventory.Cluster] } | Sort-Object Name)
    )
    $isCluster = $cluster -is [VMware.VimAutomation.ViCore.Types.V1.Inventory.Cluster]
    $hosts = if ($isCluster) { @(Get-VMHost -Location $cluster) } else { @($cluster) }
    $vmHost = $hosts | Where-Object ConnectionState -EQ 'Connected' |
        Sort-Object { $_.MemoryTotalGB - $_.MemoryUsageGB } -Descending | Select-Object -First 1
    if (-not $vmHost) { throw 'No connected ESXi host found.' }

    $datastore = Select-Item 'Datastore' -Key Datastore @(Get-Datastore -VMHost $vmHost | Sort-Object Name) {
        '{0}  ({1:N0} GB free)' -f $_.Name, $_.FreeSpaceGB
    }
    $portgroup = Select-Item 'Network (port group)' -Key Network @(Get-VirtualPortGroup -VMHost $vmHost | Sort-Object Name -Unique)
    $folder = Select-Item 'VM folder' -Key VmFolder @(Get-Folder -Server $vi -Type VM | Sort-Object Name)

    Save-Settings

    if (Get-VM -Server $vi -Name $vmName -ErrorAction SilentlyContinue) { throw "A VM named '$vmName' already exists." }

    Write-Host "`n=== Summary ===" -ForegroundColor Green
    $summary = [ordered]@{
        VM       = "$vmName ($cpu vCPU, $memGB GB)"
        Network   = "$($cfg.IPAddress)/$($cfg.Prefix) gw $($cfg.Gateway) on $($portgroup.Name)"
        DNS       = $cfg.DnsServers -join ', '
        Placement = "$($cluster.Name) / $($datastore.Name) / $($folder.Name)"
        BackupDisk = "$dataGB GB (thin)"
        Folders   = $cfg.Folders
    }
    $summary.GetEnumerator() | ForEach-Object { Write-Host ('  {0,-11}: {1}' -f $_.Key, $_.Value) }
    if (-not $Preset -and (Read-Value 'Deploy? (y/n)' -Validate { $_ -match '^[yjn]$' }) -eq 'n') { Write-Host 'Cancelled.'; return }

    # ---------------------------------------------------------------- OVA
    if (-not $OvaPath) {
        $OvaPath = Join-Path $PSScriptRoot (Split-Path $OvaUrl -Leaf)
        if (-not (Test-Path -LiteralPath $OvaPath)) {
            Write-Host "Downloading the Photon OS OVA (about 308 MB)..."
            $ProgressPreference = 'SilentlyContinue'
            Invoke-WebRequest -Uri $OvaUrl -OutFile "$OvaPath.part"
            Move-Item -LiteralPath "$OvaPath.part" -Destination $OvaPath
        }
        if ((Get-FileHash -LiteralPath $OvaPath -Algorithm SHA512).Hash -ne $OvaSha512) {
            throw "SHA-512 of $OvaPath does not match. Delete the file and try again."
        }
    }
    elseif (-not (Test-Path -LiteralPath $OvaPath)) { throw "OVA not found: $OvaPath" }

    # ------------------------------------------------------------- deploy
    $cfg.VCenter = $vcServer
    $guestInfo = New-GuestInfo -Config $cfg -SetupScriptPath (Join-Path $PSScriptRoot 'guest\setup.sh')

    # The certificate in the official GA OVA expired on 3-1-2026, so Import-VApp
    # rejects it. Only when the OVA matches the published SHA-512 exactly is it
    # unpacked and imported without the .cert file.
    $source = $OvaPath
    if ((Get-FileHash -LiteralPath $OvaPath -Algorithm SHA512).Hash -eq $OvaSha512) {
        Write-Host 'SHA-512 matches; unpacking the OVA without the expired signature...'
        $workDir = Join-Path ([IO.Path]::GetTempPath()) "photon-ovf-$([guid]::NewGuid())"
        New-Item -ItemType Directory -Path $workDir | Out-Null
        tar.exe -xf (Convert-Path -LiteralPath $OvaPath) -C $workDir
        if ($LASTEXITCODE -ne 0) { throw 'Unpacking the OVA failed.' }
        Remove-Item -Path (Join-Path $workDir '*.cert')
        $source = (Get-ChildItem -LiteralPath $workDir -Filter *.ovf).FullName
    }

    $ovf = Get-OvfConfiguration -Ovf $source -Server $vi
    if ($ovf.PSObject.Properties['NetworkMapping']) {
        foreach ($net in $ovf.NetworkMapping.PSObject.Properties) { $net.Value.Value = $portgroup.Name }
    }

    Write-Host 'Importing the OVA...'
    Write-Log "Source: $source; host: $($vmHost.Name)"
    $importStarted = $true
    $vm = Import-VApp -Source $source -OvfConfiguration $ovf -Name $vmName -VMHost $vmHost -Datastore $datastore `
        -InventoryLocation $folder -DiskStorageFormat Thin -Server $vi
    if ($isCluster) { Write-Verbose "Placed on host $($vmHost.Name) in cluster $($cluster.Name)." }

    Write-Host 'Setting CPU and memory...'
    Set-VM -VM $vm -NumCpu $cpu -MemoryGB $memGB -Confirm:$false | Out-Null
    Write-Host 'Configuring the network adapter...'
    # Port group and StartConnected belong to different parameter sets: two calls.
    Get-NetworkAdapter -VM $vm | Set-NetworkAdapter -Portgroup $portgroup -Confirm:$false | Out-Null
    Get-NetworkAdapter -VM $vm | Set-NetworkAdapter -StartConnected:$true -Confirm:$false | Out-Null
    Write-Host "Adding a backup disk of $dataGB GB..."
    New-HardDisk -VM $vm -CapacityGB $dataGB -StorageFormat Thin | Out-Null
    Write-Host 'Passing the configuration to the VM...'
    foreach ($entry in $guestInfo.GetEnumerator()) {
        New-AdvancedSetting -Entity $vm -Name $entry.Key -Value $entry.Value -Force -Confirm:$false | Out-Null
    }

    Write-Host 'Starting the VM and waiting for the first configuration...'
    Start-VM -VM $vm | Out-Null

    $info = @{}
    $deadline = (Get-Date).AddMinutes(10)
    do {
        Start-Sleep -Seconds 10
        $info = @{}
        (Get-View -Id $vm.Id -Property Config.ExtraConfig -Server $vi).Config.ExtraConfig |
            Where-Object Key -Like 'guestinfo.appliance.*' |
            ForEach-Object { $info[$_.Key.Split('.')[-1]] = $_.Value }
        $status = if ($info.ContainsKey('status')) { $info.status } else { 'waiting for cloud-init' }
        Write-Host "  status: $status"
    } until ($status -eq 'OK' -or $status -like 'FAILED*' -or (Get-Date) -gt $deadline)

    if ($status -ne 'OK') {
        if ($info.ContainsKey('log')) {
            Write-Host "`n--- Log from the appliance ---" -ForegroundColor Yellow
            Write-Host ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($info['log'])))
        }
        throw "Configuration not completed (status: $status). Check /var/log/appliance-setup.log and /var/log/cloud-init.log in the VM console."
    }

    $deployed = $true

    # Remove the configuration (with password hashes) from the VM settings.
    # The appliance already works, so an error here must not cost the VM.
    try {
        Get-AdvancedSetting -Entity $vm -Name 'guestinfo.userdata*' | Remove-AdvancedSetting -Confirm:$false
    }
    catch {
        Write-Warning "Remove the guestinfo.userdata* settings from the VM manually: $($_.Exception.Message)"
    }

    if ($info['gateway'] -ne 'ok') {
        Write-Warning "The appliance got no ping reply from gateway $($cfg.Gateway). Check the port group and VLAN."
    }

    Write-Host "`nAppliance ready." -ForegroundColor Green
    Write-Host "  Server     : $($cfg.HostName) ($($cfg.IPAddress)), port 22, SFTP"
    Write-Host "  User       : $($cfg.SftpUser)"
    foreach ($f in $cfg.Folders -split ' ') { Write-Host "  Backup path: /$f" }
    Write-Host "  SSH ECDSA  : $($info['ecdsa'])"
    Write-Host "  SSH RSA    : $($info['rsa'])"

    # The web interface is too large for the cloud-init data and is sent after boot with VMware Tools.
    # SFTP already works, so a problem here is no reason to remove the VM.
    Write-Host "`nInstalling the web interface with VMware Tools..."
    $webPackage = Join-Path ([IO.Path]::GetTempPath()) "backupweb-$([guid]::NewGuid()).tar.gz"
    try {
        New-WebPackage -Config $cfg -WebPath (Join-Path $PSScriptRoot 'guest\web') -Destination $webPackage | Out-Null
        $guest = @{ VM = $vm; GuestCredential = $rootCredential; Server = $vi; ToolsWaitSecs = 120 }
        Copy-VMGuestFile @guest -LocalToGuest -Source $webPackage -Destination '/root/backupweb.tar.gz' -Force
        $install = 'set -e; d=$(mktemp -d); trap "rm -rf $d /root/backupweb.tar.gz" EXIT; python3 -m tarfile -e /root/backupweb.tar.gz "$d"; bash "$d/install-web.sh" 2>&1'
        $result = Invoke-VMScript @guest -ScriptType Bash -ScriptText $install
        Write-Host $result.ScriptOutput
        if ($result.ExitCode -ne 0) { throw "install-web.sh returned exit code $($result.ExitCode)." }
        Write-Host "  Web        : https://$($cfg.HostName)/ (or https://$($cfg.IPAddress)/), user admin"
        Write-Host "  Management : https://$($cfg.HostName):5480/, user root"
        if ($cfg.OpsServer) {
            Write-Host "  Operations : install the dashboard in the web interface via gear > Settings (see README)"
        }
    }
    catch {
        Write-Warning "The web interface was not installed; SFTP does work. $($_.Exception.Message)"
        Write-Warning 'Fix the cause and then run .\Install-WebInterface.ps1.'
    }
    finally {
        Remove-Item -LiteralPath $webPackage -ErrorAction SilentlyContinue
    }
}
finally {
    # Clean up the VM of a failed or cancelled deployment. Before the import it was
    # checked that the name did not exist yet, so this never touches an existing VM.
    if ($importStarted -and -not $deployed) {
        try {
            # A half-failed import returns no object: then search by exact name and folder.
            $failed = if ($vm) { @(Get-VM -Server $vi -Id $vm.Id -ErrorAction SilentlyContinue) }
            else { @(Get-VM -Server $vi -Location $folder -ErrorAction SilentlyContinue | Where-Object Name -EQ $vmName) }
            foreach ($item in $failed) {
                # Save the logs first; a failure there does not stop the cleanup.
                if ($item.PowerState -eq 'PoweredOn') {
                    try { Save-GuestLogs -VM $item -Credential $rootCredential -Server $vi }
                    catch { Write-Warning "Fetching the logs failed: $($_.Exception.Message)" }
                }
                if ($KeepFailedVM) { Write-Warning "Failed VM '$($item.Name)' is kept (-KeepFailedVM)."; continue }
                Write-Host "Deployment failed: removing VM '$($item.Name)'..." -ForegroundColor Yellow
                if ($item.PowerState -ne 'PoweredOff') { Stop-VM -VM $item -Confirm:$false | Out-Null }
                Remove-VM -VM $item -DeletePermanently -Confirm:$false
                Write-Host 'VM removed.'
            }
        }
        catch {
            Write-Warning "Cleanup failed, remove VM '$vmName' manually: $($_.Exception.Message)"
        }
    }
    if (Get-Variable workDir -ErrorAction SilentlyContinue) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    Disconnect-VIServer -Server $vi -Confirm:$false
}
