#Requires -Version 7.0
<#
.SYNOPSIS
    Graphical interface (WinForms, Windows only) for Deploy-BackupAppliance.ps1.
.DESCRIPTION
    Collects and checks the input and then runs Deploy-BackupAppliance.ps1 in the
    background. Progress is read from the log file of that run.
#>
[CmdletBinding()]
param(
    [string]$DeployScript = (Join-Path $PSScriptRoot 'Deploy-BackupAppliance.ps1'),
    [switch]$NoShow   # for tests only: build the window without showing it
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Import-Module (Join-Path $PSScriptRoot 'BackupAppliance.psm1') -Force
[System.Windows.Forms.Application]::EnableVisualStyles()

$SettingsPath = Join-Path $PSScriptRoot 'settings.json'
$script:vi = $null
$script:job = $null
$ui = @{}

# ------------------------------------------------------------------- layout
$form = [System.Windows.Forms.Form]@{
    Text = 'Backup Depot'; ClientSize = '720,690'; MinimumSize = '640,600'
    StartPosition = 'CenterScreen'; AutoScaleMode = 'Dpi'; Font = [System.Drawing.Font]::new('Segoe UI', 9)
}
$tabs = [System.Windows.Forms.TabControl]@{ Dock = 'Top'; Height = 340 }

# Adds a tab with an input grid.
function Add-Tab([string]$Title) {
    $page = [System.Windows.Forms.TabPage]@{ Text = $Title; Padding = '10,10,10,10'; AutoScroll = $true; UseVisualStyleBackColor = $true }
    $grid = [System.Windows.Forms.TableLayoutPanel]@{ Dock = 'Top'; AutoSize = $true; ColumnCount = 2 }
    [void]$grid.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new('Absolute', 220))
    [void]$grid.ColumnStyles.Add([System.Windows.Forms.ColumnStyle]::new('Percent', 100))
    $page.Controls.Add($grid)
    $tabs.TabPages.Add($page)
    return $grid
}

# Adds an input field with a label.
function Add-Field($Grid, [string]$Key, [string]$Label, [string]$Type = 'Text', [string]$Default = '') {
    $control = switch ($Type) {
        'Check' { [System.Windows.Forms.CheckBox]@{ Text = $Label; AutoSize = $true } }
        'List' { [System.Windows.Forms.ComboBox]@{ DropDownStyle = 'DropDownList'; DisplayMember = 'Name' } }
        'Password' { [System.Windows.Forms.TextBox]@{ UseSystemPasswordChar = $true } }
        default { [System.Windows.Forms.TextBox]@{ Text = $Default } }
    }
    $control.Anchor = 'Left,Right'
    $control.Name = $Key
    $caption = [System.Windows.Forms.Label]@{ Text = $(if ($Type -eq 'Check') { '' } else { $Label }); AutoSize = $true; Anchor = 'Left' }
    $Grid.Controls.Add($caption)
    $Grid.Controls.Add($control)
    $ui[$Key] = $control
}

$net = Add-Tab 'Network'
Add-Field $net HostName 'Host name (FQDN)'
Add-Field $net IPAddress 'IP address'
Add-Field $net Prefix 'Prefix length' -Default '24'
Add-Field $net Gateway 'Default gateway'
Add-Field $net DnsServers 'DNS servers (comma separated)'
Add-Field $net SearchDomain 'DNS search domain (optional)'
Add-Field $net NtpServers 'NTP servers' -Default 'pool.ntp.org'

$acc = Add-Tab 'Accounts'
Add-Field $acc RootPassword 'Root password' Password
Add-Field $acc RootPassword2 'Repeat root password' Password
Add-Field $acc RootSsh 'Allow root login over SSH' Check
Add-Field $acc SftpUser 'SFTP user' -Default 'backup'
Add-Field $acc SftpPassword 'SFTP user password' Password
Add-Field $acc SftpPassword2 'Repeat SFTP password' Password
Add-Field $acc WebPassword 'Web interface password (admin)' Password
Add-Field $acc WebPassword2 'Repeat web password' Password
Add-Field $acc OpsServer 'VCF Operations FQDN (optional)'

$sto = Add-Tab 'Storage and VM'
Add-Field $sto VmName 'VM name in vCenter'
Add-Field $sto Folders 'Backup folders (space separated)' -Default 'vcf/sddc-manager vcf/nsx vcf/vcenter'
Add-Field $sto DataDiskGB 'Backup disk size (GB)' -Default '500'
Add-Field $sto Cpu 'Number of vCPUs' -Default '2'
Add-Field $sto MemoryGB 'Memory (GB)' -Default '4'

$vc = Add-Tab 'vCenter'
Add-Field $vc VCenter 'vCenter server'
Add-Field $vc VCenterUser 'User name' -Default 'administrator@vsphere.local'
Add-Field $vc VCenterPassword 'Password' Password
Add-Field $vc SkipCert 'Accept invalid/self-signed certificate' Check
$connect = [System.Windows.Forms.Button]@{ Text = 'Connect'; AutoSize = $true }
$vc.Controls.Add([System.Windows.Forms.Label]@{ Text = '' }); $vc.Controls.Add($connect)
Add-Field $vc Cluster 'Cluster or host' List
Add-Field $vc Datastore 'Datastore' List
Add-Field $vc Network 'Network (port group)' List
Add-Field $vc VmFolder 'VM folder' List

$bar = [System.Windows.Forms.FlowLayoutPanel]@{ Dock = 'Top'; Height = 42; Padding = '6,6,6,6' }
$deploy = [System.Windows.Forms.Button]@{ Text = 'Deploy'; AutoSize = $true }
$cancel = [System.Windows.Forms.Button]@{ Text = 'Cancel'; AutoSize = $true; Enabled = $false }
$keep = [System.Windows.Forms.CheckBox]@{ Text = 'Keep the VM if the deployment fails'; AutoSize = $true; Margin = '12,6,3,3' }
$state = [System.Windows.Forms.Label]@{ AutoSize = $true; Margin = '12,8,3,3' }
$bar.Controls.AddRange(@($deploy, $cancel, $keep, $state))
$logBox = [System.Windows.Forms.TextBox]@{
    Multiline = $true; ReadOnly = $true; ScrollBars = 'Both'; WordWrap = $false; Dock = 'Fill'
    Font = [System.Drawing.Font]::new('Consolas', 9)
}
# Order determines docking: Fill first, then the upper layers from bottom to top.
$form.Controls.AddRange(@($logBox, $bar, $tabs))

# ------------------------------------------------------------- vCenter lists
function Show-Problem([string]$Message) {
    [void][System.Windows.Forms.MessageBox]::Show($form, $Message, $form.Text, 'OK', 'Warning')
}

# Fills a drop-down list and selects the remembered value.
function Set-List($Combo, [object[]]$Items, [string]$WantedKey) {
    $Combo.Items.Clear()
    foreach ($i in $Items) { [void]$Combo.Items.Add($i) }
    $wantedId = $script:stored["${WantedKey}Id"]
    $wantedName = $script:stored[$WantedKey]
    $match = @($Items | Where-Object { $_.Id -eq $wantedId })
    if (-not $match) { $match = @($Items | Where-Object { $_.Name -eq $wantedName }) }
    if ($match.Count -eq 1) { $Combo.SelectedItem = $match[0] }
}

# Updates the choices after picking a cluster or host.
function Update-HostLists {
    $target = $ui.Cluster.SelectedItem
    if (-not $target) { return }
    $isCluster = $target -is [VMware.VimAutomation.ViCore.Types.V1.Inventory.Cluster]
    $hosts = if ($isCluster) { @(Get-VMHost -Location $target -Server $script:vi) } else { @($target) }
    $vmHost = $hosts | Where-Object ConnectionState -EQ 'Connected' | Select-Object -First 1
    if (-not $vmHost) { Show-Problem 'No connected ESXi host found.'; return }
    Set-List $ui.Datastore @(Get-Datastore -VMHost $vmHost | Sort-Object Name) Datastore
    Set-List $ui.Network @(Get-VirtualPortGroup -VMHost $vmHost | Sort-Object Name -Unique) Network
}

# Disconnects from vCenter and empties the lists.
function Disconnect-Inventory {
    if ($script:vi) { Disconnect-VIServer -Server $script:vi -Confirm:$false -ErrorAction SilentlyContinue; $script:vi = $null }
    foreach ($key in 'Cluster', 'Datastore', 'Network', 'VmFolder') { $ui[$key].Items.Clear() }
}

$connect.Add_Click({
    if (-not $ui.VCenter.Text.Trim() -or -not $ui.VCenterUser.Text.Trim() -or -not $ui.VCenterPassword.Text) {
        Show-Problem 'Enter the server, user name and password.'; return
    }
    $form.UseWaitCursor = $true
    $state.Text = 'Connecting...'
    $form.Refresh()
    try {
        Disconnect-Inventory
        Import-Module VMware.VimAutomation.Core
        $action = if ($ui.SkipCert.Checked) { 'Ignore' } else { 'Fail' }
        Set-PowerCLIConfiguration -Scope Session -InvalidCertificateAction $action -Confirm:$false | Out-Null
        $secure = ConvertTo-SecureString $ui.VCenterPassword.Text -AsPlainText -Force
        $script:vi = Connect-VIServer -Server $ui.VCenter.Text.Trim() -Credential ([pscredential]::new($ui.VCenterUser.Text.Trim(), $secure))
        Set-List $ui.VmFolder @(Get-Folder -Server $script:vi -Type VM | Sort-Object Name) VmFolder
        Set-List $ui.Cluster @(
            @(Get-Cluster -Server $script:vi | Sort-Object Name)
            @(Get-VMHost -Server $script:vi | Where-Object { $_.Parent -isnot [VMware.VimAutomation.ViCore.Types.V1.Inventory.Cluster] } | Sort-Object Name)
        ) Cluster
        $state.Text = 'Connected. Choose cluster, datastore, network and folder.'
    }
    catch { $state.Text = ''; Show-Problem "Connecting failed: $($_.Exception.Message)" }
    finally { $form.UseWaitCursor = $false }
})
$ui.Cluster.Add_SelectedIndexChanged({
    try { Update-HostLists } catch { Show-Problem $_.Exception.Message }
})
# Different server or user: the old lists no longer apply.
foreach ($key in 'VCenter', 'VCenterUser') { $ui[$key].Add_TextChanged({ Disconnect-Inventory }) }

# ----------------------------------------------------------- input validation
function Get-InputProblems {
    $v = @{}
    foreach ($key in $ui.Keys) { if ($ui[$key] -is [System.Windows.Forms.TextBox]) { $v[$key] = $ui[$key].Text.Trim() } }
    $inRange = { param($text, $min, $max) $text -match '^\d{1,6}$' -and [int]$text -ge $min -and [int]$text -le $max }

    if ($v.HostName -notmatch '^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$') { 'Network: invalid host name.' }
    $ipOk = Test-IPv4 $v.IPAddress
    $gwOk = Test-IPv4 $v.Gateway
    $prefixOk = & $inRange $v.Prefix 8 30
    if (-not $ipOk) { 'Network: invalid IP address.' }
    if (-not $prefixOk) { 'Network: prefix length must be 8 to 30.' }
    if (-not $gwOk) { 'Network: invalid gateway.' }
    if ($ipOk -and $gwOk -and $prefixOk -and -not (Test-SameSubnet $v.IPAddress $v.Gateway ([int]$v.Prefix))) { 'Network: the gateway is not in the same subnet.' }
    $dns = @($v.DnsServers -split '[,\s]+' | Where-Object { $_ })
    if (-not $dns -or ($dns | Where-Object { -not (Test-IPv4 $_) })) { 'Network: invalid DNS server.' }
    if ($v.SearchDomain -and $v.SearchDomain -notmatch '^[A-Za-z0-9.-]+$') { 'Network: invalid search domain.' }
    if ($v.NtpServers -notmatch '^[A-Za-z0-9., -]+$') { 'Network: invalid NTP server.' }

    foreach ($account in @(@('RootPassword', 'root password'), @('SftpPassword', 'SFTP password'), @('WebPassword', 'web password'))) {
        $first = $ui[$account[0]].Text
        $classes = @('[a-z]', '[A-Z]', '\d', '[^A-Za-z0-9]' | Where-Object { $first -cmatch $_ }).Count
        if ($first.Length -lt 12 -or $classes -lt 3) { "Accounts: $($account[1]) needs at least 12 characters and 3 character types." }
        elseif ($first -cne $ui["$($account[0])2"].Text) { "Accounts: $($account[1]) and its repeat differ." }
    }
    if ($v.SftpUser -cnotmatch '^[a-z_][a-z0-9_-]{0,30}$' -or $v.SftpUser -eq 'root') { 'Accounts: invalid SFTP user.' }

    if ($v.OpsServer -and $v.OpsServer -notmatch '^[A-Za-z0-9.-]+$') { 'Accounts: invalid VCF Operations address.' }
    if (-not $v.VmName) { 'Storage and VM: VM name is missing.' }
    if ($v.Folders -notmatch '^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*( +[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*)*$') { 'Storage and VM: invalid folder names.' }
    if (-not (& $inRange $v.DataDiskGB 10 63488)) { 'Storage and VM: the backup disk must be 10 to 63488 GB.' }
    if (-not (& $inRange $v.Cpu 1 64)) { 'Storage and VM: vCPUs must be 1 to 64.' }
    if (-not (& $inRange $v.MemoryGB 2 256)) { 'Storage and VM: memory must be 2 to 256 GB.' }

    if (-not $script:vi) { 'vCenter: click Connect first.' }
    elseif (@('Cluster', 'Datastore', 'Network', 'VmFolder' | Where-Object { -not $ui[$_].SelectedItem })) {
        'vCenter: choose cluster, datastore, network and VM folder.'
    }
}

# Collects the entered values for the deploy script.
function Get-Preset {
    $p = @{}
    foreach ($key in 'HostName', 'IPAddress', 'Prefix', 'Gateway', 'DnsServers', 'SearchDomain', 'NtpServers', 'SftpUser',
        'Folders', 'DataDiskGB', 'Cpu', 'MemoryGB', 'VmName', 'VCenter', 'VCenterUser', 'OpsServer') { $p[$key] = $ui[$key].Text.Trim() }
    foreach ($key in 'RootSsh', 'SkipCert') { $p[$key] = if ($ui[$key].Checked) { 'y' } else { 'n' } }
    foreach ($key in 'Cluster', 'Datastore', 'Network', 'VmFolder') {
        $p[$key] = $ui[$key].SelectedItem.Name
        $p["${key}Id"] = $ui[$key].SelectedItem.Id
    }
    foreach ($key in 'RootPassword', 'SftpPassword', 'WebPassword', 'VCenterPassword') {
        $p[$key] = ConvertTo-SecureString $ui[$key].Text -AsPlainText -Force
    }
    return $p
}

# --------------------------------------------------------- background deployment
function Set-Busy([bool]$Busy) {
    $tabs.Enabled = -not $Busy
    $deploy.Enabled = -not $Busy
    $keep.Enabled = -not $Busy
    $cancel.Enabled = $Busy
}

# Shows new lines from the log file.
function Update-LogView {
    if (-not $script:job -or -not (Test-Path -LiteralPath $script:job.Log)) { return }
    try {
        $stream = [IO.FileStream]::new($script:job.Log, 'Open', 'Read', 'ReadWrite')
        try {
            [void]$stream.Seek($script:job.Position, 'Begin')
            $text = [IO.StreamReader]::new($stream).ReadToEnd()
            $script:job.Position = $stream.Length
        }
        finally { $stream.Dispose() }
        if ($text) { $logBox.AppendText(($text -replace "`r?`n", "`r`n")) }
    }
    catch [IO.IOException] { }   # try again on the next tick
}

# Starts the deployment in the background.
function Start-Deploy([hashtable]$Preset) {
    $log = Join-Path $PSScriptRoot ('logs\deploy-{0:yyyyMMdd-HHmmss}.log' -f (Get-Date))
    $ps = [powershell]::Create()
    [void]$ps.AddCommand($DeployScript).AddParameter('Preset', $Preset).AddParameter('LogPath', $log).AddParameter('KeepFailedVM', $keep.Checked)
    $logBox.Clear()
    $script:job = @{ Shell = $ps; Log = $log; Position = 0L; Cancelled = $false; Handle = $ps.BeginInvoke() }
    Set-Busy $true
    $state.Text = 'Deploying...'
    $timer.Start()
}

$timer = [System.Windows.Forms.Timer]@{ Interval = 500 }
$timer.Add_Tick({
    Update-LogView
    if (-not $script:job -or -not $script:job.Handle.IsCompleted) { return }
    $timer.Stop()
    $failure = $null
    try { [void]$script:job.Shell.EndInvoke($script:job.Handle) }
    catch { $failure = $_.Exception.GetBaseException().Message }
    Update-LogView
    $cancelled = $script:job.Cancelled
    $log = $script:job.Log
    $script:job.Shell.Dispose()
    $script:job = $null
    Set-Busy $false
    if ($cancelled) { $state.Text = 'Cancelled. Check in the log whether the VM was cleaned up.' }
    elseif ($failure) { $state.Text = 'Deployment failed.'; Show-Problem "Deployment failed: $failure`n`nLog: $log" }
    else { $state.Text = 'Appliance ready. See the log for paths and fingerprints.' }
})

$deploy.Add_Click({
    $problems = @(Get-InputProblems)
    if ($problems) { Show-Problem ($problems -join "`n"); return }
    $question = "Deploy VM '{0}' ({1}/{2}) on {3}, datastore {4}, network {5}?" -f $ui.VmName.Text.Trim(),
        $ui.IPAddress.Text.Trim(), $ui.Prefix.Text.Trim(), $ui.Cluster.SelectedItem.Name,
        $ui.Datastore.SelectedItem.Name, $ui.Network.SelectedItem.Name
    if ([System.Windows.Forms.MessageBox]::Show($form, $question, $form.Text, 'YesNo', 'Question') -ne 'Yes') { return }
    Start-Deploy (Get-Preset)
})

# Cancels the deployment and cleans up.
function Stop-Deploy {
    $script:job.Cancelled = $true
    $cancel.Enabled = $false
    $state.Text = 'Cancelling and cleaning up...'
    [void]$script:job.Shell.BeginStop($null, $null)
}
$cancel.Add_Click({
    $question = if ($keep.Checked) { 'Abort the deployment? The VM is kept.' } else { 'Abort the deployment? A VM that was already created is permanently deleted.' }
    if ([System.Windows.Forms.MessageBox]::Show($form, $question, $form.Text, 'YesNo', 'Warning') -eq 'Yes' -and $script:job) { Stop-Deploy }
})

$form.Add_FormClosing({
    param($source, $e)
    if ($script:job) { $e.Cancel = $true; Show-Problem 'A deployment is running. Wait until it finishes or click Cancel.'; return }
    Disconnect-Inventory
})

# --------------------------------------------------------------- settings
$script:stored = @{}
# Fills the form with saved settings.
function Import-Settings([hashtable]$Settings) {
    $script:stored = $Settings
    foreach ($key in @($Settings.Keys)) {
        if (-not $ui.ContainsKey($key)) { continue }
        if ($ui[$key] -is [System.Windows.Forms.CheckBox]) { $ui[$key].Checked = $Settings[$key] -in 'y', 'j' }
        elseif ($ui[$key] -is [System.Windows.Forms.TextBox]) { $ui[$key].Text = [string]$Settings[$key] }
    }
}

$form.Add_Shown({
    if (-not (Test-Path -LiteralPath $SettingsPath)) { return }
    try {
        $settings = Get-Content -Raw -LiteralPath $SettingsPath | ConvertFrom-Json -AsHashtable
        $answer = [System.Windows.Forms.MessageBox]::Show($form,
            "Saved settings found for '$($settings['HostName'])' on $($settings['VCenter']). Load them?",
            $form.Text, 'YesNo', 'Question')
        if ($answer -eq 'Yes') { Import-Settings $settings }
    }
    catch { Show-Problem "settings.json cannot be read: $($_.Exception.Message)" }
})

if ($NoShow) { return }
if (-not (Get-Module -ListAvailable VMware.VimAutomation.Core)) {
    Show-Problem 'VMware PowerCLI is missing. Install it with: Install-Module VCF.PowerCLI -Scope CurrentUser'
    return
}
[void]$form.ShowDialog()
$form.Dispose()
