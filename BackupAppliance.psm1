Set-StrictMode -Version Latest

function Get-Sha512Crypt {
    <# SHA-512 crypt ($6$) as /etc/shadow expects it, 5000 rounds. #>
    param(
        [Parameter(Mandatory)][string]$Password,
        [string]$Salt
    )
    $abc = './0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
    if (-not $Salt) {
        $Salt = -join (1..16 | ForEach-Object { $abc[[System.Security.Cryptography.RandomNumberGenerator]::GetInt32($abc.Length)] })
    }
    $key = [Text.Encoding]::UTF8.GetBytes($Password)
    $slt = [Text.Encoding]::UTF8.GetBytes($Salt)
    $sha = [System.Security.Cryptography.SHA512]::Create()

    # Concatenates byte arrays.
    function Join-Bytes([object[]]$Parts) {
        $ms = [IO.MemoryStream]::new()
        foreach ($p in $Parts) { $ms.Write([byte[]]$p, 0, ([byte[]]$p).Length) }
        , $ms.ToArray()
    }
    # Repeats bytes up to the requested length (needed for the password hash).
    function Expand-Bytes([byte[]]$Source, [int]$Length) {
        $out = [byte[]]::new($Length)
        for ($i = 0; $i -lt $Length; $i++) { $out[$i] = $Source[$i % $Source.Length] }
        , $out
    }

    $b = $sha.ComputeHash((Join-Bytes @($key, $slt, $key)))
    $parts = [Collections.Generic.List[object]]::new()
    $parts.Add($key); $parts.Add($slt); $parts.Add((Expand-Bytes $b $key.Length))
    for ($n = $key.Length; $n -gt 0; $n = $n -shr 1) {
        if ($n -band 1) { $parts.Add($b) } else { $parts.Add($key) }
    }
    $a = $sha.ComputeHash((Join-Bytes $parts.ToArray()))

    $dp = $sha.ComputeHash((Join-Bytes @(for ($i = 0; $i -lt $key.Length; $i++) { , $key })))
    $p = Expand-Bytes $dp $key.Length
    $ds = $sha.ComputeHash((Join-Bytes @(for ($i = 0; $i -lt (16 + $a[0]); $i++) { , $slt })))
    $s = Expand-Bytes $ds $slt.Length

    $c = $a
    for ($r = 0; $r -lt 5000; $r++) {
        $ms = [IO.MemoryStream]::new()
        if ($r % 2) { $ms.Write($p, 0, $p.Length) } else { $ms.Write($c, 0, $c.Length) }
        if ($r % 3) { $ms.Write($s, 0, $s.Length) }
        if ($r % 7) { $ms.Write($p, 0, $p.Length) }
        if ($r % 2) { $ms.Write($c, 0, $c.Length) } else { $ms.Write($p, 0, $p.Length) }
        $c = $sha.ComputeHash($ms.ToArray())
    }

    $sb = [Text.StringBuilder]::new()
    $emit = {
        param([int]$w, [int]$count)
        for ($k = 0; $k -lt $count; $k++) { [void]$sb.Append($abc[$w -band 63]); $w = $w -shr 6 }
    }
    for ($i = 0; $i -lt 21; $i++) {
        $idx = @($i, ($i + 21), ($i + 42))
        $rot = $i % 3
        $w = ([int]$c[$idx[$rot]] -shl 16) -bor ([int]$c[$idx[($rot + 1) % 3]] -shl 8) -bor [int]$c[$idx[($rot + 2) % 3]]
        & $emit $w 4
    }
    & $emit ([int]$c[63]) 2
    return "`$6`$$Salt`$$($sb.ToString())"
}

function Get-WebPasswordHash {
    <# PBKDF2-SHA256 in the format that backupweb.py verifies. #>
    param([Parameter(Mandatory)][string]$Password)
    $salt = [System.Security.Cryptography.RandomNumberGenerator]::GetBytes(16)
    $hash = [System.Security.Cryptography.Rfc2898DeriveBytes]::Pbkdf2(
        $Password, $salt, 210000, [System.Security.Cryptography.HashAlgorithmName]::SHA256, 32)
    return 'pbkdf2$210000${0}${1}' -f [Convert]::ToBase64String($salt), [Convert]::ToBase64String($hash)
}

function New-WebPackage {
    <# Creates a tar.gz with the web interface and config.json; returns the path. #>
    param(
        [Parameter(Mandatory)][hashtable]$Config,
        [Parameter(Mandatory)][string]$WebPath,
        [Parameter(Mandatory)][string]$Destination
    )
    $stage = Join-Path ([IO.Path]::GetTempPath()) "backupweb-$([guid]::NewGuid())"
    New-Item -ItemType Directory -Path $stage | Out-Null
    try {
        foreach ($file in Get-ChildItem -LiteralPath $WebPath -File) {
            if ($file.Extension -eq '.png') {   # binary: copy unchanged
                Copy-Item -LiteralPath $file.FullName -Destination $stage
                continue
            }
            $text = [IO.File]::ReadAllText($file.FullName).Replace("`r`n", "`n")
            [IO.File]::WriteAllText((Join-Path $stage $file.Name), $text)
        }
        $json = [ordered]@{
            sftpUser       = $Config.SftpUser
            hostName       = $Config.HostName
            ipAddress      = $Config.IPAddress
            folders        = @($Config.Folders -split ' ' | Where-Object { $_ })
            passwordHash   = $Config.WebHash
            frameAncestors = @(@($Config['VCenter'], $Config['OpsServer']) | Where-Object { $_ -match '^[A-Za-z0-9.-]+$' } | ForEach-Object { "https://$($_.ToLowerInvariant())" })
        } | ConvertTo-Json
        [IO.File]::WriteAllText((Join-Path $stage 'config.json'), $json)
        tar.exe -czf $Destination -C $stage .
        if ($LASTEXITCODE -ne 0) { throw 'Packing the web interface failed.' }
        return $Destination
    }
    finally { Remove-Item -LiteralPath $stage -Recurse -Force }
}

# Is this a valid IPv4 address?
function Test-IPv4 {
    param([string]$Address)
    return $Address -match '^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)$'
}

# Are two addresses in the same subnet?
function Test-SameSubnet {
    param([string]$Address1, [string]$Address2, [int]$Prefix)
    $toInt = {
        param($a)
        $bytes = [Net.IPAddress]::Parse($a).GetAddressBytes()
        [Array]::Reverse($bytes)
        [BitConverter]::ToUInt32($bytes, 0)
    }
    $mask = [uint32](([uint64]0xFFFFFFFFL -shl (32 - $Prefix)) -band 0xFFFFFFFFL)
    return ((& $toInt $Address1) -band $mask) -eq ((& $toInt $Address2) -band $mask)
}

function New-GuestInfo {
    <# Builds the cloud-init guestinfo values (VMware datasource) for the appliance. #>
    param(
        [Parameter(Mandatory)][hashtable]$Config,
        [Parameter(Mandatory)][string]$SetupScriptPath
    )

    # Everything that ends up in the shell script is checked again here.
    $rules = @{
        HostName   = '^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$'
        SftpUser   = '^[a-z_][a-z0-9_-]{0,30}$'
        Folders    = '^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*( [A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*)*$'
        NtpServers = '^[A-Za-z0-9. -]*$'
        RootHash   = '^\$6\$[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{86}$'
        SftpHash   = '^\$6\$[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{86}$'
        RootSsh    = '^(yes|no)$'
        IPAddress  = '^\d{1,3}(\.\d{1,3}){3}$'
        Gateway    = '^\d{1,3}(\.\d{1,3}){3}$'
    }
    foreach ($name in $rules.Keys) {
        if ([string]$Config[$name] -cnotmatch $rules[$name]) { throw "Invalid value for $name." }
    }
    if ($Config.SftpUser -eq 'root') { throw 'The SFTP user may not be root.' }

    $script = Get-Content -Raw -LiteralPath $SetupScriptPath
    foreach ($name in $rules.Keys) {
        $script = $script.Replace("__$($name.ToUpperInvariant())__", [string]$Config[$name])
    }
    $script = $script.Replace('__HOSTNAME_VALUE__', $Config.HostName).Replace("`r`n", "`n")

    $b64 = { param($t) [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t)) }

    $dns = ($Config.DnsServers | ForEach-Object { "`"$_`"" }) -join ', '
    $search = if ($Config.SearchDomain) { "`"$($Config.SearchDomain)`"" } else { '' }

    $metadata = @"
instance-id: "$($Config.HostName)-$([guid]::NewGuid())"
local-hostname: "$($Config.HostName)"
network:
  version: 2
  ethernets:
    eth0:
      dhcp4: false
      dhcp6: false
      addresses: ["$($Config.IPAddress)/$($Config.Prefix)"]
      gateway4: "$($Config.Gateway)"
      nameservers:
        addresses: [$dns]
        search: [$search]
"@.Replace("`r`n", "`n")

    $userdata = @"
#cloud-config
hostname: "$($Config.HostName)"
write_files:
  - path: /root/appliance-setup.sh
    permissions: "0700"
    encoding: b64
    content: $(& $b64 $script)
runcmd:
  - [ /bin/bash, /root/appliance-setup.sh ]
"@.Replace("`r`n", "`n")

    return @{
        'guestinfo.metadata'          = (& $b64 $metadata)
        'guestinfo.metadata.encoding' = 'base64'
        'guestinfo.userdata'          = (& $b64 $userdata)
        'guestinfo.userdata.encoding' = 'base64'
    }
}

Export-ModuleMember -Function Get-Sha512Crypt, Get-WebPasswordHash, New-WebPackage, Test-IPv4, Test-SameSubnet, New-GuestInfo
