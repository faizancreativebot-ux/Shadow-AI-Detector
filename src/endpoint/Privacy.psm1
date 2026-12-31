Import-Module (Join-Path $PSScriptRoot 'Intelligence.psm1') -Force
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$script:Catalog = @{
    'claude.exe'='Claude'; 'chatgpt.exe'='ChatGPT'; 'cursor.exe'='Cursor'
    'windsurf.exe'='Windsurf'; 'copilot.exe'='Copilot'; 'ollama.exe'='Ollama'
    'ollama app.exe'='Ollama'; 'lm studio.exe'='LM Studio'; 'jan.exe'='Jan'
    'perplexity.exe'='Perplexity'; 'grok.exe'='Grok'; 'codex.exe'='Codex'
}
function Get-AiFamily {
    param([string]$Name,[string[]]$ExtraNames=@())
    if ($script:Catalog.ContainsKey($Name)) { return $script:Catalog[$Name] }
    if ($ExtraNames -contains $Name) { return 'User selected application' }
    return $null
}
function Get-InstalledFamily {
    param([string]$Name)
    foreach($family in @('Claude','ChatGPT','Cursor','Windsurf','Microsoft Copilot','Ollama','LM Studio','Jan','Perplexity','Codex')) {
        if ($Name -ieq $family -or $Name -imatch ('^'+[regex]::Escape($family)+' [0-9][0-9.]*$')) { return $family }
    }
}
function Convert-EventNumber {
    param([string]$Value)
    try {
        if ($Value -match '^0x[0-9a-fA-F]{1,8}$') { return [Convert]::ToUInt32($Value.Substring(2),16) }
        if ($Value -match '^[0-9]{1,10}$') { return [uint32]$Value }
    } catch {}
    return $null
}
function Get-ObjectCategory {
    param([string]$Path,[hashtable]$Folders)
    $candidates=@(foreach($name in $Folders.Keys){foreach($root in @($Folders[$name])){if($root){[pscustomobject]@{name=$name;root=[string]$root}}}})
    foreach($entry in @($candidates|Sort-Object @{Expression={$_.root.Length};Descending=$true},name)){
        $root=$entry.root
        if($Path.Equals($root,[StringComparison]::OrdinalIgnoreCase) -or $Path.StartsWith($root.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){return $entry.name}
    }
    return $null
}
function Test-ObservedImage {
    param([string]$Image,[hashtable]$Process)
    if($Image -ieq [string]$Process['path']){return $true}
    return ($Image -in @($Process['pathAliases']))
}
function Get-RegistryCategory {
    param([string]$Path)
    # Categories only. Never export registry names, values or machine IDs.
    if ($Path -match '(?i)\\(?:Cryptography|HardwareConfig|Hardware)\\|\\HARDWARE(?:\\|$)') { return 'device-identity' }
    if ($Path -match '(?i)\\(?:BitLocker|SecureBoot|Windows Defender|Security Center|SecurityHealth|TPM)(?:\\|$)') { return 'security-configuration' }
    if ($Path -match '(?i)\\(?:Tcpip|WinHttp|Internet Settings|NetworkList)(?:\\|$)') { return 'network-configuration' }
    return $null
}
function Get-AddressCategory {
    param([string]$Address)
    $ip=$null
    if (-not [System.Net.IPAddress]::TryParse($Address,[ref]$ip)) { return 'unknown' }
    if ($ip.IsIPv4MappedToIPv6) { $ip=$ip.MapToIPv4() }
    if ([System.Net.IPAddress]::IsLoopback($ip)) { return 'loopback' }
    $bytes=$ip.GetAddressBytes()
    if ($bytes.Length -eq 4) {
        if ($bytes[0] -eq 0 -or $bytes[0] -ge 224) { return 'special' }
        if ($bytes[0] -eq 10 -or ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31) -or ($bytes[0] -eq 192 -and $bytes[1] -eq 168) -or ($bytes[0] -eq 169 -and $bytes[1] -eq 254) -or ($bytes[0] -eq 100 -and $bytes[1] -ge 64 -and $bytes[1] -le 127)) { return 'local-or-private' }
    } else {
        if ($ip.Equals([System.Net.IPAddress]::IPv6Any) -or $ip.IsIPv6Multicast) { return 'special' }
        if ($ip.IsIPv6LinkLocal -or $ip.IsIPv6SiteLocal -or (($bytes[0] -band 254) -eq 252)) { return 'local-or-private' }
    }
    return 'non-private-address'
}
function Get-DnsCategory {
    param([string]$Name)
    $n=$Name.TrimEnd('.').ToLowerInvariant()
    foreach($domain in @('openai.com','chatgpt.com','anthropic.com','claude.ai','cursor.com','windsurf.com','perplexity.ai','ollama.com','lmstudio.ai','copilot.microsoft.com','generativelanguage.googleapis.com')) {
        if ($n -eq $domain -or $n.EndsWith('.'+$domain,[StringComparison]::Ordinal)) { return 'known-ai-domain' }
    }
    return 'other-domain'
}
function Convert-PrivacyEvent {
    param([string]$Source,[int]$EventId,[datetime]$Time,[hashtable]$Data,[hashtable]$Processes,[hashtable]$Folders,[string]$OwnerSid,[string]$ObservationKey='')
    $pidField=if($Source -eq 'WMI'){'ClientProcessId'}else{'ProcessId'}
    $number=Convert-EventNumber ([string]$Data[$pidField])
    if ($null -eq $number -or -not $Processes.ContainsKey([string]$number)) { return }
    $proc=$Processes[[string]$number]
    if ($Time.ToUniversalTime() -lt $proc.started) { return }
    $category=$null; $signal=$null; $attribution='pid-image-start'
    if ($Source -eq 'Security' -and $EventId -eq 4663) {
        if ([string]$Data.SubjectUserSid -ne $OwnerSid -or -not (Test-ObservedImage ([string]$Data['ProcessName']) $proc)) { return }
        $mask=Convert-EventNumber ([string]$Data.AccessMask)
        if ($null -eq $mask) { return }
        if ([string]$Data.ObjectType -eq 'File' -and ($mask -band 1)) {
            $category=Get-ObjectCategory ([string]$Data.ObjectName) $Folders
            if ($category) { $signal='audited-file-read-or-list' }
        } elseif ([string]$Data.ObjectType -eq 'Key' -and ($mask -band 1)) {
            $category=Get-RegistryCategory ([string]$Data.ObjectName)
            if ($category) { $signal='audited-registry-query' }
        }
    } elseif ($Source -eq 'Security-WFP' -and $EventId -eq 5156) {
        # WFP records permitted connections, not successful delivery.
        if(-not (Test-ObservedImage ([string]$Data['Application']) $proc)){return}
        if([string]$Data['Direction'] -eq '%%14593'){
            $signal='outbound-connection-permitted'
            $category=Get-AddressCategory ([string]$Data['DestAddress'])
        }
    } elseif ($Source -eq 'Sysmon') {
        if (-not (Test-ObservedImage ([string]$Data['Image']) $proc)) { return }
        switch($EventId) {
            3 { if ([string]$Data.Initiated -ieq 'true') { $signal='outbound-connection-observed';$category=Get-AddressCategory ([string]$Data.DestinationIp) } }
            7 { $signal='module-load-observed';$category=if([string]$Data.Signed -ieq 'true'){'reported-signed'}elseif([string]$Data.Signed -ieq 'false'){'reported-unsigned'}else{'signature-unknown'} }
            12 { $category=Get-RegistryCategory ([string]$Data.TargetObject);if($category){$signal='registry-change-observed'} }
            13 { $category=Get-RegistryCategory ([string]$Data.TargetObject);if($category){$signal='registry-change-observed'} }
            14 { $category=Get-RegistryCategory ([string]$Data.TargetObject);if($category){$signal='registry-change-observed'} }
            22 { $signal='dns-query-observed';$category=Get-DnsCategory ([string]$Data['QueryName']) }
        }
    } elseif ($Source -eq 'WMI' -and $EventId -eq 5858) {
        # This channel is diagnostic, not a successful-query audit. PID-only
        # correlation is intentionally weak and never used in exposure alerts.
        $operation=[string]$Data.Operation
        if ($operation -match '(?i)\bWin32_(BIOS|BaseBoard|ComputerSystemProduct|Processor|DiskDrive|PhysicalMemory)\b') { $category='hardware-query-diagnostic' }
        elseif ($operation -match '(?i)\b(?:Win32_OperatingSystem|Win32_ComputerSystem|Win32_NetworkAdapterConfiguration|Win32_Tpm|Win32_EncryptableVolume|AntiVirusProduct)\b') { $category='system-query-diagnostic' }
        if($category){$signal='wmi-error-diagnostic';$attribution='pid-time-only'}
    }
    if ($signal) {
        $destinationHint='not-applicable';$destinationToken=$null;$remotePort=$null
        if($Source -eq 'Sysmon' -and $EventId -eq 22){$destinationHint=Get-DestinationHint ([string]$Data.QueryName)}
        if($Source -eq 'Sysmon' -and $EventId -eq 3){
            $destinationHint=Get-DestinationHint ([string]$Data['DestinationHostname'])
            $port=Convert-EventNumber ([string]$Data['DestinationPort'])
            if($null -ne $port -and $port -le 65535){$remotePort=$port}
            $ip=$null
            if($ObservationKey -and [Net.IPAddress]::TryParse([string]$Data['DestinationIp'],[ref]$ip)){
                $destinationToken=Get-ObservationToken $ObservationKey ('destination|'+$ip.ToString())
            }
        }
        return [pscustomobject]@{app=$proc.app;processId=$number;instance=$proc.instance;time=$Time.ToUniversalTime().ToString('o');source=$Source;eventId=$EventId;signal=$signal;category=$category;attribution=$attribution;destinationHint=$destinationHint;destinationToken=$destinationToken;remotePort=$remotePort}
    }
}
function Get-PrivacyAlerts {
    param([object[]]$Events)
    $output=@()
    foreach($group in @($Events | Group-Object instance)) {
        $lastRead=$null;$found=$false
        foreach($e in @($group.Group | Sort-Object time)) {
            if($e.attribution -ne 'pid-image-start'){continue}
            if($e.signal -eq 'audited-file-read-or-list' -or $e.signal -eq 'audited-registry-query'){ $lastRead=$e;continue }
            if(-not $found -and $lastRead -and $e.signal -eq 'outbound-connection-observed' -and $e.category -eq 'non-private-address') {
                $elapsed=([datetime]$e.time - [datetime]$lastRead.time).TotalSeconds
                if($elapsed -ge 0 -and $elapsed -le 120){
                    $output+= [pscustomobject]@{app=$e.app;processId=$e.processId;category=$lastRead.category;signal='access-followed-by-connection';confidence='correlation-only';time=$e.time;message='Audited access followed by a connection; data transmission is not confirmed.'}
                    $found=$true
                }
            }
        }
    }
    return $output
}
Export-ModuleMember -Function Get-AiFamily,Get-InstalledFamily,Convert-EventNumber,Get-ObjectCategory,Get-RegistryCategory,Get-AddressCategory,Get-DnsCategory,Convert-PrivacyEvent,Get-PrivacyAlerts
