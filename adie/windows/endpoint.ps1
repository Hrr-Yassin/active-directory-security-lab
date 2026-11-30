#Requires -Version 5.1
param()
$ErrorActionPreference = 'Stop'

function Measure-Section {
    param([scriptblock]$Query)
    try {
        [ordered]@{ status = 'OBSERVED'; values = (& $Query) }
    } catch {
        $status = if ($_.CategoryInfo.Category -in 'PermissionDenied', 'SecurityError') { 'ACCESS_DENIED' } else { 'UNAVAILABLE' }
        [ordered]@{ status = $status; note = 'Native command did not return usable data.'; values = @{} }
    }
}

$hostFacts = [ordered]@{
    platform = (Measure-Section {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem
        $pc = Get-CimInstance -ClassName Win32_ComputerSystem
        $release = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $security = Get-WinEvent -ListLog Security -ErrorAction SilentlyContinue
        @{
            name = $env:COMPUTERNAME; edition = $release.EditionID; caption = $os.Caption
            build = $os.BuildNumber; version = $os.Version; domain = $pc.Domain
            domain_joined = [bool]$pc.PartOfDomain; domain_role = [int]$pc.DomainRole
            security_log_enabled = if ($security) { [bool]$security.IsEnabled } else { $null }
        }
    })
    network = (Measure-Section {
        @{ rows = @(Get-NetIPConfiguration | Where-Object IPv4Address | ForEach-Object {
            @{
                interface = $_.InterfaceAlias
                ipv4 = @($_.IPv4Address | ForEach-Object IPAddress)
                gateway = @($_.IPv4DefaultGateway | ForEach-Object NextHop)
                dns = @($_.DNSServer | ForEach-Object ServerAddresses)
            }
        }) }
    })
    services = (Measure-Section {
        $names = 'NTDS','DNS','Kdc','Netlogon','W32Time','WinRM','LanmanServer','WinDefend','Sysmon','Sysmon64','WazuhSvc'
        @{
            rows = @(Get-Service | Where-Object Name -in $names | ForEach-Object {
                @{ name = $_.Name; status = [string]$_.Status }
            })
        }
    })
    firewall = (Measure-Section {
        $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore)
        @{
            enabled_profiles = @($profiles | Where-Object { [string]$_.Enabled -eq 'True' }).Count
            explicit_inbound_block_profiles = @($profiles | Where-Object { [string]$_.DefaultInboundAction -eq 'Block' }).Count
            rows = @($profiles | ForEach-Object {
                @{ name = $_.Name; enabled = [string]$_.Enabled; inbound = [string]$_.DefaultInboundAction; outbound = [string]$_.DefaultOutboundAction }
            })
        }
    })
    defender = (Measure-Section {
        $status = Get-MpComputerStatus
        @{
            antivirus = $status.AntivirusEnabled; real_time = $status.RealTimeProtectionEnabled
            behavior_monitor = $status.BehaviorMonitorEnabled; ioav = $status.IoavProtectionEnabled
            signature_age = $status.AntivirusSignatureAge
        }
    })
    smb = (Measure-Section {
        $smbServer = Get-SmbServerConfiguration
        $smbClient = Get-SmbClientConfiguration
        @{
            server_signing_required = $smbServer.RequireSecuritySignature
            client_signing_required = $smbClient.RequireSecuritySignature
            smb1_server = $smbServer.EnableSMB1Protocol
            encrypted_server = $smbServer.EncryptData
            insecure_guest = $smbClient.EnableInsecureGuestLogons
        }
    })
    lsa = (Measure-Section {
        $lsa = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
        $ntlm = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' -ErrorAction SilentlyContinue
        $ldap = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\LDAP' -ErrorAction SilentlyContinue
        $ntds = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -ErrorAction SilentlyContinue
        $audit = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
        $rdp = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
        @{
            ldap_client_signing = $ldap.LdapClientIntegrity; ldap_server_signing = $ntds.LDAPServerIntegrity
            ldap_channel_binding = $ntds.LdapEnforceChannelBinding; ntlm_level = $lsa.LmCompatibilityLevel
            ntlm_incoming_audit = $ntlm.AuditReceivingNTLMTraffic; ntlm_domain_audit = $ntlm.AuditNTLMInDomain
            advanced_audit_overrides = $audit.SCENoApplyLegacyAuditPolicy
            rdp_denied = $rdp.fDenyTSConnections
            rdp_listener_count = @(Get-NetTCPConnection -LocalPort 3389 -State Listen -ErrorAction SilentlyContinue).Count
        }
    })
    audit = (Measure-Section {
        # The native /get CSV can omit numeric masks. A temporary backup includes them.
        $path = Join-Path ([IO.Path]::GetTempPath()) ('adie-audit-' + [guid]::NewGuid() + '.csv')
        $settings = @{}
        try {
            $null = & auditpol.exe /backup ("/file:" + $path)
            if ($LASTEXITCODE -ne 0) { throw 'Audit policy query failed' }
            $rows = @(Import-Csv -LiteralPath $path -Header machine,target,name,id,include,exclude,mask | Select-Object -Skip 1)
            foreach ($group in @($rows | Where-Object { $_.id -match '^\{[0-9a-f-]{36}\}$' } | Group-Object id)) {
                $row = $group.Group[0]
                if ($row.mask -match '^[0-3]$') {
                    $settings[$row.id.Trim('{}').ToLowerInvariant()] = [int]$row.mask
                }
            }
        } finally {
            [IO.File]::Delete($path)
        }
        if ($settings.Count -eq 0) { throw 'Audit policy data could not be parsed' }
        $settings
    })
    policy_result = (Measure-Section {
        $session = New-CimSession -ComputerName localhost -SessionOption (New-CimSessionOption -Protocol Dcom) -ErrorAction SilentlyContinue
        try {
            $p = if ($session) {
                @(Get-CimInstance -CimSession $session -Namespace root/rsop/computer -ClassName RSOP_GPO)
            } else {
                @(Get-CimInstance -Namespace root/rsop/computer -ClassName RSOP_GPO)
            }
            @{ rows = @($p | ForEach-Object { @{ name = $_.Name; enabled = $_.Enabled; filter_allowed = $_.FilterAllowed } }) }
        } finally {
            if ($session) { Remove-CimSession $session }
        }
    })
    laps_effective = (Measure-Section {
        $policy = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS'
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-LAPS/Operational'; Id = 10018; StartTime = (Get-Date).AddDays(-30) } -MaxEvents 1 -ErrorAction SilentlyContinue)
        @{
            backup_directory = $policy.BackupDirectory; encrypt_password = $policy.ADPasswordEncryptionEnabled
            password_length = $policy.PasswordLength
            successful_ad_backup_event = if ($events.Count) { $true } else { $null }
        }
    })
    sysmon = (Measure-Section {
        $channel = Get-WinEvent -ListLog 'Microsoft-Windows-Sysmon/Operational'
        $driver = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters' -ErrorAction SilentlyContinue
        $changed = @(Get-WinEvent -FilterHashtable @{ LogName = $channel.LogName; Id = 16 } -MaxEvents 1 -ErrorAction SilentlyContinue)
        @{
            event_channel_enabled = [bool]$channel.IsEnabled
            event_records = $channel.RecordCount
            configuration_present = if ($driver) { $null -ne $driver.Rules } else { $null }
            last_configuration_event = if ($changed.Count) { $changed[0].TimeCreated.ToUniversalTime().ToString('o') } else { $null }
        }
    })
}
[ordered]@{ source = $env:COMPUTERNAME; captured_at = [DateTime]::UtcNow.ToString('o'); sections = $hostFacts } |
    ConvertTo-Json -Depth 9 -Compress
