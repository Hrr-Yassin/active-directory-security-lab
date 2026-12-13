#Requires -Version 5.1
param([Parameter(Mandatory)][string]$OptionsJson)
$ErrorActionPreference = 'Stop'
$options = ConvertFrom-Json -InputObject $OptionsJson
Import-Module ActiveDirectory
$root = [ADSI]'LDAP://localhost/RootDSE'
$base = [string]$root.Properties['defaultNamingContext'][0]
$dc = [string]$root.Properties['dnsHostName'][0]
$expectedBase = ($options.expected_domain.Split('.') | ForEach-Object { 'DC=' + $_ }) -join ','
if ($base -ne $expectedBase) { throw 'Wrong approved domain' }
if ($null -eq $options.inventory -or $options.inventory) {
    $context = [DirectoryServices.ActiveDirectory.DirectoryContext]::new('DirectoryServer', $dc)
    $domain = [DirectoryServices.ActiveDirectory.Domain]::GetDomain($context)
    $forest = $domain.Forest
}

function Count-DirectoryFilter {
    param([string]$Filter)
    $searcher = [DirectoryServices.DirectorySearcher]::new([ADSI]('LDAP://localhost/' + $base))
    try {
        $searcher.Filter = $Filter
        $searcher.PageSize = 500
        $null = $searcher.PropertiesToLoad.Add('objectGUID')
        $result = $searcher.FindAll()
        try { $result.Count } finally { $result.Dispose() }
    } finally { $searcher.Dispose() }
}

$measured = [ordered]@{}
if ($null -eq $options.inventory -or $options.inventory) {
    $policy = [ADSI]('LDAP://localhost/' + $base)
    $shares = @(Get-SmbShare | Where-Object Special -eq $false)
    $domainControllers = @($domain.DomainControllers | ForEach-Object Name)
    $forestDomains = @($forest.Domains | ForEach-Object Name)
    $measured = [ordered]@{
        domain = $domain.Name; forest = $forest.Name; controller = $dc
        domain_controllers = $domainControllers.Count; forest_domains = $forestDomains.Count
        ou = (Count-DirectoryFilter '(objectCategory=organizationalUnit)')
        user = (Count-DirectoryFilter '(&(objectCategory=person)(objectClass=user))')
        computer = (Count-DirectoryFilter '(objectCategory=computer)')
        group = (Count-DirectoryFilter '(objectCategory=group)')
        gpo = (Count-DirectoryFilter '(objectCategory=groupPolicyContainer)')
        site = @($forest.Sites).Count
        dns = @(Get-DnsServerZone -ComputerName $env:COMPUTERNAME).Count
        quota = [int]$policy.Properties['ms-DS-MachineAccountQuota'][0]
        password_minimum = [int]$policy.Properties['minPwdLength'][0]
        share_count = @($shares | Where-Object Name -in $options.resource_shares).Count
        acl_count = $policy.ObjectSecurity.Access.Count
        sysmon_running = @(Get-Service -Name Sysmon,Sysmon64 -ErrorAction SilentlyContinue | Where-Object Status -eq Running).Count -gt 0
        wazuh_running = (Get-Service -Name WazuhSvc -ErrorAction SilentlyContinue).Status -eq 'Running'
    }
}

$checks = foreach ($item in @($options.targets)) {
    $target = [string]$item.dn
    if (-not $target.EndsWith(',' + $base, [StringComparison]::OrdinalIgnoreCase)) { throw 'Target outside approved domain' }
    $find = [DirectoryServices.DirectorySearcher]::new([ADSI]('LDAP://localhost/' + $target))
    try {
        $find.SearchScope = 'Base'
        foreach ($attribute in 'objectGUID','objectClass','description','member','userAccountControl','groupType') {
            $null = $find.PropertiesToLoad.Add($attribute)
        }
        try {
            $entry = $find.FindOne()
        } catch [Runtime.InteropServices.COMException] {
            if ($_.Exception.ErrorCode -ne -2147016656) { throw }
            $entry = $null
        }
        if ($entry) {
            $id = [guid]::new([byte[]]$entry.Properties['objectguid'][0])
            @{
                dn = $target; exists = $true; guid = $id.ToString()
                kind = [string]($entry.Properties['objectclass'] | Select-Object -Last 1)
                description = $entry.Properties['description'][0]
                members = @($entry.Properties['member']); uac = $entry.Properties['useraccountcontrol'][0]
                group_type = $entry.Properties['grouptype'][0]
            }
        } else {
            @{ dn = $target; exists = $false }
        }
    } finally { $find.Dispose() }
}
$proof = @{ source = $dc; captured_at = [DateTime]::UtcNow.ToString('o'); facts = $measured; targets = @($checks) }
if ($options.audit_catalog) {
    $catalog = @{}
    foreach ($line in & auditpol.exe /list /subcategory:* /v) {
        if ($line -match '^\s*(.*?)\s+\{([0-9a-fA-F-]{36})\}\s*$') {
            $catalog[$Matches[2].ToLowerInvariant()] = $Matches[1]
        }
    }
    $proof.audit_catalog = $catalog
}
$proof | ConvertTo-Json -Depth 7 -Compress
