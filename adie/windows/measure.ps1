#Requires -Version 5.1
param([Parameter(Mandatory)][string]$OptionsJson)
$ErrorActionPreference = 'Stop'
$options = ConvertFrom-Json -InputObject $OptionsJson
Import-Module ActiveDirectory
$root = [ADSI]'LDAP://localhost/RootDSE'
$base = [string]$root.Properties['defaultNamingContext'][0]
$dc = [string]$root.Properties['dnsHostName'][0]
$forest = [DirectoryServices.ActiveDirectory.Forest]::GetCurrentForest()
$domain = [DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
if ($domain.Name -ne $options.expected_domain) { throw 'Wrong approved domain' }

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

$checks = foreach ($item in @($options.targets)) {
    $target = [string]$item.dn
    if (-not $target.EndsWith(',' + $base, [StringComparison]::OrdinalIgnoreCase)) { throw 'Target outside approved domain' }
    $find = [DirectoryServices.DirectorySearcher]::new([ADSI]('LDAP://localhost/' + $target))
    try {
        $find.SearchScope = 'Base'
        foreach ($attribute in 'objectGUID','description','member','userAccountControl') {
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
                description = $entry.Properties['description'][0]
                members = @($entry.Properties['member']); uac = $entry.Properties['useraccountcontrol'][0]
            }
        } else {
            @{ dn = $target; exists = $false }
        }
    } finally { $find.Dispose() }
}
@{ source = $dc; captured_at = [DateTime]::UtcNow.ToString('o'); facts = $measured; targets = @($checks) } |
    ConvertTo-Json -Depth 7 -Compress
