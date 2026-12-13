#Requires -Version 5.1
param([Parameter(Mandatory)][string]$OptionsJson)
$ErrorActionPreference = 'Stop'
$options = ConvertFrom-Json -InputObject $OptionsJson

$sections = [ordered]@{}
$objects = [Collections.Generic.List[object]]::new()
$links = [Collections.Generic.List[object]]::new()
$server = $env:COMPUTERNAME

function Include-Section {
    param([string]$Name)
    $options.sections.Count -eq 0 -or $Name -in $options.sections -or $Name -in 'domain', 'forest'
}

function Observe {
    param([string]$Name, [string]$Method, [scriptblock]$Query)
    if (-not (Include-Section $Name)) { return }
    try {
        $value = & $Query
        $state = if ($value -and $value.partial -eq $true) { 'PARTIALLY_OBSERVED' } else { 'OBSERVED' }
        $sections[$Name] = @{ status = $state; method = $Method; values = $value }
    } catch {
        $state = if ($_.CategoryInfo.Category -in 'PermissionDenied', 'SecurityError' -or $_.FullyQualifiedErrorId -match 'AccessDenied|Unauthorized|00000005') {
            'ACCESS_DENIED'
        } else { 'UNAVAILABLE' }
        $sections[$Name] = @{
            status = $state; method = $Method; values = @{}
            note = ('Native query failed (' + [string]$_.CategoryInfo.Category + ').')
        }
    }
}

function Add-Entity {
    param([string]$Section, [string]$Kind, $Object, [hashtable]$Attributes, [string]$Id = '')
    if (-not $Id) { $Id = [string]$Object.ObjectGUID }
    $objects.Add(@{
        id = $Id; kind = $Kind; name = [string]$Object.Name; dn = $Object.DistinguishedName
        sid = if ($Object.SID) { [string]$Object.SID } else { $null }
        section = $Section; attributes = $Attributes
    })
}

function Add-Link {
    param([string]$Source, [string]$Target, [string]$Kind, [string]$Section, [hashtable]$Attributes = @{})
    if ($Source -and $Target) {
        $links.Add(@{ source = $Source; target = $Target; kind = $Kind; section = $Section; attributes = $Attributes })
    }
}

function Resolve-PrincipalSid {
    param([string]$Account)
    try {
        if ($Account -match '^S-1-') { return [Security.Principal.SecurityIdentifier]::new($Account).Value }
        [Security.Principal.NTAccount]::new($Account).Translate([Security.Principal.SecurityIdentifier]).Value
    } catch [System.Security.Principal.IdentityNotMappedException] { $null }
}

function Format-Aces {
    param($Access)
    @($Access | ForEach-Object {
        @{
            trustee = [string]$_.IdentityReference; access = [string]$_.AccessControlType
            sid = Resolve-PrincipalSid ([string]$_.IdentityReference)
            rights = if ($_.PSObject.Properties['ActiveDirectoryRights']) { [string]$_.ActiveDirectoryRights } else { [string]$_.FileSystemRights }
            rights_mask = if ($_.PSObject.Properties['ActiveDirectoryRights']) { [int]$_.ActiveDirectoryRights } else { [int]$_.FileSystemRights }
            inherited = [bool]$_.IsInherited
            inheritance = if ($_.PSObject.Properties['InheritanceType']) { [string]$_.InheritanceType } else { [string]$_.InheritanceFlags }
            inherit_only = [bool]($_.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)
            object_type = if ($_.PSObject.Properties['ObjectType']) { [string]$_.ObjectType } else { $null }
            inherited_object_type = if ($_.PSObject.Properties['InheritedObjectType']) { [string]$_.InheritedObjectType } else { $null }
        }
    })
}

Import-Module ActiveDirectory
$domain = Get-ADDomain -Server $server
$forest = Get-ADForest -Server $server
if ($domain.DNSRoot -ne $options.expected_domain -or ($options.expected_forest -and $forest.Name -ne $options.expected_forest)) {
    throw 'Connected directory does not match the approved domain and forest.'
}

$base = if ($options.collection_base) { [string]$options.collection_base } else { $domain.DistinguishedName }
if ($base -ne $domain.DistinguishedName -and -not $base.EndsWith(',' + $domain.DistinguishedName, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Collection base is outside the approved domain.'
}
$depth = @{ base = 'Base'; one = 'OneLevel'; subtree = 'Subtree' }[[string]$options.collection_depth]
$limit = [int]$options.query_limit
$search = @{ Server = $server; SearchBase = $base; SearchScope = $depth; ResultPageSize = 500; ResultSetSize = ($limit + 1) }

Observe 'forest' 'Get-ADForest' {
    Add-Entity 'forest' 'forest' @{Name = $forest.Name} @{} ('forest:' + $forest.Name)
    @{
        name = $forest.Name; functional_level = [string]$forest.ForestMode
        domains = @($forest.Domains); global_catalogs = @($forest.GlobalCatalogs)
        schema_master = $forest.SchemaMaster; domain_naming_master = $forest.DomainNamingMaster
    }
}
Observe 'domain' 'Get-ADDomain' {
    Add-Entity 'domain' 'domain' $domain @{}
    Add-Link ('forest:' + $forest.Name) $domain.DistinguishedName 'contains' 'domain'
    @{
        name = $domain.DNSRoot; netbios = $domain.NetBIOSName; sid = [string]$domain.DomainSID
        functional_level = [string]$domain.DomainMode; dn = $domain.DistinguishedName
        pdc = $domain.PDCEmulator; rid_master = $domain.RIDMaster; infrastructure_master = $domain.InfrastructureMaster
        replicas = @($domain.ReplicaDirectoryServers); read_only_replicas = @($domain.ReadOnlyReplicaDirectoryServers)
        collection_base = $base; collection_depth = $options.collection_depth
    }
}
Observe 'controller' 'Get-ADDomainController' {
    $rows = @(Get-ADDomainController -Filter * -Server $server)
    foreach ($dc in $rows) {
        $id = 'dc:' + $dc.HostName
        Add-Entity 'controller' 'controller' @{ Name = $dc.HostName } @{
            site = $dc.Site; ipv4 = $dc.IPv4Address; os = $dc.OperatingSystem
            global_catalog = [bool]$dc.IsGlobalCatalog; read_only = [bool]$dc.IsReadOnly; roles = @($dc.OperationMasterRoles | ForEach-Object ToString)
        } $id
        Add-Link $domain.DistinguishedName $id 'contains' 'controller'
        Add-Link ('site:' + $dc.Site) $id 'hosts' 'controller'
    }
    @{ count = $rows.Count; global_catalogs = @($rows | Where-Object IsGlobalCatalog).Count }
}
Observe 'site' 'Get-ADReplicationSite / Get-ADReplicationSubnet' {
    $sites = @(Get-ADReplicationSite -Filter * -Server $server)
    $subnets = @(Get-ADReplicationSubnet -Filter * -Server $server)
    foreach ($site in $sites) {
        Add-Entity 'site' 'site' $site @{
            subnets = @($subnets | Where-Object Site -eq $site.DistinguishedName | ForEach-Object Name)
        } ('site:' + $site.Name)
        Add-Link ('forest:' + $forest.Name) ('site:' + $site.Name) 'contains' 'site'
    }
    @{ count = $sites.Count; subnets = $subnets.Count }
}
Observe 'replication' 'Get-ADReplicationPartnerMetadata' {
    $rows = @(Get-ADReplicationPartnerMetadata -Target ($server + '.' + $domain.DNSRoot) -Scope Server)
    @{
        count = $rows.Count
        rows = @($rows | ForEach-Object {
            @{
                partner = [string]$_.Partner; partition = $_.Partition
                consecutive_failures = [int]$_.ConsecutiveReplicationFailures
                last_result = [int]$_.LastReplicationResult
                last_success = if ($_.LastReplicationSuccess) { $_.LastReplicationSuccess.ToUniversalTime().ToString('o') } else { $null }
            }
        })
    }
}
Observe 'trust' 'Get-ADTrust' {
    $rows = @(Get-ADTrust -Filter * -Server $server)
    foreach ($trust in $rows) {
        $id = 'trust:' + $trust.Target
        Add-Entity 'trust' 'trust' @{ Name = $trust.Target } @{
            direction = [string]$trust.Direction; type = [string]$trust.TrustType
            transitive = -not $trust.DisallowTransivity; selective_authentication = $trust.SelectiveAuthentication
            quarantine = $trust.SIDFilteringQuarantined
        } $id
        Add-Link $domain.DistinguishedName $id 'trusts' 'trust'
    }
    @{ count = $rows.Count }
}
Observe 'dns' 'Get-DnsServerZone' {
    $zones = @(Get-DnsServerZone -ComputerName $server)
    foreach ($zone in $zones) {
        Add-Entity 'dns' 'dns_zone' @{ Name = $zone.ZoneName } @{
            type = [string]$zone.ZoneType; integrated = [bool]$zone.IsDsIntegrated
            dynamic_update = [string]$zone.DynamicUpdate; reverse = [bool]$zone.IsReverseLookupZone
        } ('dns:' + $zone.ZoneName)
    }
    @{ count = $zones.Count }
}
Observe 'ou' 'Get-ADOrganizationalUnit' {
    $rows = @(Get-ADOrganizationalUnit -Filter * @search -Properties Description,ProtectedFromAccidentalDeletion)
    foreach ($ou in @($rows | Select-Object -First $limit)) {
        Add-Entity 'ou' 'ou' $ou @{
            description = $ou.Description; protected = [bool]$ou.ProtectedFromAccidentalDeletion
        }
    }
    @{ count = [Math]::Min($rows.Count,$limit); partial = ($rows.Count -gt $limit) }
}
Observe 'user' 'Get-ADUser' {
    $rows = @(Get-ADUser -Filter * @search -Properties Description,adminCount,servicePrincipalName,primaryGroupID,PasswordNeverExpires,PasswordNotRequired,DoesNotRequirePreAuth,AccountNotDelegated,TrustedForDelegation)
    foreach ($user in @($rows | Select-Object -First $limit)) {
        Add-Entity 'user' 'user' $user @{
            account = $user.SamAccountName; enabled = [bool]$user.Enabled; description = $user.Description
            admin_count = $user.adminCount; spn = @($user.ServicePrincipalName)
            primary_group_rid = [int]$user.PrimaryGroupID; password_never_expires = [bool]$user.PasswordNeverExpires
            password_not_required = [bool]$user.PasswordNotRequired; preauth_not_required = [bool]$user.DoesNotRequirePreAuth
            sensitive = [bool]$user.AccountNotDelegated; trusted_for_unconstrained_delegation = [bool]$user.TrustedForDelegation
        }
    }
    @{ count = [Math]::Min($rows.Count,$limit); partial = ($rows.Count -gt $limit) }
}
Observe 'computer' 'Get-ADComputer' {
    $rows = @(Get-ADComputer -Filter * @search -Properties DNSHostName,OperatingSystem,PrimaryGroupID,servicePrincipalName,TrustedForDelegation)
    foreach ($computer in @($rows | Select-Object -First $limit)) {
        Add-Entity 'computer' 'computer' $computer @{
            fqdn = $computer.DNSHostName; os = $computer.OperatingSystem; enabled = [bool]$computer.Enabled
            primary_group_rid = [int]$computer.PrimaryGroupID; spn = @($computer.ServicePrincipalName)
            trusted_for_unconstrained_delegation = [bool]$computer.TrustedForDelegation
        }
    }
    @{ count = [Math]::Min($rows.Count,$limit); partial = ($rows.Count -gt $limit) }
}
Observe 'group' 'Get-ADGroup' {
    $rows = @(Get-ADGroup -Filter * @search -Properties Description,adminCount)
    foreach ($group in @($rows | Select-Object -First $limit)) {
        Add-Entity 'group' 'group' $group @{
            account = $group.SamAccountName; category = [string]$group.GroupCategory; scope = [string]$group.GroupScope
            description = $group.Description; admin_count = $group.adminCount
        }
    }
    @{ count = [Math]::Min($rows.Count,$limit); partial = ($rows.Count -gt $limit) }
}
Observe 'membership' 'Get-ADGroup member attribute / primaryGroupID' {
    $groups = @($objects | Where-Object kind -eq 'group')
    $directObserved = [System.Collections.Generic.List[string]]::new()
    $unread = 0
    foreach ($group in $groups) {
        try {
            $groupRecord = Get-ADGroup -Identity $group.dn -Server $server -Properties member
            foreach ($memberDN in @($groupRecord.member)) {
                Add-Link $memberDN $group.dn 'member_of' 'membership' @{ primary = $false }
            }
            $directObserved.Add($group.id)
        } catch { $unread++ }
    }
    foreach ($principal in @($objects | Where-Object kind -in 'user','computer')) {
        if ($principal.sid -and $principal.attributes.primary_group_rid) {
            $groupSid = $principal.sid.Substring(0, $principal.sid.LastIndexOf('-')) + '-' + $principal.attributes.primary_group_rid
            $targetGroup = $groups | Where-Object sid -eq $groupSid | Select-Object -First 1
            if ($targetGroup) {
                Add-Link $principal.dn $targetGroup.dn 'member_of' 'membership' @{ primary = $true }
            } else { $unread++ }
        }
    }
    @{
        groups = $groups.Count; unavailable_queries = $unread; direct_observed_groups = @($directObserved.ToArray())
        partial = ($unread -gt 0 -or $sections.group.status -ne 'OBSERVED' -or $sections.user.status -ne 'OBSERVED' -or $sections.computer.status -ne 'OBSERVED' -or $base -ne $domain.DistinguishedName -or $depth -ne 'Subtree')
    }
}
Observe 'service_identity' 'Get-ADServiceAccount' {
    $rows = @(Get-ADServiceAccount -Filter * @search -Properties servicePrincipalName,PrincipalsAllowedToRetrieveManagedPassword,KerberosEncryptionType)
    foreach ($service in @($rows | Select-Object -First $limit)) {
        Add-Entity 'service_identity' 'service_identity' $service @{
            class = $service.ObjectClass; enabled = [bool]$service.Enabled; spn = @($service.ServicePrincipalName)
            authorized_retrievers = @($service.PrincipalsAllowedToRetrieveManagedPassword)
            kerberos_encryption = @($service.KerberosEncryptionType | ForEach-Object ToString)
        }
    }
    @{ count = [Math]::Min($rows.Count,$limit); partial = ($rows.Count -gt $limit) }
}
Observe 'gpo' 'Get-GPO / Get-GPPermission / Get-GPInheritance' {
    Import-Module GroupPolicy
    $rows = @(Get-GPO -All -Domain $domain.DNSRoot -Server $server)
    $unread = 0
    foreach ($gpo in @($rows | Select-Object -First $limit)) {
        $id = 'gpo:' + $gpo.Id
        $permissions = @()
        try {
            $permissions = @(Get-GPPermission -Guid $gpo.Id -All -Domain $domain.DNSRoot -Server $server | ForEach-Object {
                @{ trustee = $_.Trustee.Name; sid = [string]$_.Trustee.Sid; permission = [string]$_.Permission; inherited = $_.Inherited }
            })
        } catch { $unread++ }
        Add-Entity 'gpo' 'gpo' @{ Name = $gpo.DisplayName } @{
            status = [string]$gpo.GpoStatus; modified_at = $gpo.ModificationTime.ToUniversalTime().ToString('o')
            user_version = [string]$gpo.User.DSVersion; computer_version = [string]$gpo.Computer.DSVersion
            wmi_filter = if ($gpo.WmiFilter) { $gpo.WmiFilter.Name } else { $null }
            permissions = $permissions
        } $id
    }
    foreach ($container in @($objects | Where-Object kind -in 'ou','domain')) {
        try {
            $inheritance = Get-GPInheritance -Target $container.dn -Domain $domain.DNSRoot -Server $server
            $container.attributes['gpo_blocks_inheritance'] = $inheritance.GpoInheritanceBlocked
            foreach ($link in $inheritance.GpoLinks) {
                Add-Link $container.dn ('gpo:' + $link.GpoId) 'linked_policy' 'gpo' @{
                    order = $link.Order; enabled = $link.Enabled; enforced = $link.Enforced
                }
            }
        } catch { $unread++ }
    }
    @{ count = [Math]::Min($rows.Count,$limit); unavailable_queries = $unread; partial = ($unread -gt 0 -or $rows.Count -gt $limit) }
}
Observe 'delegation' 'DirectoryEntry.ObjectSecurity' {
    $rows = [Collections.Generic.List[object]]::new()
    $unread = 0
    foreach ($dn in @($options.delegation_bases)) {
        if ($dn -ne $domain.DistinguishedName -and -not $dn.EndsWith(',' + $domain.DistinguishedName, [StringComparison]::OrdinalIgnoreCase)) {
            $unread++
            continue
        }
        try {
            # The DC-local LDAP provider keeps the query on the approved host.
            $entry = [ADSI]('LDAP://localhost/' + $dn)
            $acl = $entry.ObjectSecurity
            if (-not $acl) { throw 'Directory ACL unavailable' }
            $rows.Add(@{ target = $dn; owner = [string]$acl.GetOwner([Security.Principal.SecurityIdentifier]); entries = (Format-Aces $acl.Access) })
        } catch { $unread++ }
    }
    @{ rows = @($rows.ToArray()); partial = ($unread -gt 0 -or $options.delegation_bases.Count -eq 0); unavailable_queries = $unread }
}
Observe 'resource' 'Get-SmbShareAccess / Get-Acl' {
    $rows = [Collections.Generic.List[object]]::new()
    $unread = 0
    $domainControllerSam = (Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4
    foreach ($name in @($options.resource_shares)) {
        try {
            $share = Get-SmbShare -Name $name
            $acl = Get-Acl -LiteralPath $share.Path
            $access = @(Get-SmbShareAccess -Name $name | ForEach-Object {
                @{ trustee = $_.AccountName; sid = Resolve-PrincipalSid $_.AccountName
                    rights = [string]$_.AccessRight; access = [string]$_.AccessControlType }
            })
            Add-Entity 'resource' 'resource' @{ Name = $name } @{
                path = $share.Path; encrypted = [bool]$share.EncryptData; share_access = $access; ntfs_acl = (Format-Aces $acl.Access)
                ntfs_canonical = [bool]$acl.AreAccessRulesCanonical; ntfs_inheritance_protected = [bool]$acl.AreAccessRulesProtected
                directory_controller_sam = [bool]$domainControllerSam
            } ('smb:' + $server + '/' + $name)
            $rows.Add(@{ name = $name; share_entries = $access.Count; owner = $acl.Owner })
        } catch { $unread++ }
    }
    @{ rows = @($rows.ToArray()); partial = ($unread -gt 0 -or $options.resource_shares.Count -eq 0); unavailable_queries = $unread }
}
Observe 'authentication' 'Default policy / fine-grained policy / machine account quota' {
    $policy = Get-ADDefaultDomainPasswordPolicy -Identity $domain.DNSRoot -Server $server
    $quota = (Get-ADObject -Identity $domain.DistinguishedName -Server $server -Properties ms-DS-MachineAccountQuota).'ms-DS-MachineAccountQuota'
    $fgpp = @(Get-ADFineGrainedPasswordPolicy -Filter * -Server $server)
    @{
        minimum_length = $policy.MinPasswordLength; history = $policy.PasswordHistoryCount
        complexity = $policy.ComplexityEnabled; reversible_encryption = $policy.ReversibleEncryptionEnabled
        min_age_hours = $policy.MinPasswordAge.TotalHours; max_age_days = $policy.MaxPasswordAge.TotalDays
        lockout_threshold = $policy.LockoutThreshold; lockout_minutes = $policy.LockoutDuration.TotalMinutes
        lockout_window_minutes = $policy.LockoutObservationWindow.TotalMinutes; machine_account_quota = $quota
        fine_grained = @($fgpp | ForEach-Object {
            @{ name = $_.Name; precedence = $_.Precedence; minimum_length = $_.MinPasswordLength; applies_to = @($_.AppliesTo) }
        })
    }
}
Observe 'authentication_objects' 'Get-ADAuthenticationPolicy / Get-ADAuthenticationPolicySilo' {
    $policy = @(Get-ADAuthenticationPolicy -Filter * -Server $server)
    $silos = @(Get-ADAuthenticationPolicySilo -Filter * -Server $server)
    @{
        policies = @($policy | ForEach-Object { @{ name = $_.Name; enforced = $_.Enforce; description = $_.Description } })
        silos = @($silos | ForEach-Object { @{ name = $_.Name; enforced = $_.Enforce; members = @($_.Members) } })
    }
}
Observe 'laps' 'Schema metadata / expiry indicators' {
    $schema = (Get-ADRootDSE -Server $server).SchemaNamingContext
    $modern = @(Get-ADObject -Server $server -SearchBase $schema -LDAPFilter '(lDAPDisplayName=msLAPS-PasswordExpirationTime)').Count -gt 0
    $legacy = @(Get-ADObject -Server $server -SearchBase $schema -LDAPFilter '(lDAPDisplayName=ms-Mcs-AdmPwdExpirationTime)').Count -gt 0
    $encrypted = @(Get-ADObject -Server $server -SearchBase $schema -LDAPFilter '(lDAPDisplayName=msLAPS-EncryptedPassword)').Count -gt 0
    $expiry = if ($modern) {
        @(Get-ADComputer -LDAPFilter '(msLAPS-PasswordExpirationTime>=1)' @search).Count
    } else { $null }
    # The presence filter requests ordinary computer metadata only.
    $backup = if ($encrypted) { @(Get-ADComputer -LDAPFilter '(msLAPS-EncryptedPassword=*)' @search).Count } else { $null }
    @{
        modern_schema = $modern; legacy_schema = $legacy
        modern_expiry_indicators = $expiry; encrypted_backup_presence_count = $backup
        encrypted_schema = $encrypted; partial = ($expiry -gt $limit -or $backup -gt $limit)
    }
}
Observe 'scope' 'Get-ADOrganizationalUnit by approved DN' {
    if ($options.scope_dn) {
        try {
            $scope = Get-ADOrganizationalUnit -Identity $options.scope_dn -Server $server
            @{ dn = $scope.DistinguishedName; guid = [string]$scope.ObjectGUID; exists = $true }
        } catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] {
            @{ dn = $options.scope_dn; exists = $false }
        }
    } else { @{ exists = $false; note = 'No write scope is configured.' } }
}

[ordered]@{
    source = $server; captured_at = [DateTime]::UtcNow.ToString('o'); domain = $domain.DNSRoot; base_dn = $domain.DistinguishedName
    sections = $sections; entities = $objects.ToArray(); links = $links.ToArray()
} | ConvertTo-Json -Depth 11 -Compress
