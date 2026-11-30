[CmdletBinding()]
param([Parameter(Mandatory)][string]$OptionsJson)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$options = ConvertFrom-Json $OptionsJson
$server = [Net.Dns]::GetHostName()
Import-Module ActiveDirectory
$domain = Get-ADDomain -Server $server
if ($domain.DNSRoot -ne $options.expected_domain -or $options.mode -notin 'inspect','write') {
    throw 'Connected Windows service is outside the approved domain or mode.'
}
$root = Get-ADOrganizationalUnit -Identity ([string]$options.scope_dn) -Server $server
if ($options.scope_id -and $root.ObjectGUID -ne [guid]$options.scope_id) {
    throw 'Approved directory scope identity changed.'
}
$defaultGpos = '31b2f340-016d-11d2-945f-00c04fb984f9','6ac1786c-016f-11d2-945f-00c04fb984f9'
$settings = @{
    pilot_marker = @{ Key = 'HKLM\Software\Policies\ADIE\Pilot'; Name = 'Enabled'; Allowed = @(0,1) }
    laps_backup_directory = @{ Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'; Name = 'BackupDirectory'; Allowed = @(0,2) }
    laps_password_encryption = @{ Key = 'HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\LAPS'; Name = 'ADPasswordEncryptionEnabled'; Allowed = @(0,1) }
}
$reset = [guid]'00299570-246d-11d0-a768-00aa006e0529'
$userClass = [guid]'bf967aba-0de6-11d0-a285-00aa003049e2'

function In-Scope([string]$Dn, [bool]$IncludeRoot) {
    ($IncludeRoot -and $Dn -eq $root.DistinguishedName) -or
        $Dn.EndsWith(',' + $root.DistinguishedName, [StringComparison]::OrdinalIgnoreCase)
}

function Hash-Value([string]$Text) {
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { [BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text))).Replace('-', '').ToLowerInvariant() }
    finally { $algorithm.Dispose() }
}

function State($Identity, $Value, $Capture, $Unrelated) {
    $json = ConvertTo-Json -Depth 12 -Compress -InputObject $Capture
    @{
        identity = [string]$Identity
        value = $Value
        revision = Hash-Value ($Identity + '|' + $json)
        unrelated = Hash-Value (ConvertTo-Json -Depth 12 -Compress -InputObject $Unrelated)
        capture = $json
    }
}

function Check-PilotOu($Target) {
    if (-not (In-Scope $Target.pilot_ou $true)) { throw 'OU outside the enrolled scope.' }
    $ou = Get-ADOrganizationalUnit -Identity $Target.pilot_ou -Server $server -Properties canonicalName
    if ($ou.ObjectGUID -ne [guid]$Target.pilot_ou_id) { throw 'Pilot OU identity changed.' }
    $ou
}

function Read-PilotGroup($Target) {
    $group = Get-ADGroup -Identity ([guid]$Target.trustee.guid) -Server $server -Properties adminCount
    if (-not (In-Scope $group.DistinguishedName $false) -or $group.SID.Value -ne $Target.trustee.sid -or
        $group.GroupCategory -ne 'Security' -or $group.adminCount -eq 1) { throw 'Unapproved security group.' }
    $group
}

function Open-PilotGpo($Target, $Ou) {
    if (([guid]$Target.gpo_id).ToString() -in $defaultGpos) { throw 'Default GPOs are excluded.' }
    $arguments = @{ Guid = [guid]$Target.gpo_id; Server = $server; Domain = $domain.DNSRoot }
    $gpo = Get-GPO @arguments
    if ($gpo.DisplayName -cne $Target.name) { throw 'Pilot GPO identity changed.' }
    [xml]$report = Get-GPOReport @arguments -ReportType Xml
    $links = @($report.SelectNodes("//*[local-name()='LinksTo']/*[local-name()='SOMPath']") |
        ForEach-Object { $_.InnerText.TrimEnd('/') })
    if (@($links | Where-Object { $_ -ne $Ou.CanonicalName.TrimEnd('/') }).Count) {
        throw 'Pilot GPO has an unapproved external link.'
    }
    $arguments
}

function Read-GpoRegistry($Target, $Arguments) {
    $setting = $settings[[string]$Target.setting]
    if (-not $setting) { throw 'Unsupported policy setting.' }
    try { $raw = @(Get-GPRegistryValue @Arguments -Key $setting.Key) }
    catch {
        # Group Policy reports an absent key as file or registry key not found.
        $codes = @($_.Exception.HResult, $_.Exception.InnerException.HResult)
        $knownArgumentResult = $_.FullyQualifiedErrorId -eq 'UnableToRetrievePolicyRegistryItem,Microsoft.GroupPolicy.Commands.GetGPRegistryValueCommand' -and
            $_.Exception.HResult -eq -2147024809 -and $_.Exception.InnerException.HResult -eq -2147467259
        if (-2147024894 -notin $codes -and -2147024893 -notin $codes -and -not $knownArgumentResult) { throw }
        $raw = @()
    }
    $items = @($raw | ForEach-Object {
        [ordered]@{ name = [string]$_.ValueName; state = [string]$_.PolicyState; type = [string]$_.Type; value = $_.Value }
    } | Sort-Object { $_.name })
    $ours = @($items | Where-Object { $_.name -eq $setting.Name })
    if ($ours.Count -gt 1 -or ($ours.Count -eq 1 -and ($ours[0].type -ne 'DWord' -or $ours[0].state -ne 'Set' -or
        [int]$ours[0].value -notin $setting.Allowed))) { throw 'Existing registry value cannot be safely restored.' }
    $value = if ($ours.Count) { [int]$ours[0].value } else { $null }
    $unrelated = @($items | Where-Object { $_.name -ne $setting.Name })
    @{
        state = State ($Target.gpo_id + '/' + $Target.pilot_ou_id) $value $items $unrelated
        arguments = $Arguments; setting = $setting
    }
}

function Read-GpoLink($Target, $Arguments, $Ou) {
    $inheritance = Get-GPInheritance -Target $Ou.DistinguishedName -Server $server -Domain $domain.DNSRoot
    $links = @($inheritance.GpoLinks | Where-Object { $_ } | Sort-Object Order | ForEach-Object {
        [ordered]@{ id = ([guid]$_.GpoId).ToString(); order = [int]$_.Order; enabled = [bool]$_.Enabled; enforced = [bool]$_.Enforced }
    })
    $ours = @($links | Where-Object { $_.id -eq $Target.gpo_id })
    if ($ours.Count -gt 1 -or ($ours.Count -eq 1 -and $ours[0].enforced)) { throw 'Unsupported Group Policy link.' }
    $value = if ($ours.Count) { $ours[0].enabled } else { $null }
    $unrelated = @($links | Where-Object { $_.id -ne $Target.gpo_id })
    @{
        state = State ($Target.gpo_id + '/' + $Target.pilot_ou_id) $value $links $unrelated
        arguments = $Arguments; dn = $Ou.DistinguishedName; order = $ours[0].order; count = $links.Count
    }
}

function Open-Resource($Target) {
    if ($Target.share -notmatch '^[A-Za-z0-9][A-Za-z0-9 _.-]{0,79}$') { throw 'Invalid share.' }
    $share = @(Get-SmbShare -Name $Target.share)
    if ($share.Count -ne 1 -or $share[0].Special -or $share[0].Path -ine $Target.local_path) {
        throw 'SMB share binding changed.'
    }
    $directory = Get-Item -LiteralPath $Target.local_path -Force
    if (-not $directory.PSIsContainer -or $directory.FullName -ine $Target.local_path -or
        $directory -isnot [IO.DirectoryInfo] -or $directory.Parent.Parent -eq $null) { throw 'Invalid enrolled directory.' }
    for ($ancestor = $directory; $ancestor; $ancestor = $ancestor.Parent) {
        if ($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse points are outside the resource scope.' }
    }
    @{
        arguments = @{ Name = $share[0].Name; ScopeName = [string]$share[0].ScopeName }
        identity = $share[0].Name.ToLowerInvariant() + '|' + $directory.FullName.ToLowerInvariant() + '|' + $directory.CreationTimeUtc.Ticks
        path = $directory.FullName
    }
}

function Read-Share($Target, $Resource, $Group) {
    $argsMap = $Resource.arguments
    $account = $domain.NetBIOSName + '\' + $Group.SamAccountName
    $rows = @(Get-SmbShareAccess @argsMap | ForEach-Object {
        [ordered]@{ account = [string]$_.AccountName; access = [string]$_.AccessControlType; rights = [string]$_.AccessRight }
    } | Sort-Object { $_.account }, { $_.access }, { $_.rights })
    $ours = @($rows | Where-Object { $_.account -in $account,$Group.SID.Value })
    if ($ours.Count -gt 1 -or ($ours.Count -eq 1 -and ($ours[0].access -ne 'Allow' -or $ours[0].rights -ne $Target.rights))) {
        throw 'Existing SMB permissions require manual reconciliation.'
    }
    $unrelated = @($rows | Where-Object { $_.account -notin $account,$Group.SID.Value })
    @{
        state = State ($Resource.identity + '|' + $Group.SID.Value) ($ours.Count -eq 1) $rows $unrelated
        arguments = $argsMap; account = $account; rights = $Target.rights
    }
}

function Canonical-DirectoryRuns($Entries) {
    # AD DS can reorder equally ranked ACEs when it persists a DACL. Keep the
    # order of access types and the explicit/inherited boundary.
    $run = [Collections.Generic.List[string]]::new()
    $rank = $null
    foreach ($item in $Entries) {
        $next = [string]$item.type + '/' + [string]$item.inherited
        if ($null -ne $rank -and $next -ne $rank) {
            $run | Sort-Object -CaseSensitive
            $run.Clear()
        }
        $run.Add((ConvertTo-Json -InputObject $item -Depth 8 -Compress))
        $rank = $next
    }
    $run | Sort-Object -CaseSensitive
}

function Read-Dacl($Target, $Acl, $Rule, $Identity, $Handle) {
    $core = [Security.AccessControl.AccessControlSections]::Access
    $underlying = [Security.AccessControl.RawSecurityDescriptor]::new($Acl.GetSecurityDescriptorBinaryForm(), 0)
    if ($null -eq $underlying.DiscretionaryAcl -or -not $Acl.AreAccessRulesCanonical) { throw 'Unsupported or noncanonical DACL.' }
    $directory = $Target.kind -eq 'ou_delegation'
    $ours = 0
    $other = @(
        foreach ($actual in $Acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
            if ($directory) {
                $exact = $actual.ActiveDirectoryRights -eq $Rule.ActiveDirectoryRights -and
                    $actual.ObjectType -eq $Rule.ObjectType -and $actual.InheritedObjectType -eq $Rule.InheritedObjectType
                $specific = [ordered]@{ rights = [int]$actual.ActiveDirectoryRights; object = [string]$actual.ObjectType
                    child = [string]$actual.InheritedObjectType; flags = [int]$actual.ObjectFlags }
            } else {
                $exact = $actual.FileSystemRights -eq $Rule.FileSystemRights
                $specific = [ordered]@{ rights = [int]$actual.FileSystemRights }
            }
            $same = $actual.IdentityReference -eq $Rule.IdentityReference -and -not $actual.IsInherited -and
                $actual.AccessControlType -eq $Rule.AccessControlType -and $actual.InheritanceFlags -eq $Rule.InheritanceFlags -and
                $actual.PropagationFlags -eq $Rule.PropagationFlags
            if ($same -and $exact) { $ours++; continue }
            if ($same -and -not $directory) { throw 'Existing NTFS access for this trustee requires manual reconciliation.' }
            [ordered]@{ sid = $actual.IdentityReference.Value; type = [int]$actual.AccessControlType; inherited = [bool]$actual.IsInherited
                inheritance = [int]$actual.InheritanceFlags; propagation = [int]$actual.PropagationFlags; rule = $specific }
        }
    )
    if ($ours -gt 1 -or $ours + $other.Count -ne $underlying.DiscretionaryAcl.Count) {
        throw 'Duplicate or unsupported ACEs require manual reconciliation.'
    }
    $entries = if ($directory) { @(Canonical-DirectoryRuns $other) } else { @($other) }
    $unrelated = [ordered]@{ protected = [bool]$Acl.AreAccessRulesProtected
        flags = [int]$underlying.ControlFlags; entries = @($entries) }
    $state = State $Identity ($ours -eq 1) ($Acl.GetSecurityDescriptorSddlForm($core)) $unrelated
    if ($directory) { $state.revision = Hash-Value ($Identity + '|' + $state.unrelated + '|' + [string]$state.value) }
    @{
        state = $state
        acl = $Acl; handle = $Handle; rule = $Rule
    }
}

function Read-Control($Target) {
    switch ($Target.kind) {
        { $_ -in 'gpo_registry','gpo_link' } {
            Import-Module GroupPolicy
            $ou = Check-PilotOu $Target
            $arguments = Open-PilotGpo $Target $ou
            if ($_ -eq 'gpo_registry') { return Read-GpoRegistry $Target $arguments }
            return Read-GpoLink $Target $arguments $ou
        }
        { $_ -in 'smb_share','ntfs' } {
            if ($Target.rights -notin 'read','change') { throw 'Unsupported resource permission.' }
            $resource = Open-Resource $Target
            $group = Read-PilotGroup $Target
            if ($_ -eq 'smb_share') { return Read-Share $Target $resource $group }
            $rights = if ($Target.rights -eq 'read') { 'ReadAndExecute' } else { 'Modify' }
            $rule = [Security.AccessControl.FileSystemAccessRule]::new($group.SID, $rights, 'None', 'None', 'Allow')
            $acl = Get-Acl -LiteralPath $resource.path
            return Read-Dacl $Target $acl $rule ($resource.identity + '|' + $group.SID.Value) $resource.path
        }
        'ou_delegation' {
            if ($Target.right -ne 'reset_password') { throw 'Unsupported delegation right.' }
            $ou = Check-PilotOu $Target
            $group = Read-PilotGroup $Target
            $entry = [DirectoryServices.DirectoryEntry]::new('LDAP://localhost/' + $ou.DistinguishedName)
            $entry.psbase.Options.SecurityMasks = [DirectoryServices.SecurityMasks]::Dacl
            $rule = [DirectoryServices.ActiveDirectoryAccessRule]::new($group.SID, 'ExtendedRight', 'Allow', $reset, 'Descendents', $userClass)
            return Read-Dacl $Target $entry.psbase.ObjectSecurity $rule ($Target.pilot_ou_id + '|' + $group.SID.Value) $entry
        }
        default { throw 'Unsupported Windows control.' }
    }
}

function Apply-Control($Target, $Control, $Value) {
    $argsMap = $Control.arguments
    switch ($Target.kind) {
        'gpo_registry' {
            $policy = $Control.setting
            if ($null -eq $Value) {
                $null = Remove-GPRegistryValue @argsMap -Key $policy.Key -ValueName $policy.Name
            } else {
                $null = Set-GPRegistryValue @argsMap -Key $policy.Key -ValueName $policy.Name -Type DWord -Value ([int]$Value)
            }
        }
        'gpo_link' {
            $enabled = if ($Value -eq $true) { 'Yes' } else { 'No' }
            if ($null -eq $Value) {
                $null = Remove-GPLink @argsMap -Target $Control.dn -Confirm:$false
            } elseif ($null -eq $Control.state.value) {
                $null = New-GPLink @argsMap -Target $Control.dn -LinkEnabled $enabled -Enforced No -Order ($Control.count + 1)
            } else {
                $null = Set-GPLink @argsMap -Target $Control.dn -LinkEnabled $enabled
            }
        }
        'smb_share' {
            if ($Value) { $null = Grant-SmbShareAccess @argsMap -AccountName $Control.account -AccessRight $Control.rights -Force }
            else { $null = Revoke-SmbShareAccess @argsMap -AccountName $Control.account -Force }
        }
        'ntfs' {
            if ($Value) { $Control.acl.AddAccessRule($Control.rule) }
            else { $Control.acl.RemoveAccessRuleSpecific($Control.rule) }
            Set-Acl -LiteralPath $Control.handle -AclObject $Control.acl
        }
        'ou_delegation' {
            if ($Value) { $Control.acl.AddAccessRule($Control.rule) }
            else { $Control.acl.RemoveAccessRuleSpecific($Control.rule) }
            $Control.handle.psbase.ObjectSecurity = $Control.acl
            $Control.handle.psbase.CommitChanges()
        }
    }
}

$results = [Collections.Generic.List[object]]::new()
$writing = $options.mode -eq 'write'
if ($writing -and @($options.controls).Count -ne 1) { throw 'Exactly one enrolled Windows control can be changed per invocation.' }
foreach ($control in @($options.controls)) {
    $invoked = $false
    try {
        $live = Read-Control $control.target
        if ($writing) {
            $expected = $options.expected
            $value = $options.value
            if ($expected.identity -cne $live.state.identity -or $expected.revision -cne $live.state.revision -or
                $expected.unrelated -cne $live.state.unrelated) { throw 'LIVE_CONTROL_STALE' }
            if ($control.target.kind -eq 'gpo_registry') {
                if ($null -ne $value -and ($value -isnot [int] -or $value -notin $live.setting.Allowed)) {
                    throw 'UNSUPPORTED_CONTROL_VALUE'
                }
            } elseif ($value -isnot [bool] -and -not ($null -eq $value -and $control.target.kind -eq 'gpo_link')) {
                throw 'UNSUPPORTED_CONTROL_VALUE'
            }
            if ($control.target.kind -eq 'gpo_link' -and $null -eq $value -and $live.order -ne $live.count) {
                throw 'LINK_REMOVAL_WOULD_REORDER_UNRELATED_POLICIES'
            }
            if ([DateTimeOffset]::UtcNow -ge [DateTimeOffset]::Parse($options.expires_at)) { throw 'WINDOWS_APPROVAL_EXPIRED' }
            $invoked = $true
            Apply-Control $control.target $live $value
            $after = Read-Control $control.target
            if ($after.state.identity -cne $live.state.identity -or $after.state.unrelated -cne $live.state.unrelated -or
                $after.state.value -cne $value) { throw 'WINDOWS_VERIFICATION_MISMATCH' }
            $live = $after
        }
        $results.Add(@{ id = $control.id; state = $live.state; status = 'OBSERVED' })
    } catch {
        $code = switch -Regex ($_.Exception.Message) {
            '^(LIVE_CONTROL_STALE|UNSUPPORTED_CONTROL_VALUE|LINK_REMOVAL_WOULD_REORDER_UNRELATED_POLICIES|WINDOWS_APPROVAL_EXPIRED|WINDOWS_VERIFICATION_MISMATCH)$' { $Matches[1]; break }
            'access.+denied|unauthorized' { 'WINDOWS_ACCESS_DENIED'; break }
            default { 'WINDOWS_CONTROL_UNAVAILABLE' }
        }
        $status = if ($invoked) { 'UNKNOWN' } elseif ($code -eq 'WINDOWS_ACCESS_DENIED') { 'ACCESS_DENIED' } else { 'UNAVAILABLE' }
        $row = @{ id = $control.id; status = $status; code = $code }
        if ($options.diagnostics -and -not $writing) {
            $row.diagnostic = @{ type = $_.Exception.GetType().FullName; message = $_.Exception.Message
                stack = $_.ScriptStackTrace }
        }
        $results.Add($row)
    }
}
@{ source = $server; captured_at = [DateTime]::UtcNow.ToString('o'); controls = @($results.ToArray()) } |
    ConvertTo-Json -Depth 16 -Compress
