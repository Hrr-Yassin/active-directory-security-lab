# Manual acceptance bootstrap for disposable pilot assets on the enrolled DC.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$OptionsJson)

$ErrorActionPreference = 'Stop'
$options = ConvertFrom-Json $OptionsJson
Import-Module ActiveDirectory
Import-Module GroupPolicy
$server = [Net.Dns]::GetHostName()
$domain = Get-ADDomain -Server $server
if ($domain.DNSRoot -ne $options.domain -or $options.tag -cnotmatch '^[a-f0-9]{8}$' -or
    $options.mode -notin 'create','cleanup') { throw 'Unapproved Windows acceptance target.' }

$tag = $options.tag
$label = 'ADIE V3 Pilot ' + $tag
$management = 'ADIEV3' + $tag
$rootDn = 'OU=' + $label + ',' + $domain.DistinguishedName
$policyDn = 'OU=Policy,' + $rootDn
$staffDn = 'OU=Staff,' + $rootDn
$groupDn = 'CN=' + $management + ',' + $rootDn
$folder = Join-Path $env:ProgramData ('ADIEV3-' + $tag)
$resource = Join-Path $folder 'Resource'
$backup = Join-Path $folder 'Backup'
$metadata = 'Disposable ADIE configuration acceptance ' + $tag
$policyServer = @{ Server = $server; Domain = $domain.DNSRoot }
$userNames = @{ member = 'AV3M' + $tag; inside = 'AV3I' + $tag; outside = 'AV3O' + $tag }
$nestedName = 'AV3N' + $tag

function Find-DirectoryObject([string]$Identity) {
    try { Get-ADObject -Identity $Identity -Server $server }
    catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] { $null }
}

function Assert-PrivateFolder {
    $actual = Get-Item -LiteralPath $folder -Force
    if (-not $actual.PSIsContainer -or $actual.FullName -ine $folder -or
        $actual.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Pilot folder identity changed.' }
}

if ($options.mode -eq 'create') {
    if ((Find-DirectoryObject $rootDn) -or @(Get-GPO -All @policyServer | Where-Object DisplayName -eq $label).Count -or
        @(Get-SmbShare -Name $management -ErrorAction SilentlyContinue).Count -or (Test-Path -LiteralPath $folder) -or
        @(Get-ADGroup -Filter "SamAccountName -eq '$management'" -Server $server).Count) {
        throw 'An existing object collides with the disposable pilot name.'
    }
    $directoryObjects = [Collections.Generic.List[object]]::new()
    try {
        $root = New-ADOrganizationalUnit -Name $label -Path $domain.DistinguishedName -Server $server -ProtectedFromAccidentalDeletion $false -Description $metadata -PassThru
        $directoryObjects.Add($root)
        $policy = New-ADOrganizationalUnit -Name 'Policy' -Path $rootDn -Server $server -ProtectedFromAccidentalDeletion $false -PassThru
        $directoryObjects.Add($policy)
        $staff = New-ADOrganizationalUnit -Name 'Staff' -Path $rootDn -Server $server -ProtectedFromAccidentalDeletion $false -PassThru
        $directoryObjects.Add($staff)
        $group = New-ADGroup -Name $management -SamAccountName $management -Path $rootDn -GroupScope Global -GroupCategory Security -Server $server -PassThru
        $directoryObjects.Add($group)
        $testObjects = [Collections.Generic.List[object]]::new()
        if ($options.behavior) {
            $nested = New-ADGroup -Name $nestedName -SamAccountName $nestedName -Path $rootDn -GroupScope Global -GroupCategory Security -Server $server -PassThru
            $directoryObjects.Add($nested)
            $testObjects.Add(@{ role = 'nested'; dn = $nested.DistinguishedName; guid = [string]$nested.ObjectGUID })
            foreach ($role in 'member','inside','outside') {
                $name = $userNames[$role]
                $parent = if ($role -eq 'inside') { $staffDn } else { $rootDn }
                $user = New-ADUser -Name $name -SamAccountName $name -UserPrincipalName ($name + '@' + $domain.DNSRoot) -Enabled $false -Path $parent -Server $server -PassThru
                $directoryObjects.Add($user)
                $testObjects.Add(@{ role = $role; dn = $user.DistinguishedName; guid = [string]$user.ObjectGUID; account = $name })
                if ($role -eq 'member') { Add-ADGroupMember -Identity $nested.ObjectGUID -Members $user -Server $server }
            }
            Add-ADGroupMember -Identity $group.ObjectGUID -Members $nested -Server $server
        }
        $gpo = New-GPO -Name $label -Comment $metadata @policyServer
        $null = New-Item -ItemType Directory -Path $folder
        Assert-PrivateFolder
        # Private backup and test files inherit only System and Administrators.
        $parentAcl = Get-Acl -LiteralPath $folder
        $parentAcl.SetAccessRuleProtection($true, $false)
        foreach ($principal in 'S-1-5-18','S-1-5-32-544') {
            $sid = [Security.Principal.SecurityIdentifier]::new($principal)
            $rule = [Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
            $parentAcl.AddAccessRule($rule)
        }
        Set-Acl -LiteralPath $folder -AclObject $parentAcl
        $null = New-Item -ItemType Directory -Path $resource
        $null = New-Item -ItemType Directory -Path $backup
        $administrator = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value
        $share = New-SmbShare -Name $management -Path $resource -Description $metadata -FullAccess $administrator
        $saved = Backup-GPO -Guid $gpo.Id -Path $backup @policyServer
        @{
            tag = $tag; scope_dn = $rootDn; scope_id = [string]$root.ObjectGUID
            policy_dn = $policyDn; policy_id = [string]$policy.ObjectGUID
            staff_dn = $staffDn; staff_id = [string]$staff.ObjectGUID
            group_id = [string]$group.ObjectGUID; group_sid = [string]$group.SID
            gpo_id = [string]$gpo.Id; gpo_name = $label
            share = $share.Name; local_path = $resource; backup_id = [string]$saved.Id; tests = @($testObjects.ToArray())
        } | ConvertTo-Json -Compress
    } catch {
        if ($share) { Remove-SmbShare -InputObject $share -Force }
        if ($gpo) { Remove-GPO -Guid $gpo.Id @policyServer -Confirm:$false }
        if (Test-Path -LiteralPath $folder) { Assert-PrivateFolder; Remove-Item -LiteralPath $folder -Recurse -Force }
        for ($index = $directoryObjects.Count - 1; $index -ge 0; $index--) {
            Remove-ADObject -Identity $directoryObjects[$index].ObjectGUID -Server $server -Confirm:$false
        }
        throw
    }
    return
}

$expected = $options.expected
$identity = @{}
$identity[$rootDn] = $expected.scope_id
$identity[$policyDn] = $expected.policy_id
$identity[$staffDn] = $expected.staff_id
$identity[$groupDn] = $expected.group_id
foreach ($test in @($expected.tests | Where-Object { $_ })) {
    $name = if ($test.role -eq 'nested') { $nestedName } else { $userNames[[string]$test.role] }
    $parent = if ($test.role -eq 'inside') { $staffDn } else { $rootDn }
    $testDn = 'CN=' + $name + ',' + $parent
    if (-not $name -or $test.dn -ine $testDn -or $testDn -in $identity.Keys) { throw 'Unexpected test identity.' }
    $identity[$testDn] = $test.guid
}
$actual = @(Get-ADObject -SearchBase $rootDn -SearchScope Subtree -Filter * -Server $server)
if ($actual.Count -ne $identity.Count -or @($actual | Where-Object { $identity[$_.DistinguishedName] -ne [string]$_.ObjectGUID }).Count) {
    throw 'Unexpected objects or identity replacement in the disposable OU.'
}
$gpo = Get-GPO -Guid ([guid]$expected.gpo_id) @policyServer
$share = @(Get-SmbShare -Name $management)
if ($gpo.DisplayName -cne $label -or $gpo.Description -cne $metadata -or $share.Count -ne 1 -or
    $share[0].Description -cne $metadata -or $share[0].Path -ine $resource) { throw 'Pilot resource identity changed.' }
[xml]$report = Get-GPOReport -Guid $gpo.Id -ReportType Xml @policyServer
if ($report.SelectNodes("//*[local-name()='LinksTo']").Count) { throw 'The pilot GPO still has links.' }
Assert-PrivateFolder
if (@(Get-ChildItem -LiteralPath $resource -Force).Count -or
    @(Get-ChildItem -LiteralPath $folder -Force | Where-Object FullName -notin $resource,$backup).Count -or
    @(Get-ChildItem -LiteralPath $folder -Recurse -Force | Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint }).Count) {
    throw 'Unexpected content in the dedicated pilot folder.'
}
Remove-SmbShare -InputObject $share[0] -Force
Remove-GPO -Guid $gpo.Id @policyServer -Confirm:$false
Remove-Item -LiteralPath $folder -Recurse -Force
foreach ($test in @($expected.tests | Where-Object { $_ })) {
    Remove-ADObject -Identity ([guid]$test.guid) -Server $server -Confirm:$false
}
foreach ($dn in $groupDn,$policyDn,$staffDn,$rootDn) {
    Remove-ADObject -Identity ([guid]$identity[$dn]) -Server $server -Confirm:$false
}
@{ restored = -not (Find-DirectoryObject $rootDn); removed_gpo = $true; removed_share = $true } | ConvertTo-Json -Compress
