param([Parameter(Mandatory)][string]$OptionsJson)
$ErrorActionPreference = 'Stop'
$options = ConvertFrom-Json $OptionsJson
Import-Module ActiveDirectory
$domain = Get-ADDomain
if ($domain.DNSRoot -ne $options.domain -or $options.operator -notmatch '^adie-[a-z0-9]{5,14}$') {
    throw 'Validation target is not approved.'
}
$base = $domain.DistinguishedName
$rootDn = 'OU=ADIE Validation,' + $base
$managed = 'OU=Managed,' + $rootDn
$operators = 'OU=Operators,' + $rootDn
$account = 'CN=' + $options.operator + ',' + $operators

function Read-Guid {
    param([string]$Dn)
    try { [string](Get-ADObject -Identity $Dn).ObjectGUID }
    catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] { $null }
}

if ($options.action -eq 'create') {
    if ((Read-Guid $rootDn) -or (Get-ADUser -Filter "SamAccountName -eq '$($options.operator)'")) {
        throw 'An existing validation object or account would collide.'
    }
    $created = [Collections.Generic.List[object]]::new()
    try {
        $root = New-ADOrganizationalUnit -Name 'ADIE Validation' -Path $base -ProtectedFromAccidentalDeletion $true -PassThru
        $created.Add($root)
        $managedOu = New-ADOrganizationalUnit -Name 'Managed' -Path $rootDn -ProtectedFromAccidentalDeletion $false -PassThru
        $created.Add($managedOu)
        $operatorsOu = New-ADOrganizationalUnit -Name 'Operators' -Path $rootDn -ProtectedFromAccidentalDeletion $false -PassThru
        $created.Add($operatorsOu)
        $operator = New-ADUser -Name $options.operator -SamAccountName $options.operator -UserPrincipalName ($options.operator + '@' + $domain.DNSRoot) -Path $operators -Enabled $false -PassThru
        $created.Add($operator)
        $schema = (Get-ADRootDSE).SchemaNamingContext
        function Get-SchemaGuid {
            param([string]$Name)
            $attribute = Get-ADObject -SearchBase $schema -LDAPFilter "(lDAPDisplayName=$Name)" -Properties schemaIDGUID
            [guid]::new([byte[]]$attribute.schemaIDGUID)
        }
        $entry = [ADSI]('LDAP://localhost/' + $managed)
        $acl = $entry.ObjectSecurity
        $sid = $operator.SID
        $allow = [Security.AccessControl.AccessControlType]::Allow
        $all = [DirectoryServices.ActiveDirectorySecurityInheritance]::All
        $descendents = [DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents
        $child = [DirectoryServices.ActiveDirectoryRights]'CreateChild,DeleteChild'
        $write = [DirectoryServices.ActiveDirectoryRights]::WriteProperty
        foreach ($class in 'organizationalUnit','group','user') {
            $acl.AddAccessRule([DirectoryServices.ActiveDirectoryAccessRule]::new($sid,$child,$allow,(Get-SchemaGuid $class),$all))
            $acl.AddAccessRule([DirectoryServices.ActiveDirectoryAccessRule]::new($sid,$write,$allow,(Get-SchemaGuid 'description'),$descendents,(Get-SchemaGuid $class)))
        }
        $acl.AddAccessRule([DirectoryServices.ActiveDirectoryAccessRule]::new($sid,$write,$allow,(Get-SchemaGuid 'member'),$descendents,(Get-SchemaGuid 'group')))
        $acl.AddAccessRule([DirectoryServices.ActiveDirectoryAccessRule]::new($sid,$write,$allow,(Get-SchemaGuid 'userAccountControl'),$descendents,(Get-SchemaGuid 'user')))
        $entry.ObjectSecurity = $acl
        $entry.CommitChanges()

        @{
            root_dn=$rootDn; managed_dn=$managed; operators_dn=$operators; operator_dn=$account
            root_id=[string]$root.ObjectGUID; managed_id=[string]$managedOu.ObjectGUID
            operators_id=[string]$operatorsOu.ObjectGUID; operator_id=[string]$operator.ObjectGUID
        } | ConvertTo-Json -Depth 4 -Compress
    } catch {
        for ($index = $created.Count - 1; $index -ge 0; $index--) {
            $object = $created[$index]
            if ($object.DistinguishedName -eq $rootDn) {
                Set-ADOrganizationalUnit -Identity $object.ObjectGUID -ProtectedFromAccidentalDeletion $false
            }
            Remove-ADObject -Identity $object.ObjectGUID -Confirm:$false
        }
        throw
    }
} elseif ($options.action -eq 'cleanup') {
    $expected = $options.expected
    if (-not (Read-Guid $rootDn)) {
        @{ removed=$true; already_absent=$true } | ConvertTo-Json -Compress
        return
    }
    $identity = [ordered]@{}
    $identity[$account] = $expected.operator_id
    $identity[$operators] = $expected.operators_id
    $identity[$managed] = $expected.managed_id
    $identity[$rootDn] = $expected.root_id
    $actual = @(Get-ADObject -SearchBase $rootDn -Filter * -SearchScope Subtree)
    if ($actual.Count -ne 4 -or @($actual | Where-Object { $identity[$_.DistinguishedName] -ne [string]$_.ObjectGUID }).Count) {
        throw 'Cleanup requires the exact saved GUIDs and an empty Managed OU.'
    }
    Disable-ADAccount -Identity ([guid]$expected.operator_id)
    foreach ($dn in $identity.Keys) {
        if ($dn -eq $rootDn) {
            Set-ADOrganizationalUnit -Identity ([guid]$identity[$dn]) -ProtectedFromAccidentalDeletion $false
        }
        Remove-ADObject -Identity ([guid]$identity[$dn]) -Confirm:$false
    }
    @{ removed=(-not (Read-Guid $rootDn)); already_absent=$false } | ConvertTo-Json -Compress
} else { throw 'Unsupported scope operation.' }
