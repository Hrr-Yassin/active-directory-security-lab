#Requires -Version 5.1
#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$Apply,
    [Security.SecureString]$WriterPassword
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$dc = $env:COMPUTERNAME
$domain = Get-ADDomain -Server $dc
if ($domain.DNSRoot -ne 'corp.example.test') {
    throw 'Run this fixture initializer on the isolated ADIE domain controller.'
}
$ouName = 'ADIE-Execution-Fixture'
$ouDN = "OU=$ouName,$($domain.DistinguishedName)"
if (-not $Apply -or -not $PSCmdlet.ShouldProcess($ouDN, 'Create a fresh LDAP execution fixture and delegate one group membership attribute')) {
    return
}
if (Get-ADOrganizationalUnit -Server $dc -SearchBase $domain.DistinguishedName -SearchScope OneLevel -Filter "Name -eq 'ADIE-Execution-Fixture'") {
    throw 'The execution fixture already exists.'
}
foreach ($account in 'adie-apply-writer', 'adie-apply-subject', 'AdieApplyGroup', 'AdieControlGroup') {
    if (Get-ADObject -Server $dc -LDAPFilter "(sAMAccountName=$account)") {
        throw 'A fixture account name is already in use.'
    }
}
if (-not $WriterPassword) {
    $WriterPassword = Read-Host 'Enter a unique password for the disposable LDAP writer' -AsSecureString
}
$root = Get-ADRootDSE -Server $dc
$member = Get-ADObject -Server $dc -SearchBase $root.SchemaNamingContext -SearchScope OneLevel `
    -LDAPFilter '(&(objectClass=attributeSchema)(lDAPDisplayName=member))' -Properties schemaIDGUID
$attribute = [guid]::new([byte[]]$member.schemaIDGUID)

$ou = New-ADOrganizationalUnit -Name $ouName -Path $domain.DistinguishedName -Server $dc -PassThru
$group = New-ADGroup -Name 'AdieApplyGroup' -SamAccountName 'AdieApplyGroup' -GroupScope Global `
    -GroupCategory Security -Path $ouDN -Server $dc -PassThru
$control = New-ADGroup -Name 'AdieControlGroup' -SamAccountName 'AdieControlGroup' -GroupScope Global `
    -GroupCategory Security -Path $ouDN -Server $dc -PassThru
$subject = New-ADUser -Name 'AdieApplySubject' -SamAccountName 'adie-apply-subject' `
    -Enabled $false -Path $ouDN -Server $dc -PassThru
$expiry = (Get-Date).AddDays(1)
$writer = New-ADUser -Name 'adie-apply-writer' -SamAccountName 'adie-apply-writer' `
    -UserPrincipalName "adie-apply-writer@$($domain.DNSRoot)" -Enabled $true -AccountNotDelegated $true `
    -AccountExpirationDate $expiry -AccountPassword $WriterPassword -Path $ouDN -Server $dc -PassThru
$writer = Get-ADUser -Identity $writer.ObjectGUID -Server $dc
if (-not $writer.Enabled) {
    throw 'The writer account was created disabled. Check the lab password policy.'
}
$entry = [ADSI]('LDAP://localhost/' + $group.DistinguishedName)
$acl = $entry.ObjectSecurity
$rule = [System.DirectoryServices.ActiveDirectoryAccessRule]::new(
    $writer.SID, [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty,
    [System.Security.AccessControl.AccessControlType]::Allow, $attribute,
    [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None
)
$acl.AddAccessRule($rule)
$entry.ObjectSecurity = $acl
$entry.CommitChanges()

@{
    scope_id = $ou.ObjectGUID.ToString()
    group_id = $group.ObjectGUID.ToString()
    control_id = $control.ObjectGUID.ToString()
    subject_id = $subject.ObjectGUID.ToString()
    writer_id = $writer.ObjectGUID.ToString()
    writer_expiry = $expiry.ToUniversalTime().ToString('o')
    delegated_attribute = 'member'
} | ConvertTo-Json
