[CmdletBinding()]
param([Parameter(Mandatory)][string]$OptionsJson)

$ErrorActionPreference = 'Stop'
$options = ConvertFrom-Json $OptionsJson
$scope = 'OU=ADIE-Execution-Fixture,DC=corp,DC=example,DC=test'
if ($options.tag -cnotmatch '^[a-f0-9]{12}$' -or $options.mode -notin 'prepare','measure','recover','restart','cleanup') {
    throw 'Invalid pilot operation.'
}
Import-Module ActiveDirectory
Import-Module GroupPolicy
$domain = Get-ADDomain -Server localhost
if ($domain.DNSRoot -ne 'corp.example.test' -or $domain.PDCEmulator -ne 'lab-dc01.corp.example.test') {
    throw 'Pilot is limited to the recovered isolated domain controller.'
}
$server = $domain.PDCEmulator
$root = Get-ADOrganizationalUnit -Identity $scope -Server $server
if ($root.ObjectGUID -ne [guid]$options.scope_id) { throw 'Pilot scope identity changed.' }
$gpoName = 'ADIE-Unlinked-' + $options.tag
$user = 'agw-' + $options.tag
$marker = 'Disposable ADIE writer pilot ' + $options.tag
$endpoint = 'ADIE-GPO-' + $options.tag
$cmd = @{ Domain = $domain.DNSRoot; Server = $server }

function Get-PilotGpo {
    $item = Get-GPO -All @cmd | Where-Object DisplayName -ceq $gpoName
    if ($item -and ($item.Description -cne $marker -or
        ($options.gpo_id -and $item.Id -ne [guid]$options.gpo_id))) { throw 'GPO identity changed.' }
    if ($item) {
        [xml]$report = Get-GPOReport -Guid $item.Id @cmd -ReportType Xml
        if ($report.SelectNodes("//*[local-name()='LinksTo']/*[local-name()='SOMPath']").Count) { throw 'Pilot GPO must remain unlinked.' }
        $item
    }
}

function Get-PilotUser {
    $item = Get-ADUser -Filter "SamAccountName -eq '$user'" -Server $server -Properties Description,AccountExpirationDate
    if ($item -and ($item.Description -cne $marker -or -not $item.DistinguishedName.EndsWith(',' + $scope) -or
        ($options.writer_sid -and $item.SID.Value -ne $options.writer_sid))) { throw 'Writer identity changed.' }
    $item
}

if ($options.mode -eq 'prepare') {
    if ((Get-PilotGpo) -or (Get-PilotUser) -or (Get-PSSessionConfiguration -Name $endpoint -ErrorAction SilentlyContinue)) {
        throw 'A pilot asset with this tag already exists.'
    }
    $password = ConvertTo-SecureString ([string]$options.password) -AsPlainText -Force
    $account = New-ADUser -Name $user -SamAccountName $user -UserPrincipalName ($user + '@' + $domain.DNSRoot) `
        -Path $scope -Description $marker -Enabled $true -AccountPassword $password -CannotChangePassword $true `
        -AccountExpirationDate (Get-Date).AddHours(24) -AccountNotDelegated $true -Server $server -PassThru
    $gpo = New-GPO -Name $gpoName -Comment $marker @cmd
    $null = Set-GPPermission -Guid $gpo.Id @cmd -TargetName ($domain.NetBIOSName + '\' + $user) `
        -TargetType User -PermissionLevel GpoEdit -Replace
    $sddl = 'O:BAG:BAD:P(A;;GX;;;' + $account.SID.Value + ')'
    Register-PSSessionConfiguration -Name $endpoint -SecurityDescriptorSddl $sddl -NoServiceRestart -Force | Out-Null
    @{ gpo_id = $gpo.Id.ToString(); gpo_name = $gpoName; writer_sid = $account.SID.Value; writer = $user
        netbios = $domain.NetBIOSName; endpoint = $endpoint } | ConvertTo-Json -Compress
    return
}

if ($options.mode -eq 'recover') {
    $gpo = Get-PilotGpo
    $account = Get-PilotUser
    $config = Get-PSSessionConfiguration -Name $endpoint -ErrorAction SilentlyContinue
    @{ gpo_id = if ($gpo) { $gpo.Id.ToString() }; gpo_name = $gpoName
        writer_sid = if ($account) { $account.SID.Value }; writer = $user
        netbios = $domain.NetBIOSName; endpoint = $endpoint; endpoint_found = [bool]$config
    } | ConvertTo-Json -Compress
    return
}

if ($options.mode -eq 'cleanup') {
    $config = Get-PSSessionConfiguration -Name $endpoint -ErrorAction SilentlyContinue
    $account = Get-PilotUser
    if ($config) {
        if ($config.RunAsUser -or $config.Permission -cne ($domain.NetBIOSName + '\' + $user + ' AccessAllowed')) {
            throw 'Dedicated endpoint identity changed.'
        }
        Unregister-PSSessionConfiguration -Name $endpoint -NoServiceRestart -Force | Out-Null
    }
    if ($account) {
        Disable-ADAccount -Identity $account -Server $server
        Remove-ADUser -Identity $account -Server $server -Confirm:$false
    }
    $gpo = Get-PilotGpo
    if ($gpo) { Remove-GPO -Guid $gpo.Id @cmd -Confirm:$false }
    @{ gpo_absent = -not (Get-PilotGpo); writer_absent = -not (Get-PilotUser)
        endpoint_absent = -not (Get-PSSessionConfiguration -Name $endpoint -ErrorAction SilentlyContinue)
    } | ConvertTo-Json -Compress
    return
}

if ($options.mode -eq 'restart') {
    Restart-Service -Name WinRM -Force
    return
}

$gpo = Get-PilotGpo
$account = Get-PilotUser
if (-not $gpo -or -not $account) { throw 'Pilot assets are unavailable.' }
$key = 'HKLM\Software\Policies\ADIE\Pilot'
$value = $null
try { $value = (Get-GPRegistryValue -Guid $gpo.Id @cmd -Key $key -ValueName Enabled).Value }
catch {
    if ($_.FullyQualifiedErrorId -ne 'UnableToRetrievePolicyRegistryItem,Microsoft.GroupPolicy.Commands.GetGPRegistryValueCommand' -or
        $_.Exception.HResult -notin -2147024894,-2147024893,-2147024809) { throw }
}
$config = Get-PSSessionConfiguration -Name $endpoint
$permissions = @(Get-GPPermission -Guid $gpo.Id @cmd -All | Where-Object { $_.Trustee.Sid -eq $account.SID })
$groups = @(Get-ADPrincipalGroupMembership -Identity $account -Server $server | ForEach-Object { $_.SID.Value })
@{ value = $value; links = 0; account_enabled = $account.Enabled; expires_at = $account.AccountExpirationDate.ToUniversalTime().ToString('o')
    ordinary_group_only = $groups.Count -eq 1 -and $groups[0] -eq ($domain.DomainSID.Value + '-513')
    permission = @($permissions | ForEach-Object { [string]$_.Permission })
    dedicated_caller_only = -not $config.RunAsUser -and $config.Permission -ceq ($domain.NetBIOSName + '\' + $user + ' AccessAllowed')
} | ConvertTo-Json -Compress
