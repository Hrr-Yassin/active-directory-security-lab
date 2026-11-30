[CmdletBinding(SupportsShouldProcess, ConfirmImpact='High')]
param(
    [ValidateSet('Assess','InstallRole','TestPrerequisites','Promote','Verify')][string]$Stage = 'Assess',
    [string]$PlanPath,
    [string]$AuthorizationDigest
)

$ErrorActionPreference = 'Stop'
$computer = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$machine = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid).MachineGuid
$role = if (Get-Command Get-WindowsFeature -ErrorAction SilentlyContinue) { Get-WindowsFeature AD-Domain-Services }
$addresses = @(Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -notmatch '^127\.' | ForEach-Object {
    @{ address = $_.IPAddress; prefix = $_.PrefixLength; origin = [string]$_.PrefixOrigin }
})
$assessment = @{
    stage = 'Assess'; captured_at = [DateTimeOffset]::UtcNow.ToString('o'); host = $env:COMPUTERNAME; machine_id = $machine
    operating_system = $os.Caption; build = $os.BuildNumber; domain_joined = [bool]$computer.PartOfDomain
    domain_controller = $computer.DomainRole -ge 4; addresses = $addresses; role_installed = [bool]$role.Installed
    dedicated_candidate = $os.ProductType -eq 3 -and [int]$os.BuildNumber -ge 17763 -and
        -not $computer.PartOfDomain -and $computer.DomainRole -eq 2
}
if ($Stage -eq 'Assess') {
    $assessment | ConvertTo-Json -Depth 6 -Compress
    return
}
if (-not $PlanPath) { throw 'Provide the approved greenfield plan file.' }
$bytes = [IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $PlanPath).Path)
if ($bytes.Length -gt 5000000) { throw 'The plan file exceeds the provisioning input limit.' }
$sha = [Security.Cryptography.SHA256]::Create()
try { $digest = [BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-', '') } finally { $sha.Dispose() }
$plan = [Text.Encoding]::UTF8.GetString($bytes).TrimStart([char]0xFEFF) | ConvertFrom-Json
$design = $plan.design
$primary = $plan.primary
if ($plan.schema_version -ne 1 -or $plan.status -ne 'AWAITING_NATIVE_AUTHORIZATION' -or
    @($plan.missing).Count -ne 0 -or $design.authorization_scope -ne 'dedicated_new_server' -or
    $primary.hostname -ine $env:COMPUTERNAME -or [guid]$primary.machine_id -ne [guid]$machine -or
    $primary.domain -ne $design.forest -or $design.functional_level -ne 'WinThreshold' -or
    $design.forest -notmatch '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$') {
    throw 'The plan and exact server identity do not meet the approved provisioning contract.'
}
if (@($addresses | Where-Object { $_.address -eq $primary.address -and $_.origin -eq 'Manual' }).Count -ne 1) {
    throw 'The approved static address is unavailable.'
}
if ($Stage -eq 'Verify') {
    if ($computer.DomainRole -lt 4 -or $computer.Domain -ine $design.forest) { throw 'Expected domain controller is unavailable.' }
    Import-Module ActiveDirectory
    $domain = Get-ADDomain -Server localhost
    $forest = Get-ADForest -Server localhost
    $ntds = Get-Service NTDS
    $srv = @(Resolve-DnsName -Name ('_ldap._tcp.dc._msdcs.' + $design.forest) -Type SRV -Server $primary.address -DnsOnly |
        Where-Object { $_.NameTarget -and $_.NameTarget.TrimEnd('.') -ieq ($primary.hostname + '.' + $design.forest) })
    if ($domain.DNSRoot -ine $design.forest -or $forest.Name -ine $design.forest -or $ntds.Status -ne 'Running' -or -not $srv.Count) {
        throw 'Independent forest or DNS verification failed.'
    }
    @{ stage = 'Verify'; forest = $forest.Name; directory_service = [string]$ntds.Status; dns_srv_observed = $true
        file_digest = $digest; captured_at = [DateTimeOffset]::UtcNow.ToString('o') } | ConvertTo-Json -Compress
    return
}
$service = Get-Service NTDS -ErrorAction SilentlyContinue
if (-not $assessment.dedicated_candidate -or ($service -and $service.Status -eq 'Running')) {
    throw 'Pre-existing domains, member servers and domain controllers are excluded.'
}
if ($Stage -in 'InstallRole','Promote' -and $AuthorizationDigest -ine $digest) {
    throw 'Separate approval must identify the exact plan file digest.'
}
if ($Stage -eq 'InstallRole') {
    if (-not $role.Installed -and $PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'Install AD DS role and management tools')) {
        $result = Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
        if (-not $result.Success) { throw 'AD DS role installation did not succeed.' }
        @{ stage = 'InstallRole'; result = [string]$result.ExitCode; restart = [string]$result.RestartNeeded
            file_digest = $digest } | ConvertTo-Json -Compress
    }
    return
}
if (-not $role.Installed) { throw 'Complete the approved AD DS role installation first.' }
$root = @($design.domains | Where-Object dns_name -eq $design.forest)
if ($root.Count -ne 1 -or $root[0].parent -or $root[0].netbios -notmatch '^[A-Za-z][A-Za-z0-9-]{0,14}$') {
    throw 'The reviewed root domain is unavailable.'
}
if ($Stage -eq 'Promote' -and -not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Create the dedicated forest $($design.forest)")) { return }
$dsrm = Read-Host -AsSecureString -Prompt 'Enter the approved Directory Services Restore Mode password'
try {
    $arguments = @{ DomainName = $design.forest; DomainNetbiosName = $root[0].netbios; InstallDns = $true
        SafeModeAdministratorPassword = $dsrm; DomainMode = 'WinThreshold'; ForestMode = 'WinThreshold' }
    $prerequisites = @(Test-ADDSForestInstallation @arguments)
    $prerequisites | Out-Host
    if (-not $prerequisites.Count -or @($prerequisites | Where-Object Status -in 'Error','Failure','Failed').Count) {
        throw 'Windows forest prerequisite verification did not succeed.'
    }
    if ($Stage -eq 'Promote') {
        @{ stage = 'Promote'; status = 'SUBMITTING'; file_digest = $digest
            captured_at = [DateTimeOffset]::UtcNow.ToString('o') } | ConvertTo-Json -Compress
        # A local console and an approved maintenance window are required for the native reboot.
        Install-ADDSForest @arguments
    }
} finally { $dsrm.Dispose() }
