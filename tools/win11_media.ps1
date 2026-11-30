$ErrorActionPreference = 'Stop'
$volumes = @(Get-Volume -FileSystemLabel ADIEOUTPUT | Where-Object { $_.DriveLetter -and $_.DriveType -ne 'CD-ROM' })
if ($volumes.Count -ne 1) { throw 'The dedicated ADIE evidence volume must be attached.' }
$payload = & ([scriptblock]::Create([IO.File]::ReadAllText($p + 'endpoint.ps1')))
$report = ConvertFrom-Json -InputObject $payload
$platform = $report.sections.platform.values
$output = "$($volumes[0].DriveLetter):\WIN11.JSON"
$bytes = [Text.Encoding]::UTF8.GetBytes($payload)
$file = [IO.File]::Open($output, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
try {
    $file.Write($bytes, 0, $bytes.Length)
    $file.Flush($true)
} finally {
    $file.Dispose()
}
[pscustomobject]@{
    Edition = $platform.edition
    Caption = $platform.caption
    Build = $platform.build
    DomainJoined = $platform.domain_joined
    DomainRole = $platform.domain_role
    EvidenceSections = $report.sections.PSObject.Properties.Count
} | Format-List
