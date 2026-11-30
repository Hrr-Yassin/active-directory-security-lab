$ErrorActionPreference = 'Stop'
$payload = & ([scriptblock]::Create([IO.File]::ReadAllText($p + 'endpoint.ps1')))
$report = ConvertFrom-Json -InputObject $payload
$platform = $report.sections.platform.values
[pscustomobject]@{
    Edition = $platform.edition
    Caption = $platform.caption
    Build = $platform.build
    DomainJoined = $platform.domain_joined
    DomainRole = $platform.domain_role
} | Format-List
$serial = [IO.Ports.SerialPort]::new('COM1', 115200)
$serial.WriteTimeout = 5000
try {
    $serial.Open()
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($payload))
    $size = 240
    $length = [int][Math]::Ceiling($encoded.Length / $size)
    for ($index = 0; $index -lt $length; $index++) {
        $start = $index * $size
        $part = $encoded.Substring($start, [Math]::Min($size, $encoded.Length - $start))
        $serial.WriteLine(('ADIE1:{0}:{1}:{2}' -f $index, $length, $part))
    }
    $serial.BaseStream.Flush()
    'Endpoint inventory written to the VM serial port.'
} finally {
    $serial.Dispose()
}
