param(
    [Parameter(Mandatory=$true)][string]$SnapshotTool,
    [Parameter(Mandatory=$true)][string]$Bucket,
    [string]$ProfilePath = (Join-Path $env:LOCALAPPDATA 'Garlic/registry-admin/profile.json')
)
$ErrorActionPreference = 'Stop'
$admin = Get-Content -Raw -LiteralPath $ProfilePath | ConvertFrom-Json
$pin = [IO.File]::ReadAllText((Join-Path (Split-Path -Parent $ProfilePath) 'publisher.pub')).Trim()
$secret = ConvertTo-SecureString $admin.protected_identity
$credential = [PSCredential]::new('registry',$secret)
$tmp = [IO.Path]::GetTempFileName()
function Read-Scope([string]$Scope) {
    & yc storage s3 cp "s3://$Bucket/$Scope" $tmp --quiet
    if ($LASTEXITCODE) {throw 'Encrypted object download failed'}
    $raw = $credential.GetNetworkCredential().Password | & $SnapshotTool open $Scope $pin $tmp
    if ($LASTEXITCODE) {throw 'Signature or decryption check failed'}
    return ($raw | ConvertFrom-Json)
}
try {
    $aggregate = Read-Scope $admin.scope
    $aliases = 0
    $devices = 0
    foreach ($group in $aggregate.subscriptions) {
        $scope = ([guid]$group.id).ToString('N')
        $view = Read-Scope $scope
        $expected = @($group.devices | Where-Object { $null -eq $_.revoked_at })
        if ($view.id -cne $group.id -or $view.display_name -cne $group.display_name -or
            $view.device_limit -ne $group.device_limit -or $view.issued_at -ne $aggregate.issued_at -or
            $null -ne $view.PSObject.Properties['aliases'] -or $view.active_devices -ne $expected.Count -or
            $view.devices.Count -ne $expected.Count) {throw 'Scope contents differ from administrator view'}
        for ($i=0; $i -lt $expected.Count; $i++) {
            $entry=$view.devices[$i]
            $ref=$expected[$i]
            if ($entry.id -cne $ref.id -or $entry.name -cne $ref.name -or
                $entry.enrolled_at -ne $ref.enrolled_at -or $entry.last_seen_at -ne $ref.last_seen_at) {throw 'Device mismatch'}
        }
        $aliases += $group.aliases.Count
        $devices += $expected.Count
    }
    Write-Output ("Verified subscriptions={0} aliases={1} active_devices={2}" -f $aggregate.subscriptions.Count,$aliases,$devices)
} finally {
    [IO.File]::Delete($tmp)
    $secret.Dispose()
}
