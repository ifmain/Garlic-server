param(
    [Parameter(Mandatory)][string]$SnapshotTool,
    [Parameter(Mandatory)][string]$OutputDatabase,
    [string]$ProfilePath = (Join-Path $env:LOCALAPPDATA 'Garlic/registry-admin/profile.json'),
    [Parameter(Mandatory)][string]$Server,
    [string]$Identity = (Join-Path $env:USERPROFILE '.ssh/garlic-fleet-ed25519')
)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $OutputDatabase) { throw 'Choose a new path for the restored database.' }
$profileData = Get-Content -Raw -LiteralPath $ProfilePath | ConvertFrom-Json
$publisher = [IO.File]::ReadAllText((Join-Path (Split-Path -Parent $ProfilePath) 'publisher.pub')).Trim()
$encrypted = [IO.Path]::GetTempFileName()
$secret = ConvertTo-SecureString $profileData.protected_identity
try {
    & scp -q -B -o StrictHostKeyChecking=yes -o IdentitiesOnly=yes -o ConnectTimeout=10 -i $Identity -- "${Server}:garlic/registry-backup/registry.sqlite.age" $encrypted
    if ($LASTEXITCODE) { throw 'Server database backup download failed.' }
    $credential = [PSCredential]::new('registry',$secret)
    $credential.GetNetworkCredential().Password | & $SnapshotTool restore-db $profileData.scope $publisher $encrypted $OutputDatabase
    if ($LASTEXITCODE) { throw 'Database restore failed.' }
} finally {
    $secret.Dispose()
    [IO.File]::Delete($encrypted)
}
