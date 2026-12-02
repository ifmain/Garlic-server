param(
    [Parameter(Mandatory=$true)][string]$SnapshotTool,
    [string]$ProfilePath = (Join-Path $env:LOCALAPPDATA 'Garlic/registry-admin/profile.json')
)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $ProfilePath) { throw 'Administrator profile already exists' }
$dir = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($ProfilePath))
[IO.Directory]::CreateDirectory($dir) | Out-Null
$pair = (& $SnapshotTool new-recipient | ConvertFrom-Json)
if ($LASTEXITCODE -ne 0 -or !$pair.secret -or !$pair.public) { throw 'Key generation failed' }
$protected = ConvertTo-SecureString $pair.secret -AsPlainText -Force | ConvertFrom-SecureString
$profile = [ordered]@{scope=[guid]::NewGuid().ToString('N'); recipient=$pair.public; protected_identity=$protected}
$tmp = Join-Path $dir ([guid]::NewGuid().ToString('N')+'.tmp')
try {
    [IO.File]::WriteAllText($tmp,($profile | ConvertTo-Json -Compress))
    [IO.File]::Move($tmp,$ProfilePath)
} finally {
    if ([IO.File]::Exists($tmp)) { [IO.File]::Delete($tmp) }
}
Write-Output 'Administrator decryption identity saved with Windows DPAPI.'
