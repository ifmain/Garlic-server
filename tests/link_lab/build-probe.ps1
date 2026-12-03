param([Parameter(Mandatory)][string]$Serial, [Parameter(Mandatory)][string]$DebugKeystore)
$ErrorActionPreference='Stop'
if ($Serial -notmatch '^emulator-[0-9]+$') {throw 'Use a disposable emulator.'}
$platform=Join-Path $env:ANDROID_HOME 'platforms/android-35/android.jar'
$tools=Join-Path $env:ANDROID_HOME 'build-tools/35.0.0'
$work=New-TemporaryFile
Remove-Item -LiteralPath $work.FullName
$work=New-Item -ItemType Directory -Path $work.FullName
function Run([string]$Program,[string[]]$Arguments){
    & $Program @Arguments
    if ($LASTEXITCODE){throw "$Program exited with $LASTEXITCODE"}
}
try {
    $classes=Join-Path $work 'classes'
    $dex=Join-Path $work 'dex'
    New-Item -ItemType Directory -Path $classes,$dex |Out-Null
    Run "$env:JAVA_HOME/bin/javac.exe" @('--release','8','-classpath',$platform,'-d',$classes,"$PSScriptRoot/Probe.java")
    Run "$tools/d8.bat" @('--min-api','26','--lib',$platform,'--output',$dex,"$classes/lab/garlic/tunprobe/Probe.class")
    $apk=Join-Path $work 'unsigned.apk'
    Run "$tools/aapt2.exe" @('link','-I',$platform,'--manifest',"$PSScriptRoot/AndroidManifest.xml",'-o',$apk)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive=[IO.Compression.ZipFile]::Open($apk,'Update')
    try {[IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive,"$dex/classes.dex",'classes.dex') |Out-Null}
    finally {$archive.Dispose()}
    $signed=Join-Path $work 'probe.apk'
    Run "$tools/apksigner.bat" @('sign','--ks',$DebugKeystore,'--ks-pass','pass:android','--out',$signed,$apk)
    Run "$env:ANDROID_HOME/platform-tools/adb.exe" @('-s',$Serial,'install','-r',$signed)
} finally {
    $target=[IO.Path]::GetFullPath($work.FullName)
    if ([IO.Path]::GetDirectoryName($target) -eq [IO.Path]::GetTempPath().TrimEnd('\')) {
        Remove-Item -Recurse -LiteralPath $target -Force
    }
}
