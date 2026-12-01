#Requires -Version 5.0
# Builds UniInjector.exe (x64) and UniInjector.x86.exe (32-bit helper) with the
# C# compiler that ships with .NET Framework / Visual Studio, so no SDK is needed.

$ErrorActionPreference = "Stop"

$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$sourceFiles = @(
    (Join-Path $root "src\AssemblyInfo.cs"),
    (Join-Path $root "src\Native.cs"),
    (Join-Path $root "src\Injector.cs"),
    (Join-Path $root "src\PeImports.cs"),
    (Join-Path $root "src\ProcessList.cs"),
    (Join-Path $root "src\InjectDialog.cs"),
    (Join-Path $root "src\MainForm.cs"),
    (Join-Path $root "src\Program.cs")
)

function Find-Csc {
    $candidates = @()

    foreach ($programFiles in @($env:ProgramFiles, [Environment]::GetEnvironmentVariable('ProgramFiles(x86)'))) {
        if (-not $programFiles) { continue }
        $vsRoot = Join-Path $programFiles "Microsoft Visual Studio"
        if (Test-Path $vsRoot) {
            $candidates += Get-ChildItem -Path $vsRoot -Filter csc.exe -Recurse -ErrorAction SilentlyContinue |
                Where-Object { $_.FullName -like "*\Roslyn\*" } |
                Sort-Object FullName -Descending |
                ForEach-Object { $_.FullName }
        }
    }

    $candidates += (Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319\csc.exe")
    $candidates += (Join-Path $env:WINDIR "Microsoft.NET\Framework\v4.0.30319\csc.exe")

    foreach ($candidate in $candidates) {
        if (Test-Path $candidate) { return $candidate }
    }

    throw "csc.exe was not found. Install the .NET Framework 4.x targeting pack or the VS build tools."
}

function Find-ReferenceDirectory {
    $x86 = [Environment]::GetFolderPath('ProgramFilesX86')
    if ($x86) {
        $referenceAssemblies = Join-Path $x86 "Reference Assemblies\Microsoft\Framework\.NETFramework"
        foreach ($version in @("v4.8.1", "v4.8", "v4.7.2", "v4.7.1", "v4.7", "v4.6.2", "v4.6.1", "v4.6")) {
            $candidate = Join-Path $referenceAssemblies $version
            if (Test-Path (Join-Path $candidate "System.Windows.Forms.dll")) { return $candidate }
        }
    }

    $framework = Join-Path $env:WINDIR "Microsoft.NET\Framework64\v4.0.30319"
    if (Test-Path (Join-Path $framework "System.Windows.Forms.dll")) { return $framework }
    throw "Could not find .NET Framework reference assemblies."
}

$csc = Find-Csc
$referenceDirectory = Find-ReferenceDirectory
$output = Join-Path $root "bin"
if (-not (Test-Path $output)) { New-Item -ItemType Directory -Path $output | Out-Null }

$arguments = @(
    "/nologo",
    "/target:winexe",
    "/optimize+",
    ("/win32manifest:" + (Join-Path $root "src\app.manifest"))
)
foreach ($assembly in @("System.dll", "System.Core.dll", "System.Drawing.dll", "System.Windows.Forms.dll")) {
    $arguments += ("/r:" + (Join-Path $referenceDirectory $assembly))
}
$arguments += $sourceFiles

Write-Host "Compiler : $csc"
Write-Host "Framework: $referenceDirectory"

foreach ($target in @(@{ Platform = "x64"; Name = "UniInjector.exe" }, @{ Platform = "x86"; Name = "UniInjector.x86.exe" })) {
    $exe = Join-Path $output $target.Name
    $platformArgument = "/platform:" + $target.Platform
    & $csc ($arguments + @($platformArgument, "/out:$exe"))
    if ($LASTEXITCODE -ne 0) { throw "Compilation failed for $($target.Name) (exit code $LASTEXITCODE)." }
    Write-Host ("Built    : bin\{0}  ({1:N0} KB, {2})" -f $target.Name, ((Get-Item $exe).Length / 1KB), $target.Platform)
}
