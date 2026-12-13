param(
    [ValidateSet("Release", "Debug")]
    [string]$Config = "Release"
)

$ErrorActionPreference = "Stop"

$Root = $PSScriptRoot
$BuildDir = Join-Path $Root "build"

$VcVars = "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
if (-not (Test-Path $VcVars)) {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path $vswhere) {
        $vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if ($vsPath) {
            $VcVars = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
        }
    }
}

$CmakeExe = "C:\Program Files\Microsoft Visual Studio\18\Community\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe"
if (-not (Test-Path $CmakeExe)) {
    $cmd = Get-Command cmake.exe -ErrorAction SilentlyContinue
    if ($cmd) {
        $CmakeExe = $cmd.Source
    } else {
        throw "cmake.exe not found."
    }
}

if (-not (Test-Path $VcVars)) {
    throw "vcvars64.bat not found."
}

$CmdLine = "`"$VcVars`" && `"$CmakeExe`" -S `"$Root`" -B `"$BuildDir`" -G `"NMake Makefiles`" -DCMAKE_BUILD_TYPE=$Config && `"$CmakeExe`" --build `"$BuildDir`""
cmd.exe /c $CmdLine
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

Copy-Item -Path (Join-Path $Root "proxychains.conf") -Destination (Join-Path $BuildDir "bin\proxychains2.conf") -Force
Write-Host "Build succeeded. Output in $BuildDir\bin"
