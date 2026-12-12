# Builds the slhcheck contract in WSL (see build.sh).
[CmdletBinding()]
param(
    [string] $Distro = 'Ubuntu-24.04'
)

$ErrorActionPreference = 'Stop'

& wsl.exe -d $Distro --cd $PSScriptRoot -- bash ./build.sh

if ($LASTEXITCODE -ne 0) {
    throw "slhcheck contract build failed with exit code $LASTEXITCODE."
}
