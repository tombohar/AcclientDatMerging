<#
.SYNOPSIS
  Builds, tests and signs a release, and writes the files to publish.

.DESCRIPTION
  1. checks that releasekey.h is the public half of -KeyFile (a release signed with a different key would be refused
     by every installed patch),
  2. builds the loader and logic (deterministic), the test builds, and runs both test suites,
  3. signs the logic (Sign-Release.ps1),
  4. builds setup.exe with -ServersFile inside it,
  5. writes everything plus SHA256SUMS to -OutDir.

.EXAMPLE
  .\tools\Make-Release.ps1 -KeyFile D:\keys\acoverlay-release.pem -Version 8 -ServersFile .\tools\servers.generic.txt -OutDir .\release-v8
#>
param(
    [Parameter(Mandatory)][string]$KeyFile,
    [Parameter(Mandatory)][int]$Version,
    [Parameter(Mandatory)][string]$ServersFile,
    [Parameter(Mandatory)][string]$OutDir,
    [string]$ListSource = '',        # the participating-servers list to sign and carry in setup.exe (default servers\servers.list.txt)
    [switch]$SkipTests
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
Set-Location $root

# 1. the key in releasekey.h must be the one that signs
$ec = [System.Security.Cryptography.ECDsa]::Create(); $ec.ImportFromPem((Get-Content $KeyFile -Raw))
$p = $ec.ExportParameters($false)
$blob = [byte[]]@(0x45, 0x43, 0x53, 0x31, 0x20, 0, 0, 0) + $p.Q.X + $p.Q.Y
$want = ($blob | ForEach-Object { '0x{0:x2}' -f $_ }) -join ', '
$have = ([regex]::Matches((Get-Content releasekey.h -Raw), '0x[0-9a-f]{2}') | ForEach-Object { $_.Value }) -join ', '
if ($want -ne $have) { throw 'releasekey.h is not the public key of this private key. Refusing to build a release nobody could install.' }

# 2. build and test
$env:ACOVERLAY_VERSION = $Version
cmd /c ".\build.cmd"; if ($LASTEXITCODE) { throw 'build failed' }
if (-not $SkipTests) {
    cmd /c ".\tests\build-tests.cmd"; if ($LASTEXITCODE) { throw 'test build failed' }
    python tests\run_tests.py; if ($LASTEXITCODE) { throw 'run_tests.py failed' }
    cmd /c ".\installer\build.cmd $root\tests\servers.test.txt $root\installer\setup-test.exe test"; if ($LASTEXITCODE) { throw 'test installer build failed' }
    python tests\test_installer.py; if ($LASTEXITCODE) { throw 'test_installer.py failed' }
}

# 3. sign, 4. installer, 5. publish folder
New-Item -ItemType Directory -Force $OutDir | Out-Null
& "$PSScriptRoot\Sign-Release.ps1" -KeyFile $KeyFile -Dll "$root\acoverlay.dll" -Version $Version -OutDir "$OutDir\ClientPatch"
$sv = (Resolve-Path $ServersFile).Path
if (-not $ListSource) { $ListSource = "$root\servers\servers.list.txt" }
& "$PSScriptRoot\Sign-List.ps1" -KeyFile $KeyFile -Servers $ListSource -Out "$OutDir\servers.signed"
cmd /c ".\installer\build.cmd $sv $OutDir\setup.exe - $OutDir\servers.signed"; if ($LASTEXITCODE) { throw 'installer build failed' }
Copy-Item "$root\zlib1.dll" $OutDir -Force
Copy-Item $sv "$OutDir\servers.txt" -Force
Push-Location $OutDir
Get-ChildItem -Recurse -File | Where-Object Name -ne 'SHA256SUMS' | ForEach-Object { '{0}  {1}' -f (Get-FileHash $_.FullName).Hash.ToLower(), (Resolve-Path -Relative $_.FullName).TrimStart('.\').Replace('\', '/') } | Set-Content SHA256SUMS -Encoding ascii
Pop-Location
"release v$Version written to $OutDir"
Get-Content "$OutDir\SHA256SUMS"
