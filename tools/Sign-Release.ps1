<#
.SYNOPSIS
  Signs a patch DLL release and writes the files a server publishes.

.DESCRIPTION
  A signature covers the release's VERSION and the SHA-256 of the DLL, so a signed DLL cannot be passed off as a
  different version. Output: <OutDir>\acoverlay.dll, version.txt and acoverlay.sig (128 hex digits). Servers serve
  those three (ACE: the ClientPatch folder; static hosting: see PROTOCOL.md).

  The version must be the same number the DLL was built with (ACOVERLAY_VERSION in acoverlay.c, see build.cmd).

.EXAMPLE
  .\tools\Sign-Release.ps1 -KeyFile D:\keys\acoverlay-release.pem -Dll .\acoverlay.dll -Version 6 -OutDir .\ClientPatch
#>
param(
    [Parameter(Mandatory)][string]$KeyFile,
    [Parameter(Mandatory)][string]$Dll,
    [Parameter(Mandatory)][int]$Version,
    [Parameter(Mandatory)][string]$OutDir
)
$ErrorActionPreference = 'Stop'
if ($Version -lt 1) { throw 'Version must be 1 or more.' }

$ec = [System.Security.Cryptography.ECDsa]::Create()
$ec.ImportFromPem((Get-Content $KeyFile -Raw))

$bytes = [IO.File]::ReadAllBytes((Resolve-Path $Dll))
$hash  = [System.Security.Cryptography.SHA256]::HashData($bytes)
# the signed message: "ACOVERLAY-PATCH-1\n" + version (4 bytes, little endian) + SHA-256 of the DLL
$msg = [Text.Encoding]::ASCII.GetBytes("ACOVERLAY-PATCH-1`n") + [BitConverter]::GetBytes([int]$Version) + $hash
$sig = $ec.SignData($msg, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.DSASignatureFormat]::IeeeP1363FixedFieldConcatenation)
if ($sig.Length -ne 64) { throw "unexpected signature size $($sig.Length)" }
$hex = [BitConverter]::ToString($sig).Replace('-', '').ToLower()

New-Item -ItemType Directory -Force $OutDir | Out-Null
$target = Join-Path $OutDir 'acoverlay.dll'
if ((Resolve-Path $Dll).Path -ne (Resolve-Path $target -ErrorAction SilentlyContinue).Path) { Copy-Item $Dll $target -Force }
Set-Content (Join-Path $OutDir 'version.txt') -Value $Version -Encoding ascii -NoNewline
Set-Content (Join-Path $OutDir 'acoverlay.sig') -Value $hex -Encoding ascii -NoNewline

"version   : $Version"
"sha256    : $([BitConverter]::ToString($hash).Replace('-','').ToLower())"
"signature : $hex"
"written to: $OutDir"
