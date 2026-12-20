<#
.SYNOPSIS
  Signs the list of participating servers that every patched client downloads.

.DESCRIPTION
  Input is a plain text file with one server per line:

      host:port  https://where.its.data.lives/path   optional free text (the server's name)

  Blank lines and lines starting with # are ignored. Output is a signed text file (see common.h for the format):
  publish it at the address compiled into the patch (kListUrls in acoverlay.c). Every edit gets a higher SEQ, and
  a client never replaces a list with an older one. When -Seq is left out it is today's date as yyyymmdd00 or, if the file already at -Out has
  a higher SEQ, that plus one: so a fresh checkout or a different -Out path can never produce a SEQ that every installed client would
  ignore. A SEQ that is not above the file already at -Out, or is absurdly large, is refused.

  The data address must be https:// (the patch refuses anything else from this list).

.EXAMPLE
  .\tools\Sign-List.ps1 -KeyFile D:\keys\acoverlay-release.pem -Servers .\servers.list.txt -Out .\site\acoverlay\servers.signed
#>
param(
    [Parameter(Mandatory)][string]$KeyFile,
    [Parameter(Mandatory)][string]$Servers,
    [Parameter(Mandatory)][string]$Out,
    [int]$Seq = 0,
    [switch]$AllowHttp      # only for tests against a local server; the patch itself refuses http:// from the list
)
$ErrorActionPreference = 'Stop'

$lines = @()
foreach ($raw in Get-Content $Servers) {
    $t = $raw.Trim()
    if (-not $t -or $t.StartsWith('#')) { continue }
    $f = $t -split '\s+', 3
    if ($f.Count -lt 2) { throw "Line needs 'host:port https://url': $t" }
    if ($f[0] -notmatch '^[A-Za-z0-9.-]+:\d{1,5}$') { throw "Bad host:port: $($f[0])" }
    $scheme = if ($AllowHttp) { 'https?' } else { 'https' }
    if ($f[1] -notmatch "^${scheme}://[A-Za-z0-9.-]+(:\d{1,5})?(/[A-Za-z0-9._~/-]*)?`$") { throw "The data address must be https:// with a plain host and path: $($f[1])" }
    $lines += ('SERVER ' + ($f -join ' ').Trim())
}
if (-not $lines.Count) { throw 'No servers in the input.' }

$existing = 0
if (Test-Path $Out) {
    $m = [regex]::Match((Get-Content $Out -Raw), '(?m)^SEQ (\d+)\s*$')
    if ($m.Success) { $existing = [int]$m.Groups[1].Value }
}
if ($Seq -lt 1) { $Seq = [Math]::Max([int](Get-Date -Format 'yyyyMMdd') * 100, $existing + 1) }
if ($Seq -le $existing) { throw "SEQ $Seq is not above the $existing already in ${Out}: clients would ignore it." }
if ($Seq -gt 2140000000) { throw 'SEQ is absurdly large; refusing.' }

$body = "AC-OVERLAY-LIST 1`nSEQ $Seq`n" + ($lines -join "`n") + "`nEND $($lines.Count)`n"
$msg  = [Text.Encoding]::UTF8.GetBytes("ACOVERLAY-LIST-1`n" + $body)

$ec = [System.Security.Cryptography.ECDsa]::Create()
$ec.ImportFromPem((Get-Content $KeyFile -Raw))
$sig = $ec.SignData($msg, [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.DSASignatureFormat]::IeeeP1363FixedFieldConcatenation)
$hex = [BitConverter]::ToString($sig).Replace('-', '').ToLower()

$dir = Split-Path -Parent ([IO.Path]::GetFullPath($Out))
if ($dir) { New-Item -ItemType Directory -Force $dir | Out-Null }
[IO.File]::WriteAllText([IO.Path]::GetFullPath($Out), $body + "SIG $hex`n", (New-Object Text.UTF8Encoding($false)))
"list $Seq with $($lines.Count) server(s) written to $Out"
