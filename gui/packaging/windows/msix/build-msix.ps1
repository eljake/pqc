# Build the Microsoft Store package (.msix) of pqc-gui.
#
#   build-msix.ps1 -Exe path\to\pqc-gui.exe -Out dist `
#       -IdentityName <Package/Identity/Name> -Publisher "CN=..." `
#       -PublisherDisplayName <name> [-Version 0.9.9]
#
# The identity values are on the app's "Product identity" page in Partner Center,
# and the Store only accepts a package whose identity matches them. The package
# is NOT signed: the Store signs it. To try it on your own computer, sign a copy
# (see the store workflow).
param(
  [Parameter(Mandatory)] [string] $Exe,
  [Parameter(Mandatory)] [string] $Out,
  [Parameter(Mandatory)] [string] $IdentityName,
  [Parameter(Mandatory)] [string] $Publisher,
  [Parameter(Mandatory)] [string] $PublisherDisplayName,
  [string] $Version
)
$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Resolve-Path (Join-Path $here '..\..\..\..')

if (-not $Version) {
  $line = Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version = "(.*)"' | Select-Object -First 1
  $Version = $line.Matches.Groups[1].Value
}
if ($Version -notmatch '^\d+\.\d+\.\d+$') { throw "expected a version like 1.2.3, got '$Version'" }
# The Store wants four numbers and keeps the last one for itself.
$Version4 = "$Version.0"

$stage = Join-Path ([IO.Path]::GetTempPath()) ("pqc-msix-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $stage | Out-Null
Copy-Item $Exe (Join-Path $stage 'pqc-gui.exe')
Copy-Item (Join-Path $here 'Assets') (Join-Path $stage 'Assets') -Recurse
Copy-Item (Join-Path $root 'LICENSE') (Join-Path $stage 'LICENSE.txt')
Copy-Item (Join-Path $root 'PRIVACY.md') (Join-Path $stage 'PRIVACY.md')

# fill in the manifest (XML-escaped, since a publisher name holds commas and may hold &)
$esc = { param($t) [Security.SecurityElement]::Escape($t) }
$manifest = Get-Content (Join-Path $here 'AppxManifest.xml.in') -Raw
$manifest = $manifest.Replace('@IDENTITY_NAME@', (& $esc $IdentityName)).
  Replace('@PUBLISHER@', (& $esc $Publisher)).
  Replace('@PUBLISHER_DISPLAY_NAME@', (& $esc $PublisherDisplayName)).
  Replace('@VERSION@', $Version4)
[IO.File]::WriteAllText((Join-Path $stage 'AppxManifest.xml'), $manifest, (New-Object Text.UTF8Encoding $false))

# makeappx comes with the Windows SDK
$makeappx = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\makeappx.exe' -ErrorAction SilentlyContinue |
  Sort-Object { [version]$_.Directory.Parent.Name } -Descending | Select-Object -First 1
if (-not $makeappx) { throw 'makeappx.exe not found: install the Windows 10/11 SDK' }

New-Item -ItemType Directory -Path $Out -Force | Out-Null
$msix = Join-Path (Resolve-Path $Out) "pqc-gui-v$Version-x86_64-windows.msix"
& $makeappx.FullName pack /d $stage /p $msix /o
if ($LASTEXITCODE -ne 0) { throw "makeappx failed ($LASTEXITCODE)" }
Remove-Item $stage -Recurse -Force
Write-Host "Built $msix (identity $IdentityName, version $Version4)"
$msix
