# Start pqc-gui and take a picture of its window on each tab, for the Microsoft
# Store listing. Tabs are found and pressed through Windows UI Automation, which
# the app supports, so no coordinates are guessed.
#   screenshots.ps1 -Exe path\to\pqc-gui.exe -Out folder
param(
  [Parameter(Mandatory)] [string] $Exe,
  [Parameter(Mandatory)] [string] $Out
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing, UIAutomationClient, UIAutomationTypes
Add-Type @'
using System; using System.Runtime.InteropServices;
public static class Win {
  [DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
  [DllImport("user32.dll")] public static extern bool SetCursorPos(int x, int y);
  [DllImport("user32.dll")] public static extern void mouse_event(uint f, uint dx, uint dy, uint d, UIntPtr e);
  [DllImport("user32.dll")] public static extern int GetSystemMetrics(int i);
}
'@
[void][Win]::SetProcessDPIAware()
New-Item -ItemType Directory -Path $Out -Force | Out-Null
$Out = (Resolve-Path $Out).Path

function Click([double]$x, [double]$y) {
  [void][Win]::SetCursorPos([int]$x, [int]$y)
  [Win]::mouse_event(2, 0, 0, 0, [UIntPtr]::Zero)   # left down
  [Win]::mouse_event(4, 0, 0, 0, [UIntPtr]::Zero)   # left up
}

$proc = Start-Process -FilePath $Exe -PassThru
Start-Sleep -Seconds 6
$proc.Refresh()
if ($proc.HasExited) { throw "pqc-gui exited with code $($proc.ExitCode)" }

$root = [System.Windows.Automation.AutomationElement]::RootElement
$cond = New-Object System.Windows.Automation.PropertyCondition ([System.Windows.Automation.AutomationElement]::ProcessIdProperty), $proc.Id
$win = $root.FindFirst([System.Windows.Automation.TreeScope]::Children, $cond)
if (-not $win) { throw 'could not find the window of pqc-gui' }
Write-Host "Window: $($win.Current.Name) $($win.Current.BoundingRectangle)"

function Shot([string]$name) {
  Start-Sleep -Milliseconds 800
  $r = $win.Current.BoundingRectangle
  $bmp = New-Object System.Drawing.Bitmap ([int]$r.Width), ([int]$r.Height)
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.CopyFromScreen([int]$r.X, [int]$r.Y, 0, 0, $bmp.Size)
  $g.Dispose()
  $bmp.Save((Join-Path $Out "$name.png"), [System.Drawing.Imaging.ImageFormat]::Png)
  $bmp.Dispose()
  Write-Host "Saved $name.png ($([int]$r.Width) x $([int]$r.Height))"
}

function Press([string]$name) {
  $all = $win.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
  foreach ($e in $all) {
    if ($e.Current.Name -eq $name -and -not $e.Current.IsOffscreen) {
      $r = $e.Current.BoundingRectangle
      Click ($r.X + $r.Width / 2) ($r.Y + $r.Height / 2)
      return $true
    }
  }
  return $false
}

Shot '1-encrypt'
foreach ($tab in 'Decrypt', 'Sign', 'Keys', 'Help') {
  if (Press $tab) { Shot ("{0}-{1}" -f (2 + [array]::IndexOf(@('Decrypt','Sign','Keys','Help'), $tab)), $tab.ToLower()) }
  else { Write-Host "::warning::could not find the $tab tab" }
}

# what the tree holds, in case the names need adjusting
$win.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition) |
  Select-Object -First 60 | ForEach-Object { "{0} | {1}" -f $_.Current.ControlType.ProgrammaticName, $_.Current.Name } |
  Out-File (Join-Path $Out 'tree.txt')

Stop-Process -Id $proc.Id -Force
