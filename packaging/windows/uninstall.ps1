# Creakboard per-user uninstall for Windows. No admin.
# Removes the program under %LOCALAPPDATA%\Creakboard\app, the launchers and the Start-menu/desktop shortcuts.
# -All also removes reports, baseline, the licence key and config. Python, if setup installed it, is left in place
# (remove it from Windows Settings > Apps if you want it gone).
# -Gui (the Start-menu "Uninstall Creakboard" shortcut, through CreakboardSetup.exe --uninstall): asks in a window,
# and asks whether to delete the records too. Without -Gui, -Yes is required.
#Requires -Version 5.1
param(
    [switch]$Yes,
    [switch]$All,
    [switch]$Gui
)

$ErrorActionPreference = "Stop"

if ($Gui) {
    Add-Type -AssemblyName System.Windows.Forms
    $mb = [System.Windows.Forms.MessageBox]
    # an invisible top-most owner, so the questions are never hidden behind other windows (2026-10-30)
    $script:owner = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true; ShowInTaskbar = $false; Opacity = 0; StartPosition = "CenterScreen" }
    $script:owner.Show(); $script:owner.Activate()
    $a = $mb::Show($script:owner, "Remove Creakboard from this user account?", "Uninstall Creakboard", "YesNo", "Question")
    if ($a -ne "Yes") { exit 2 }
    $b = $mb::Show($script:owner, ("Also delete Creakboard's records on this computer: your baseline, reports, settings and your " +
                    "subscription key?`r`n`r`nChoose No to keep them for a later reinstall."), "Uninstall Creakboard", "YesNo", "Question")
    $All = ($b -eq "Yes")
    $Yes = $true
}

if (-not $Yes) {
    Write-Host "Creakboard uninstall: pass -Yes to remove the program from this user account."
    exit 2
}

$local = $env:LOCALAPPDATA
if (-not $local) { throw "LOCALAPPDATA is not set." }
$data = Join-Path $local "Creakboard"
$appRoot = Join-Path $data "app"
$uninst = Join-Path $data "uninstall.ps1"
$setupCopy = Join-Path $data "CreakboardSetup.exe"

foreach ($lnk in @((Join-Path ([Environment]::GetFolderPath("Programs")) "Creakboard.lnk"),
                   (Join-Path ([Environment]::GetFolderPath("Programs")) "Uninstall Creakboard.lnk"),
                   (Join-Path ([Environment]::GetFolderPath("Desktop")) "Creakboard.lnk"))) {
    if (Test-Path -LiteralPath $lnk) { Remove-Item -LiteralPath $lnk -Force }
}
if (Test-Path -LiteralPath $appRoot) { Remove-Item -LiteralPath $appRoot -Recurse -Force }
$arp = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Creakboard"     # the Installed apps entry
if (Test-Path -LiteralPath $arp) { Remove-Item -LiteralPath $arp -Recurse -Force }
foreach ($f in @("creakboard.cmd", "creakboard_gui.pyw", "creakboard.ico", "ui.log")) {
    $p = Join-Path $data $f
    if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force }
}

if ($All) {
    $cfg = Join-Path $env:APPDATA "Creakboard"
    if ($cfg -and (Test-Path -LiteralPath $cfg)) { Remove-Item -LiteralPath $cfg -Recurse -Force }
    Get-ChildItem -LiteralPath $data -Force -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -ne $setupCopy -and $_.Name -notlike ".setup-staging-*" } |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }
} else {
    if (Test-Path -LiteralPath $uninst) { Remove-Item -LiteralPath $uninst -Force }
}

if ($Gui) {
    [System.Windows.Forms.MessageBox]::Show($script:owner, "Creakboard was removed from this user account.", "Uninstall Creakboard", "OK", "Information") | Out-Null
} else {
    Write-Host "Creakboard was removed from this user account."
}

# CreakboardSetup.exe may be the program running this; delete it (and, with -All, the folder) a few seconds after this
# script ends (Grok 10-30: started only after the dialog above is closed, so the running image is never the target).
if (Test-Path -LiteralPath $setupCopy) {
    $cmdExe = Join-Path ([Environment]::SystemDirectory) "cmd.exe"
    $tail = if ($All) { " & rmdir /s /q `"$data`"" } else { "" }
    Start-Process -FilePath $cmdExe -WindowStyle Hidden -ArgumentList @(
        "/c", "ping -n 6 127.0.0.1 >nul & del /f /q `"$setupCopy`" & del /f /q `"$uninst`"$tail")
}
