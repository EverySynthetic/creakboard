# Creakboard per-user installer for Windows, with its own window (2026-10-30: Windows people get a window, not a console).
# No admin. Creakboard itself does not touch services, scheduled tasks, Wi-Fi or the registry. If Python has to be
# installed, Python's own installer adds its usual per-user entries (its uninstaller, file types); PATH is left alone.
# creakboard fix still refuses on Windows.
# Started by CreakboardSetup.exe (hidden console):  install.ps1 -WheelPath <wheel> -SetupExe <its own path> -IconPath <ico>
# What it does, in order:
#   1. finds Python 3.11 or newer; if there is none, installs Python 3.12 for this user only: winget first, else the
#      python.org installer, which is run only when Windows says its signature is valid and from the Python Software Foundation
#   2. checks the bundled wheel against the sha256 below, unpacks it to %LOCALAPPDATA%\Creakboard\app\<version>
#   3. writes creakboard.cmd (for the command line) and creakboard_gui.pyw (the window), Start-menu shortcuts
#      (Creakboard, Uninstall Creakboard) and, if ticked, a desktop shortcut
#   4. sets daily update checks on or off as ticked, and offers to open Creakboard
# Placeholders @VERSION@ @WHEEL@ @SHA256@ are filled by packaging/windows/build.py.
#Requires -Version 5.1
param(
    [Parameter(Mandatory = $true)]
    [string]$WheelPath,
    [string]$SetupExe = "",
    [string]$IconPath = ""
)

$ErrorActionPreference = "Stop"
$Version = "@VERSION@"
$WheelName = "@WHEEL@"
$WantSha = "@SHA256@"
$PyVersion = "3.12.10"
$PyUrl = "https://www.python.org/ftp/python/$PyVersion/python-$PyVersion-amd64.exe"

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$FreePaid = @(
    "FREE, FOREVER: THE WHOLE PROGRAM. CHECKS FOR HOLES BEING ACTIVELY EXPLOITED REACH YOU THE SAME DAY.",
    "EVERY OTHER NEW CHECK REACHES THE FREE FEED 30 DAYS AFTER SUBSCRIBERS GET IT.",
    "PERSONAL: `$5 A MONTH OR `$50 A YEAR, ONE COMPUTER. EVERY NEW CHECK THE DAY IT'S VERIFIED, PLUS EMAIL SUPPORT.",
    "SHOP: `$15 A MONTH, UP TO 10 OF YOUR SHOP'S COMPUTERS, PLUS 7-DAY REPAIR SEATS FOR CUSTOMER COMPUTERS.",
    "SUBSCRIBE FROM INSIDE CREAKBOARD (THE SUBSCRIBE BUTTON) OR AT EVERYSYNTHETIC.ORG/CREAKBOARD. YOUR KEY ARRIVES BY EMAIL: PASTE IT INTO CREAKBOARD.",
    "CANCEL ANY TIME: YOU KEEP PAID UPDATES TO THE END OF THE PERIOD YOU PAID FOR, AND CREAKBOARD KEEPS WORKING EITHER WAY."
) -join "`r`n`r`n"

# ------------------------------------------------------------------ the window
$form = New-Object System.Windows.Forms.Form
$form.Text = "Creakboard $Version Setup"
$form.ClientSize = New-Object System.Drawing.Size(620, 600)
$form.FormBorderStyle = "FixedDialog"
$form.MaximizeBox = $false
$form.StartPosition = "CenterScreen"
$form.Font = New-Object System.Drawing.Font("Segoe UI", 10)
$form.BackColor = [System.Drawing.Color]::White
# 2026-10-30 (Eli's first real run: setup ran with no window): shown exactly the way Echo Bloom's working wizard is
# (-STA, no -NonInteractive, Application.Run), on top and activated until the install finishes.
$form.TopMost = $true
$form.ShowInTaskbar = $true
$form.Add_Shown({ $form.Activate(); $form.BringToFront() })
if ($IconPath -and (Test-Path -LiteralPath $IconPath -PathType Leaf)) {
    try { $form.Icon = New-Object System.Drawing.Icon($IconPath) } catch { }
}

function New-Label([string]$text, [int]$y, [int]$h, [bool]$bold = $false, [float]$size = 10) {
    $l = New-Object System.Windows.Forms.Label
    $l.Text = $text
    $l.Location = New-Object System.Drawing.Point(24, $y)
    $l.Size = New-Object System.Drawing.Size(572, $h)
    $style = if ($bold) { [System.Drawing.FontStyle]::Bold } else { [System.Drawing.FontStyle]::Regular }
    $l.Font = New-Object System.Drawing.Font("Segoe UI", $size, $style)
    $form.Controls.Add($l)
    return $l
}

$title = New-Label "Install Creakboard" 16 34 $true 15
$intro = New-Label ("Creakboard shows what changed on this computer since you last looked: new programs that start by " +
    "themselves, new open network ports, new AI tools and plug-ins, and known holes in software you have. " +
    "It only reads. It installs for you alone (no administrator), and everything stays on this computer.") 56 70
# The plans text scrolls: as a fixed Label it was cut off mid-sentence on Windows 11 (0.6.4 VM run, 2026-11-04).
$plans = New-Object System.Windows.Forms.TextBox
$plans.Multiline = $true
$plans.ReadOnly = $true
$plans.ScrollBars = "Vertical"
$plans.BorderStyle = "None"
$plans.TabStop = $false
$plans.BackColor = [System.Drawing.Color]::White
$plans.Text = $FreePaid
$plans.Location = New-Object System.Drawing.Point(24, 132)
$plans.Size = New-Object System.Drawing.Size(572, 270)
$plans.Font = New-Object System.Drawing.Font("Segoe UI", 9.5, [System.Drawing.FontStyle]::Bold)
$form.Controls.Add($plans)
$plans.Add_GotFocus({ $plans.SelectionLength = 0 })
$chkUpd = New-Object System.Windows.Forms.CheckBox
$chkUpd.Text = "Check everysynthetic.org once a day for new threat checks (recommended)"
$chkUpd.Checked = $true
$chkUpd.Location = New-Object System.Drawing.Point(24, 410)
$chkUpd.Size = New-Object System.Drawing.Size(572, 26)
$form.Controls.Add($chkUpd)
$updNote = New-Label "It fetches one signed file and sends nothing about you (our web host sees your IP address)." 436 22 $false 9
$chkDesk = New-Object System.Windows.Forms.CheckBox
$chkDesk.Text = "Put a Creakboard icon on the desktop"
$chkDesk.Checked = $true
$chkDesk.Location = New-Object System.Drawing.Point(24, 464)
$chkDesk.Size = New-Object System.Drawing.Size(572, 26)
$form.Controls.Add($chkDesk)

$status = New-Label "" 410 120
$status.Visible = $false

$btnGo = New-Object System.Windows.Forms.Button
$btnGo.Text = "Install"
$btnGo.Location = New-Object System.Drawing.Point(376, 540)
$btnGo.Size = New-Object System.Drawing.Size(220, 40)
$btnGo.Font = New-Object System.Drawing.Font("Segoe UI", 10.5, [System.Drawing.FontStyle]::Bold)
$form.Controls.Add($btnGo)
$form.AcceptButton = $btnGo
$btnClose = New-Object System.Windows.Forms.Button
$btnClose.Text = "Cancel"
$btnClose.Location = New-Object System.Drawing.Point(24, 540)
$btnClose.Size = New-Object System.Drawing.Size(140, 40)
$form.Controls.Add($btnClose)
$btnClose.Add_Click({ $form.Close() })

$script:lines = New-Object System.Collections.Generic.List[string]
function Say([string]$text) {
    $script:lines.Add($text)
    $status.Text = ($script:lines | Select-Object -Last 6) -join "`r`n"
    [System.Windows.Forms.Application]::DoEvents()
}

# Wait for a process while the window stays alive.
function Wait-Quietly($proc) {
    $null = $proc.Handle    # without holding the handle, PowerShell 5.1 can lose the exit code
    while (-not $proc.HasExited) {
        [System.Windows.Forms.Application]::DoEvents()
        Start-Sleep -Milliseconds 150
    }
    return $proc.ExitCode
}

# ------------------------------------------------------------------ Python
function Find-Python {
    $cands = New-Object System.Collections.Generic.List[object]
    foreach ($c in @(@{ Cmd = "py"; Args = @("-3") }, @{ Cmd = "python"; Args = @() }, @{ Cmd = "python3"; Args = @() })) {
        $cmd = Get-Command $c.Cmd -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Source -notmatch '\\WindowsApps\\') { $cands.Add(@{ Exe = $cmd.Source; Args = $c.Args }) }
    }
    $own = Join-Path $env:LOCALAPPDATA "Programs\Python"
    if (Test-Path -LiteralPath $own) {
        Get-ChildItem -LiteralPath $own -Directory -Filter "Python3*" | Sort-Object Name -Descending | ForEach-Object {
            $exe = Join-Path $_.FullName "python.exe"
            if (Test-Path -LiteralPath $exe -PathType Leaf) { $cands.Add(@{ Exe = $exe; Args = @() }) }
        }
    }
    foreach ($c in $cands) {
        try {
            $out = & $c.Exe @($c.Args + @("-I", "-c", "import sys; print(sys.executable) if sys.version_info >= (3, 11) else sys.exit(1)")) 2>$null
            if ($LASTEXITCODE -eq 0 -and $out) {
                $real = ([string]($out | Select-Object -Last 1)).Trim()
                if ($real -and (Test-Path -LiteralPath $real -PathType Leaf)) { return $real }
            }
        } catch { }
    }
    return $null
}

function Install-Python([string]$data) {
    $winget = Get-Command winget -ErrorAction SilentlyContinue
    if ($winget) {
        Say "Installing Python $($PyVersion.Substring(0, 4)) for you with winget (this can take a few minutes)..."
        try {
            $p = Start-Process -FilePath $winget.Source -WindowStyle Hidden -PassThru -ArgumentList @(
                "install", "--id", "Python.Python.3.12", "--exact", "--scope", "user", "--silent",
                "--accept-package-agreements", "--accept-source-agreements", "--disable-interactivity")
            [void](Wait-Quietly $p)
        } catch { }
        $py = Find-Python
        if ($py) { return $py }
    }
    Say "Downloading Python $PyVersion from python.org..."
    $tmp = Join-Path $data (".python-$PyVersion-" + [guid]::NewGuid().ToString("n") + ".exe")
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $wc = New-Object System.Net.WebClient
        $task = $wc.DownloadFileTaskAsync($PyUrl, $tmp)
        $deadline = (Get-Date).AddMinutes(10)
        while (-not $task.IsCompleted) {
            if ((Get-Date) -gt $deadline) { $wc.CancelAsync(); throw "the Python download did not finish in 10 minutes" }
            [System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 150
        }
        if ($task.IsFaulted) { throw $task.Exception.InnerException }
        $sig = Get-AuthenticodeSignature -LiteralPath $tmp
        $who = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "" }
        if ($sig.Status -ne "Valid" -or $who -notmatch 'O="?Python Software Foundation') {
            throw "the Python installer's signature is not valid ($($sig.Status)); it was not run"
        }
        Say "Installing Python $PyVersion for you (no administrator)..."
        $p = Start-Process -FilePath $tmp -WindowStyle Hidden -PassThru -ArgumentList @(
            "/quiet", "InstallAllUsers=0", "PrependPath=0", "Include_test=0", "Include_launcher=0", "Shortcuts=0")
        $code = Wait-Quietly $p
        if ($code -ne 0) { throw "the Python installer stopped with code $code" }
    } finally {
        if (Test-Path -LiteralPath $tmp) { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }
    }
    return Find-Python
}

# ------------------------------------------------------------------ install
function Install-Creakboard {
    if ($env:OS -ne "Windows_NT") { throw "this installer is for Windows." }
    $local = $env:LOCALAPPDATA
    if (-not $local) { throw "LOCALAPPDATA is not set." }
    $data = Join-Path $local "Creakboard"
    New-Item -ItemType Directory -Force -Path $data | Out-Null
    if ((Get-Item -LiteralPath $data -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "$data is a link to somewhere else; refusing to install into it."
    }
    $wheel = [System.IO.Path]::GetFullPath($WheelPath)
    if (-not (Test-Path -LiteralPath $wheel -PathType Leaf)) { throw "wheel not found: $wheel" }

    Say "Looking for Python 3.11 or newer..."
    $py = Find-Python
    if (-not $py) { $py = Install-Python $data }
    if (-not $py) {
        throw ("Python 3.11 or newer could not be installed automatically. Install it from python.org " +
               "(tick 'Add python.exe to PATH'), then run this setup again.")
    }
    Say "Python: $py"
    $pyw = Join-Path (Split-Path -Parent $py) "pythonw.exe"
    if (-not (Test-Path -LiteralPath $pyw -PathType Leaf)) { $pyw = $py }

    Say "Checking the Creakboard program against its published checksum..."
    $got = & $py -I -c "import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" $wheel
    if ($got -ne $WantSha) { throw "the program does not match the published checksum (got $got). Nothing was installed." }

    Say "Unpacking Creakboard $Version..."
    $app = Join-Path $data "app\$Version"
    $stage = Join-Path $data (".unpack-" + [guid]::NewGuid().ToString("n"))
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    try {
        & $py -I -c @"
import os, sys, zipfile
wheel, dest = sys.argv[1], os.path.realpath(sys.argv[2])
with zipfile.ZipFile(wheel) as z:
    for name in z.namelist():
        target = os.path.realpath(os.path.join(dest, name))
        if not (target == dest or target.startswith(dest + os.sep)):
            sys.exit('unsafe path in the wheel: ' + name)
    z.extractall(dest)
if not os.path.isfile(os.path.join(dest, 'sentinel_watch', 'scan.py')):
    sys.exit('the wheel does not contain the Creakboard program')
if not os.path.isfile(os.path.join(dest, 'sentinel_watch', 'winwatch.py')):
    sys.exit('the wheel does not contain the Windows collector')
"@ $wheel $stage
        if ($LASTEXITCODE -ne 0) { throw "could not unpack the program." }
        New-Item -ItemType Directory -Force -Path (Join-Path $data "app") | Out-Null
        if (Test-Path -LiteralPath $app) { Remove-Item -LiteralPath $app -Recurse -Force }
        Move-Item -LiteralPath $stage -Destination $app
        $stage = $null
    } finally {
        if ($stage -and (Test-Path -LiteralPath $stage)) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
    }
    Get-ChildItem -LiteralPath (Join-Path $data "app") -Directory | Where-Object { $_.Name -ne $Version } |
        ForEach-Object { Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue }

    Say "Writing the launchers and shortcuts..."
    $launcher = Join-Path $data "creakboard.cmd"
    $appEsc = $app.Replace("%", "%%")
    $pyEsc = $py.Replace("%", "%%")
    @(
        "@echo off",
        "rem Creakboard $Version command-line launcher. -I: ignore PYTHONPATH and the user site.",
        "setlocal",
        "`"$pyEsc`" -I -c `"import sys; sys.argv[0] = 'creakboard'; sys.path.insert(0, sys.argv.pop(1)); from sentinel_watch.scan import main; sys.exit(main())`" `"$appEsc`" %*"
    ) | Set-Content -LiteralPath $launcher -Encoding Ascii

    # The window: pythonw (no console) runs creakboard ui, which stops by itself 10 minutes after its page is closed.
    $gui = Join-Path $data "creakboard_gui.pyw"
    @(
        "# Creakboard ${Version}: the Start-menu shortcut runs this with pythonw.exe (no console window).",
        "import os, sys",
        "APP = r`"$app`"",
        "try:",
        "    _log = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ui.log'), 'a', encoding='utf-8', buffering=1)",
        "    sys.stdout = sys.stderr = _log",
        "except OSError:",
        "    pass",
        "sys.path.insert(0, APP)",
        "sys.argv = ['creakboard']",
        "from sentinel_watch.scan import main",
        "sys.exit(main(['ui', '--exit-when-idle', '10']))"
    ) | Set-Content -LiteralPath $gui -Encoding UTF8

    $uninstSrc = Join-Path $PSScriptRoot "uninstall.ps1"
    if (Test-Path -LiteralPath $uninstSrc -PathType Leaf) {
        Copy-Item -LiteralPath $uninstSrc -Destination (Join-Path $data "uninstall.ps1") -Force
    }
    $ico = Join-Path $data "creakboard.ico"
    if ($IconPath -and (Test-Path -LiteralPath $IconPath -PathType Leaf)) { Copy-Item -LiteralPath $IconPath -Destination $ico -Force }
    $setupCopy = Join-Path $data "CreakboardSetup.exe"
    if ($SetupExe -and (Test-Path -LiteralPath $SetupExe -PathType Leaf) -and
            ([System.IO.Path]::GetFullPath($SetupExe) -ne [System.IO.Path]::GetFullPath($setupCopy))) {
        Copy-Item -LiteralPath $SetupExe -Destination $setupCopy -Force
    }

    $shell = New-Object -ComObject WScript.Shell
    function Make-Shortcut([string]$where, [string]$target, [string]$arguments, [string]$desc) {
        $l = $shell.CreateShortcut($where)
        $l.TargetPath = $target
        $l.Arguments = $arguments
        $l.WorkingDirectory = $data
        $l.Description = $desc
        if (Test-Path -LiteralPath $ico) { $l.IconLocation = "$ico,0" }
        $l.Save()
    }
    $programs = [Environment]::GetFolderPath("Programs")
    $guiArgs = "-I `"$gui`""
    Make-Shortcut (Join-Path $programs "Creakboard.lnk") $pyw $guiArgs "Creakboard: what changed on this computer"
    if (Test-Path -LiteralPath $setupCopy) {
        Make-Shortcut (Join-Path $programs "Uninstall Creakboard.lnk") $setupCopy "--uninstall" "Remove Creakboard from this user account"
        # Settings > Installed apps lists Creakboard (per user, no administrator). It was missing there (0.6.4 VM run).
        $arp = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\Creakboard"
        New-Item -Path $arp -Force | Out-Null
        $vals = @{ DisplayName = "Creakboard"; DisplayVersion = $Version; Publisher = "Donald Mellinger (EverySynthetic)";
                   UninstallString = "`"$setupCopy`" --uninstall"; InstallLocation = $data; URLInfoAbout = "https://everysynthetic.org/creakboard" }
        if (Test-Path -LiteralPath $ico) { $vals["DisplayIcon"] = "$ico,0" }
        foreach ($k in $vals.Keys) { New-ItemProperty -Path $arp -Name $k -Value $vals[$k] -PropertyType String -Force | Out-Null }
        New-ItemProperty -Path $arp -Name NoModify -Value 1 -PropertyType DWord -Force | Out-Null
        New-ItemProperty -Path $arp -Name NoRepair -Value 1 -PropertyType DWord -Force | Out-Null
    }
    $desk = Join-Path ([Environment]::GetFolderPath("Desktop")) "Creakboard.lnk"
    if ($chkDesk.Checked) {
        Make-Shortcut $desk $pyw $guiArgs "Creakboard: what changed on this computer"
    } elseif (Test-Path -LiteralPath $desk) {
        Remove-Item -LiteralPath $desk -Force
    }

    $setting = if ($chkUpd.Checked) { "on" } else { "off" }
    Say "Daily update checks: $setting"
    & $py -I -c "import sys; sys.argv[0] = 'creakboard'; sys.path.insert(0, sys.argv.pop(1)); from sentinel_watch.scan import main; sys.exit(main())" $app updates $setting | Out-Null

    return @{ Pyw = $pyw; Gui = $gui }
}

# ------------------------------------------------------------------ the three steps: explain, install, done
$script:result = $null
$script:exitCode = 2       # 0 installed, 2 closed before installing, 3 failed (the window said why)
$script:busy = $false
$form.Add_FormClosing({ param($s, $e) if ($script:busy) { $e.Cancel = $true } })
$btnGo.Add_Click({
    if ($script:busy) { return }      # a click queued while DoEvents pumped messages must not start a second install
    if ($script:result) {
        Start-Process -FilePath $script:result.Pyw -ArgumentList @("-I", "`"$($script:result.Gui)`"") -WindowStyle Hidden
        $form.Close()
        return
    }
    $script:busy = $true
    $btnGo.Enabled = $false
    $btnClose.Enabled = $false
    $chkUpd.Visible = $false; $updNote.Visible = $false; $chkDesk.Visible = $false
    $status.Visible = $true
    $title.Text = "Installing Creakboard..."
    try {
        $script:result = Install-Creakboard
        $script:exitCode = 0
        $title.Text = "Creakboard is installed"
        $intro.Text = ("Open it any time from the Start menu (Creakboard)" + $(if ($chkDesk.Checked) { " or the desktop icon" } else { "" }) +
            ". It opens in your web browser; the page is served by this computer only and closes itself after you close the page. " +
            "The first time, press `"Take a baseline now`": later checks show what changed since then.")
        Say "Done."
        $btnGo.Text = "Open Creakboard"
        $btnClose.Text = "Close"
        $form.TopMost = $false     # the browser opens next; don't sit on top of it
    } catch {
        $script:exitCode = 3
        $title.Text = "Creakboard was not installed"
        Say ("Problem: " + $_.Exception.Message)
        $btnGo.Visible = $false
        $btnClose.Text = "Close"
    }
    $script:busy = $false
    $btnGo.Enabled = $true
    $btnClose.Enabled = $true
})

[System.Windows.Forms.Application]::Run($form)
exit $script:exitCode
