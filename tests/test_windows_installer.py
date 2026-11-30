"""Guards for the unsigned Creakboard Windows installer wrapper.

The wrapper is not run here (this is Linux). The tests read the sources and,
when MinGW is present, the built PE. Fake powershell.exe in the current folder
must not be the process image: CreateProcessW is given the System32 path.
"""
from __future__ import annotations

import os
import shutil
import struct
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
WIN = ROOT / "packaging" / "windows"


class WindowsInstallerTests(unittest.TestCase):
    def setUp(self):
        self.c = (WIN / "CreakboardSetup.c").read_text(encoding="utf-8")
        self.manifest = (WIN / "CreakboardSetup.manifest").read_text(encoding="utf-8")
        self.install = (WIN / "install.ps1").read_text(encoding="utf-8")

    def test_powershell_is_system32_absolute(self):
        self.assertIn("GetSystemDirectoryW", self.c)
        self.assertIn(r"%s\\WindowsPowerShell\\v1.0\\powershell.exe", self.c)
        self.assertIn("CreateProcessW(\n        psExe,", self.c)

    def test_cwd_powershell_is_not_the_image(self):
        self.assertNotIn('CreateProcessW(\n        NULL,', self.c)
        self.assertNotIn("CreateProcessW(NULL", self.c)
        self.assertNotRegex(self.c, r'L"powershell\.exe"')
        self.assertNotRegex(self.c, r'L"powershell"')

    def test_dll_search_is_system32_only(self):
        self.assertIn("SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)", self.c)
        self.assertIn("SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);", self.c.split("wWinMain")[1])

    def test_reparse_staging_is_refused(self):
        self.assertIn("FILE_ATTRIBUTE_REPARSE_POINT", self.c)
        self.assertIn("IsReparsePoint(outDir)", self.c)

    def test_asinvoker_no_elevation(self):
        self.assertIn('level="asInvoker"', self.manifest)
        self.assertNotIn("requireAdministrator", self.manifest)

    def test_install_ps1_does_not_use_bypass(self):
        self.assertNotIn("ExecutionPolicy", self.install)
        self.assertIn("winwatch.py", self.install)
        self.assertIn("Python 3.11", self.install)

    def test_install_ps1_placeholders(self):
        for token in ("@VERSION@", "@WHEEL@", "@SHA256@"):
            self.assertIn(token, self.install)

    # 2026-10-30: Windows goes straight to a window; no console, ever
    def test_no_console_window(self):
        self.assertIn("CREATE_NO_WINDOW,", self.c)
        self.assertEqual(self.c.count('L"\\"%s\\" -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden '), 2)   # install and uninstall
        self.assertIn("-Gui%s", self.c)

    def test_installer_is_a_window_with_shortcuts_and_the_plans_in_caps(self):
        self.assertIn("System.Windows.Forms", self.install)
        self.assertIn("[System.Windows.Forms.Application]::Run($form)", self.install)
        for lnk in ('"Creakboard.lnk"', '"Uninstall Creakboard.lnk"'):
            self.assertIn(lnk, self.install)
        self.assertIn("pythonw.exe", self.install)
        self.assertIn("'--exit-when-idle', '10'", self.install)
        self.assertIn("FREE, FOREVER: THE WHOLE PROGRAM.", self.install)
        self.assertIn("30 DAYS AFTER SUBSCRIBERS", self.install)
        self.assertNotIn("Write-Host", self.install)          # nobody would see it

    def test_python_download_runs_only_with_a_valid_psf_signature(self):
        i = self.install
        self.assertIn('$PyUrl = "https://www.python.org/ftp/python/', i)
        self.assertIn('if ($sig.Status -ne "Valid" -or $who -notmatch \'O="?Python Software Foundation\') {', i)
        self.assertLess(i.index("Get-AuthenticodeSignature -LiteralPath $tmp"), i.index("$p = Start-Process -FilePath $tmp"))
        self.assertIn('"--scope", "user"', i)
        self.assertIn('"InstallAllUsers=0"', i)
        self.assertIn(r"-notmatch '\\WindowsApps\\'", i)     # the Microsoft Store stub is not a Python

    def test_uninstall_has_a_window_and_removes_the_shortcuts(self):
        u = (WIN / "uninstall.ps1").read_text(encoding="utf-8")
        self.assertIn("[switch]$Gui", u)
        self.assertIn("MessageBox", u)
        for lnk in ('"Creakboard.lnk"', '"Uninstall Creakboard.lnk"'):
            self.assertIn(lnk, u)

    def test_grok_review_fixes(self):
        i, u = self.install, (WIN / "uninstall.ps1").read_text(encoding="utf-8")
        click = i.split("$btnGo.Add_Click({", 1)[1]
        self.assertTrue(click.lstrip().startswith("if ($script:busy) { return }"))
        self.assertIn("$p = Start-Process -FilePath $tmp -WindowStyle Hidden", i)
        self.assertIn("did not finish in 10 minutes", i)
        self.assertLess(u.index('"Creakboard was removed from this user account."'), u.index("ping -n 6"))  # dialog first
        self.assertIn("if (cmdLen < 0 || cmdLen >= 2048)", self.c)
        import re
        ver = re.search(r'^version = "([^"]+)"', (ROOT / "pyproject.toml").read_text(), re.M).group(1)
        self.assertIn(f'version="{ver}.0"', self.manifest)

    def test_eli_first_run_no_window(self):
        """2026-10-30: Eli's first real run showed no window and no error. Launch exactly like Echo Bloom's working
        wizard, never fail invisibly."""
        self.assertNotIn("-NonInteractive", self.c)
        self.assertIn("[System.Windows.Forms.Application]::Run($form)", self.install)
        self.assertNotIn("ShowDialog()", self.install)
        self.assertIn("$form.TopMost = $true", self.install)
        self.assertIn("$form.Add_Shown({ $form.Activate(); $form.BringToFront() })", self.install)
        self.assertIn("si.dwFlags = STARTF_USESTDHANDLES;", self.c)
        self.assertIn('L"\\\\setup.log"', self.c)
        self.assertIn("exitCode != 0 && exitCode != 2 && exitCode != 3", self.c)
        self.assertIn("$script:exitCode = 3", self.install)
        u = (WIN / "uninstall.ps1").read_text(encoding="utf-8")
        self.assertEqual(u.count("$mb::Show($script:owner,"), 2)

    def test_built_exe_is_pe32plus_and_unsigned(self):
        exe = WIN / "dist" / "CreakboardSetup.exe"
        if not exe.is_file():
            self.skipTest("CreakboardSetup.exe not built yet")
        data = exe.read_bytes()
        self.assertEqual(data[:2], b"MZ")
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        self.assertEqual(data[pe:pe + 4], b"PE\x00\x00")
        magic = struct.unpack_from("<H", data, pe + 24)[0]
        self.assertEqual(magic, 0x20B)  # PE32+
        self.assertIn("Creakboard".encode("utf-16le"), data)
        self.assertIn(b'level="asInvoker"', data)
        # IMAGE_DIRECTORY_ENTRY_SECURITY (index 4) is empty on an unsigned PE.
        opt = pe + 24
        cert_rva, cert_size = struct.unpack_from("<II", data, opt + 112 + 4 * 8)
        self.assertEqual(cert_rva, 0)
        self.assertEqual(cert_size, 0)



@unittest.skipUnless(shutil.which("pwsh"), "pwsh not installed (paru -S aur/powershell-bin)")
class PowerShellParseTests(unittest.TestCase):
    """2026-10-30: two signed builds shipped scripts PowerShell could not load. Its own parser now judges them."""

    def parse(self, paths):
        import importlib.util
        spec = importlib.util.spec_from_file_location("cb_win_build", WIN / "build.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod.powershell_parse_errors(paths)

    def test_both_scripts_parse(self):
        self.assertEqual(self.parse([WIN / "install.ps1", WIN / "uninstall.ps1"]), [])

    def test_the_check_catches_elis_bug(self):
        import tempfile
        bad = (WIN / "install.ps1").read_text(encoding="utf-8").replace("Creakboard ${Version}: the Start-menu",
                                                                         "Creakboard $Version: the Start-menu")
        self.assertIn("$Version: the Start-menu", bad)
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "install.ps1"
            p.write_text(bad, encoding="utf-8")
            errors = self.parse([p])
        self.assertTrue(any("Variable reference is not valid" in e for e in errors), errors)


if __name__ == "__main__":
    unittest.main()
