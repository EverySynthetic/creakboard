# Creakboard Windows installer (unsigned)

Per-user only. Python 3.11+ must already be installed. The wrapper is the
same shape as EchoBloomSetup.exe: MinGW-w64 GUI exe, `asInvoker`, System32
`powershell.exe` by absolute path, reparse-point refusal, UTF-8 BOM on the
extracted `install.ps1`.

Build on Frosty (does not sign, does not publish):

    python3 -I packaging/windows/build.py

Output: `packaging/windows/dist/CreakboardSetup.exe`

Don signs it later with Azure Artifact Signing (`az login`). Eli tests the
signed copy on real Windows 10/11, including: a `powershell.exe` sitting in
the current folder is not the process that runs.
