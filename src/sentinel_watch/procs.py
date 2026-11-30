"""How Creakboard starts helper programs (PowerShell, schtasks, netsh, ip, pacman...).

The Windows window runs under pythonw.exe, which has no console. A console program started from it without
CREATE_NO_WINDOW gets a console of its own, and on Windows 11 that console is a Windows Terminal window that pops up
in front of the page and takes focus (seen on the 0.6.4 VM run, 2026-11-04; -WindowStyle Hidden does not stop it,
Terminal ignores it). Every subprocess call passes `creationflags=NO_WINDOW`. On Linux and macOS it is 0, which
subprocess accepts and ignores.
"""
import os

CREATE_NO_WINDOW = 0x08000000
NO_WINDOW = CREATE_NO_WINDOW if os.name == "nt" else 0
