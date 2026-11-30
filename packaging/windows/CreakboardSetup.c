/*
 * CreakboardSetup.c — Native Win32 x86_64 wrapper for the per-user Creakboard
 * installer (install.ps1). Same hardening as EchoBloomSetup.exe:
 *   1. asInvoker — no UAC elevation.
 *   2. SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) before other work.
 *   3. powershell.exe is GetSystemDirectoryW\\WindowsPowerShell\\v1.0\\powershell.exe.
 *      CreateProcessW is given that absolute path as the application name, so a
 *      fake powershell.exe in the current folder is not run.
 *   4. Staging directory under %LOCALAPPDATA%\\Creakboard refuses reparse points.
 *   5. install.ps1 is extracted with a UTF-8 BOM for PowerShell 5.1 -File.
 *   6. (2026-10-30) No console window: PowerShell starts with CREATE_NO_WINDOW and -WindowStyle Hidden; install.ps1 and
 *      uninstall.ps1 (-Gui) show their own windows. The installer gets this exe's own path (copied for the Start-menu
 *      "Uninstall Creakboard" shortcut) and the icon for the shortcuts.
 */

#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN

#include <windows.h>
#include <shellapi.h>
#include <wchar.h>

#include "resource_ids.h"
#include "build/version_autogen.h"

#ifndef CREATE_NO_WINDOW
#define CREATE_NO_WINDOW 0x08000000
#endif

#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800
#endif

static void ShowErrorBox(const wchar_t *msg) {
    MessageBoxW(NULL, msg, L"Creakboard Setup", MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
}

static BOOL IsReparsePoint(const wchar_t *path) {
    DWORD attr = GetFileAttributesW(path);
    if (attr == INVALID_FILE_ATTRIBUTES) {
        return FALSE;
    }
    return (attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
}

static BOOL ExtractResourceToFile(HINSTANCE hInst, int resourceId, const wchar_t *destPath) {
    HRSRC hRes = FindResourceW(hInst, MAKEINTRESOURCEW(resourceId), MAKEINTRESOURCEW(RT_RCDATA));
    if (!hRes) return FALSE;
    HGLOBAL hLoaded = LoadResource(hInst, hRes);
    if (!hLoaded) return FALSE;
    DWORD size = SizeofResource(hInst, hRes);
    const unsigned char *data = (const unsigned char *)LockResource(hLoaded);
    if (!data && size > 0) return FALSE;
    if (IsReparsePoint(destPath)) {
        return FALSE;
    }
    HANDLE hFile = CreateFileW(
        destPath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL
    );
    if (hFile == INVALID_HANDLE_VALUE) {
        return FALSE;
    }
    DWORD written = 0;
    BOOL ok = TRUE;
    if (size > 0) {
        if (!WriteFile(hFile, data, size, &written, NULL) || written != size) {
            ok = FALSE;
        }
    }
    CloseHandle(hFile);
    return ok;
}

static BOOL BuildPowerShellPath(wchar_t *outBuf, size_t cchBuf) {
    wchar_t sysDir[MAX_PATH];
    UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        return FALSE;
    }
    int written = _snwprintf(
        outBuf, cchBuf, L"%s\\WindowsPowerShell\\v1.0\\powershell.exe", sysDir
    );
    return (written > 0 && (size_t)written < cchBuf);
}

static BOOL CreateStagingDirectory(wchar_t *outDir, size_t cchDir) {
    wchar_t baseDir[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", baseDir, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        wchar_t cbRoot[MAX_PATH];
        _snwprintf(cbRoot, MAX_PATH, L"%s\\Creakboard", baseDir);
        CreateDirectoryW(cbRoot, NULL);
        if (!IsReparsePoint(cbRoot)) {
            _snwprintf(
                outDir, cchDir, L"%s\\.setup-staging-%lu-%lu",
                cbRoot, (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount()
            );
            if (CreateDirectoryW(outDir, NULL) && !IsReparsePoint(outDir)) {
                return TRUE;
            }
        }
    }
    wchar_t tempRoot[MAX_PATH];
    DWORD t = GetTempPathW(MAX_PATH, tempRoot);
    if (t == 0 || t >= MAX_PATH) {
        return FALSE;
    }
    _snwprintf(
        outDir, cchDir, L"%sCreakboardSetup-%lu-%lu",
        tempRoot, (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount()
    );
    if (!CreateDirectoryW(outDir, NULL) || IsReparsePoint(outDir)) {
        return FALSE;
    }
    return TRUE;
}

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow) {
    (void)hPrevInstance;
    (void)lpCmdLine;
    (void)nCmdShow;

    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

    BOOL modeUninstall = FALSE;
    BOOL modeAll = FALSE;
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv) {
        for (int i = 1; i < argc; i++) {
            if (_wcsicmp(argv[i], L"/Uninstall") == 0 ||
                _wcsicmp(argv[i], L"--uninstall") == 0 ||
                _wcsicmp(argv[i], L"-Uninstall") == 0) {
                modeUninstall = TRUE;
            } else if (_wcsicmp(argv[i], L"/All") == 0 ||
                       _wcsicmp(argv[i], L"--all") == 0 ||
                       _wcsicmp(argv[i], L"-All") == 0) {
                modeAll = TRUE;
            }
        }
        LocalFree(argv);
    }

    wchar_t psExe[MAX_PATH];
    if (!BuildPowerShellPath(psExe, MAX_PATH)) {
        ShowErrorBox(L"Could not locate Windows PowerShell in System32.");
        return 1;
    }

    wchar_t stageDir[MAX_PATH];
    if (!CreateStagingDirectory(stageDir, MAX_PATH)) {
        ShowErrorBox(L"Could not create a private temporary folder for Creakboard Setup.");
        return 1;
    }

    wchar_t installPath[MAX_PATH];
    wchar_t uninstallPath[MAX_PATH];
    wchar_t wheelPath[MAX_PATH];
    wchar_t iconPath[MAX_PATH];
    wchar_t selfPath[MAX_PATH];
    DWORD selfLen = GetModuleFileNameW(NULL, selfPath, MAX_PATH);
    if (selfLen == 0 || selfLen >= MAX_PATH) {
        selfPath[0] = L'\0';
    }
    _snwprintf(iconPath, MAX_PATH, L"%s\\creakboard.ico", stageDir);
    _snwprintf(installPath, MAX_PATH, L"%s\\install.ps1", stageDir);
    _snwprintf(uninstallPath, MAX_PATH, L"%s\\uninstall.ps1", stageDir);
    _snwprintf(wheelPath, MAX_PATH, L"%s\\" CB_WHEEL_WSTR, stageDir);

    BOOL extracted =
        ExtractResourceToFile(hInstance, IDR_INSTALL_PS1, installPath) &&
        ExtractResourceToFile(hInstance, IDR_UNINSTALL_PS1, uninstallPath) &&
        ExtractResourceToFile(hInstance, IDR_WHEEL, wheelPath) &&
        ExtractResourceToFile(hInstance, IDR_ICON_FILE, iconPath);

    if (!extracted) {
        DeleteFileW(installPath);
        DeleteFileW(uninstallPath);
        DeleteFileW(wheelPath);
        DeleteFileW(iconPath);
        RemoveDirectoryW(stageDir);
        ShowErrorBox(L"Could not extract Creakboard Setup files.");
        return 1;
    }

    wchar_t cmdLine[2048];
    int cmdLen;
    if (modeUninstall) {
        cmdLen = _snwprintf(
            cmdLine, 2048,
            L"\"%s\" -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File \"%s\" -Gui%s",
            psExe, uninstallPath, modeAll ? L" -All" : L""
        );
    } else {
        cmdLen = _snwprintf(
            cmdLine, 2048,
            L"\"%s\" -NoProfile -ExecutionPolicy Bypass -STA -WindowStyle Hidden -File \"%s\" -WheelPath \"%s\" -SetupExe \"%s\" -IconPath \"%s\"",
            psExe, installPath, wheelPath, selfPath, iconPath
        );
    }

    if (cmdLen < 0 || cmdLen >= 2048) {   /* never run a cut-off command line (Grok 10-30) */
        DeleteFileW(installPath);
        DeleteFileW(uninstallPath);
        DeleteFileW(wheelPath);
        DeleteFileW(iconPath);
        RemoveDirectoryW(stageDir);
        ShowErrorBox(L"Creakboard Setup's folder path is too long. Move CreakboardSetup.exe to a shorter folder (for example Downloads) and run it again.");
        return 1;
    }

    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&si, sizeof(si));
    ZeroMemory(&pi, sizeof(pi));
    si.cb = sizeof(si);

    /* 2026-10-30 (Eli's first run failed with no window and no message): everything PowerShell prints, including a
       script that fails to load, goes to setup.log next to the staging folder; a failure the user never saw ends in
       a message box naming that file. */
    wchar_t logPath[MAX_PATH];
    wcsncpy(logPath, stageDir, MAX_PATH - 1);
    logPath[MAX_PATH - 1] = L'\0';
    wchar_t *slash = wcsrchr(logPath, L'\\');
    if (slash) { *slash = L'\0'; }
    wcsncat(logPath, L"\\setup.log", MAX_PATH - 1 - wcslen(logPath));
    HANDLE hLog = INVALID_HANDLE_VALUE;
    if (!IsReparsePoint(logPath)) {
        SECURITY_ATTRIBUTES sa;
        ZeroMemory(&sa, sizeof(sa));
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = TRUE;
        hLog = CreateFileW(logPath, GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    }
    if (hLog != INVALID_HANDLE_VALUE) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = hLog;
        si.hStdError = hLog;
        si.hStdInput = NULL;
    }

    BOOL started = CreateProcessW(
        psExe,
        cmdLine,
        NULL,
        NULL,
        hLog != INVALID_HANDLE_VALUE,
        CREATE_NO_WINDOW,
        NULL,
        stageDir,
        &si,
        &pi
    );

    DWORD exitCode = 1;
    if (!started) {
        ShowErrorBox(L"Could not start Windows PowerShell from System32 to run Creakboard Setup.");
    } else {
        WaitForSingleObject(pi.hProcess, INFINITE);
        GetExitCodeProcess(pi.hProcess, &exitCode);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (hLog != INVALID_HANDLE_VALUE) {
        CloseHandle(hLog);
    }
    /* 0 done, 2 the person closed or said no, 3 the setup window already showed the problem. Anything else is a
       failure nobody has seen yet. */
    if (started && exitCode != 0 && exitCode != 2 && exitCode != 3) {
        wchar_t msg[MAX_PATH + 200];
        _snwprintf(msg, MAX_PATH + 200,
                   L"Creakboard Setup stopped with an error (code %lu) before it could show it.\n\nDetails are in:\n%s\n\nPlease send that file to don@everysynthetic.org.",
                   (unsigned long)exitCode, logPath);
        msg[MAX_PATH + 199] = L'\0';
        ShowErrorBox(msg);
    }

    DeleteFileW(installPath);
    DeleteFileW(uninstallPath);
    DeleteFileW(wheelPath);
    DeleteFileW(iconPath);
    RemoveDirectoryW(stageDir);
    return (int)exitCode;
}
