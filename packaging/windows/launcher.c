/*
 * BioSecLab Windows launcher.
 *
 * Starts the bundled CPython runtime with `-m bioseclab launch` from the
 * folder that contains BioSecLab.exe. The bundled runtime, application
 * wheel, and built web frontend are resolved relative to the executable so
 * the portable folder can be extracted anywhere.
 */
#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#include <windows.h>
#include <wchar.h>

#define PATH_BUFFER 4096

static void show_error(const wchar_t *message) {
    MessageBoxW(NULL, message, L"BioSecLab", MB_OK | MB_ICONERROR);
}

static int file_exists(const wchar_t *path) {
    DWORD attributes = GetFileAttributesW(path);
    return attributes != INVALID_FILE_ATTRIBUTES && !(attributes & FILE_ATTRIBUTE_DIRECTORY);
}

int wmain(void) {
    wchar_t exe_path[PATH_BUFFER];
    wchar_t root[PATH_BUFFER];
    wchar_t python_path[PATH_BUFFER];
    wchar_t frontend_path[PATH_BUFFER];
    wchar_t command_line[PATH_BUFFER * 2];
    wchar_t *last_separator;
    STARTUPINFOW startup;
    PROCESS_INFORMATION process;
    DWORD exit_code = 1;
    size_t root_length;

    if (GetModuleFileNameW(NULL, exe_path, PATH_BUFFER) == 0 ||
        GetModuleFileNameW(NULL, exe_path, PATH_BUFFER) >= PATH_BUFFER) {
        show_error(L"BioSecLab could not determine its own folder. Extract the full zip and try again.");
        return 1;
    }

    last_separator = wcsrchr(exe_path, L'\\');
    if (last_separator == NULL) {
        show_error(L"BioSecLab could not determine its own folder. Extract the full zip and try again.");
        return 1;
    }
    root_length = (size_t)(last_separator - exe_path);
    if (root_length == 0) {
        root[0] = L'\\';
        root[1] = L'\0';
    } else {
        wmemcpy(root, exe_path, root_length);
        root[root_length] = L'\0';
    }

    if (swprintf(python_path, PATH_BUFFER, L"%ls\\runtime\\python\\python.exe", root) < 0 ||
        swprintf(frontend_path, PATH_BUFFER, L"%ls\\app\\frontend", root) < 0) {
        show_error(L"BioSecLab could not build its startup paths. Move the folder to a shorter path and try again.");
        return 1;
    }
    if (!file_exists(python_path)) {
        show_error(L"BioSecLab is incomplete: runtime\\python\\python.exe is missing. Extract the full zip before you run BioSecLab.exe.");
        return 1;
    }
    if (swprintf(command_line, PATH_BUFFER * 2, L"\"%ls\" -m bioseclab launch", python_path) < 0) {
        show_error(L"BioSecLab could not build its startup command.");
        return 1;
    }

    if (!SetEnvironmentVariableW(L"BIOSECLAB_FRONTEND_DIST_DIR", frontend_path)) {
        show_error(L"BioSecLab could not set the frontend path.");
        return 1;
    }
    if (!SetCurrentDirectoryW(root)) {
        show_error(L"BioSecLab could not open its own folder. Extract the full zip and try again.");
        return 1;
    }

    ZeroMemory(&startup, sizeof(startup));
    startup.cb = sizeof(startup);
    ZeroMemory(&process, sizeof(process));
    if (!CreateProcessW(python_path, command_line, NULL, NULL, FALSE, 0, NULL, root, &startup, &process)) {
        show_error(L"BioSecLab could not start its bundled Python runtime. Extract the full zip to a folder you can write to, then try again.");
        return 1;
    }

    WaitForSingleObject(process.hProcess, INFINITE);
    if (GetExitCodeProcess(process.hProcess, &exit_code)) {
        /* Keep the real exit code. */
    } else {
        exit_code = 1;
    }
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    if (exit_code != 0) {
        show_error(L"BioSecLab stopped with an error. Start-BioSecLab.cmd shows the full log so you can read the error.");
    }
    return (int)exit_code;
}
