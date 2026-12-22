BioSecLab 0.1.0rc1 - Windows x64 portable package
=================================================

What this package contains
--------------------------
- BioSecLab.exe: launcher for the local BioSecLab workbench.
- runtime\python: bundled CPython 3.13 runtime with all locked Python
  dependencies, including pywebview for the native desktop window.
- app\frontend: built web workbench served by the local backend.
- Start-BioSecLab.cmd: launcher that keeps the console open when an error occurs.
- Install-BioSecLab.cmd / Install-BioSecLab.ps1: optional per-user installer
  that copies this folder to %LOCALAPPDATA%\Programs\BioSecLab and creates
  Desktop and Start Menu shortcuts. It does not need administrator rights.

How to start
------------
1. Right-click the zip file and select "Extract All". Do not run the files
   from inside the zip preview window.
2. Open the extracted folder.
3. Double-click BioSecLab.exe.
4. BioSecLab opens in its own desktop window. Keep the console window open
   while you use BioSecLab. Close the BioSecLab window or press Ctrl+C in the
   console to stop the local server.
5. If the native window cannot start, BioSecLab tries a standalone Microsoft
   Edge or Google Chrome app window, then your default browser. If nothing
   opens, copy the address shown in the console window (http://127.0.0.1:<port>/)
   into a browser you already have open.

If a port is already in use, the launcher picks a free local port and prints
it in the console window.

Path picker
-----------
The artifact path, Gate input path, and workflow run directory fields have
"Choose file..." and "Choose folder..." buttons that open the Windows file or
folder dialog. You can still type or paste a path manually.

Windows SmartScreen
-------------------
The release files are not code-signed, because Windows code signing requires a
paid certificate or service. Windows may show "Windows protected your PC".
Select "More info" and then "Run anyway" only if you downloaded the zip from a
source you trust. Check the SHA-256 checksums in the share package or on the
release page if you want to confirm the files.

Requirements and limits
-----------------------
- Windows 10 or Windows 11, 64-bit (x64).
- The native window uses the Microsoft Edge WebView2 Runtime, which is
  included with Windows 11 and current Windows 10 updates. Without it,
  BioSecLab uses an Edge/Chrome app window or the default browser.
- No administrator rights are needed for the portable package or per-user
  installer.
- Data is stored in %LOCALAPPDATA%\BioSecLab\data. Back up that folder to keep
  your database, artifacts, and reports.
- The bundled runtime does not include external bioinformatics tools
  (samtools, bcftools, seqkit, file, or gzip) or OpenSSL. Synthetic demos,
  artifact quarantine, report review, policy evaluation, and the web
  workbench start without them.
- Gate export signing needs OpenSSL. BioSecLab looks for openssl.exe in the
  standard OpenSSL and Git install locations. If your OpenSSL is elsewhere,
  set BIOSECLAB_GATE_SIGNING_EXECUTABLE to the full path of openssl.exe before
  you start BioSecLab, for example in a Command Prompt:
    set "BIOSECLAB_GATE_SIGNING_EXECUTABLE=C:\Program Files\OpenSSL-Win64\bin\openssl.exe"
    BioSecLab.exe
- Sentinel external tool adapters need those tools installed separately and
  configured with BIOSECLAB_* settings. The synthetic demo and built-in
  format checks work without them.
- The Podman container backend is not available on Windows in this release.
  The local backend is used.
- This portable package was rebuilt with packaging/windows/build-portable.ps1
  and started on Windows 11 x64: launcher, local API, workbench pages with
  security headers, and the doctor command. The desktop window, path-picker
  endpoint, and backup/restore were checked in the previous build with the
  same launcher and runtime layout. The optional installer and the Inno Setup
  script were not exercised for this release candidate. If you find a Windows
  issue, report it with the console output from Start-BioSecLab.cmd.

Command line options
--------------------
The bundled Python also accepts the standard BioSecLab commands:
  runtime\python\python.exe -m bioseclab --help
  runtime\python\python.exe -m bioseclab launch --browser
  runtime\python\python.exe -m bioseclab doctor
  runtime\python\python.exe -m bioseclab doctor --json
  runtime\python\python.exe -m bioseclab launch --no-browser --port 8000
Set BIOSECLAB_FRONTEND_DIST_DIR to the full path of app\frontend when you run
the Python command directly.

Uninstall
---------
Run Install-BioSecLab.cmd once to install, or keep using the extracted folder.
For a per-user install, delete the shortcuts and the folder
%LOCALAPPDATA%\Programs\BioSecLab. Delete %LOCALAPPDATA%\BioSecLab\data only
if you also want to remove your local data.
