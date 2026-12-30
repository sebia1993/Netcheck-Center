// Single-file, per-user Windows delivery. Only installation policy lives here;
// the installed Python application owns all settings, checks and tray actions.
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;

internal static class DownloadLauncher
{
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int MessageBox(IntPtr owner, string text, string title, uint flags);

    internal static bool ParseArgs(string[] args, out bool silent)
    {
        silent = false;
        bool valid = true;
        foreach (string arg in args) {
            switch (arg.ToUpperInvariant()) {
                case "/VERYSILENT": case "/SILENT": silent = true; break;
                case "/SUPPRESSMSGBOXES": case "/NORESTART": case "/SP-": break;
                default: valid = false; break;
            }
        }
        return valid && (args.Length == 0 || silent);
    }

    private static void Start(string directory, string command)
    {
        var info = new ProcessStartInfo(Path.Combine(directory, InstallerState.Exe), command) {
            WorkingDirectory = directory, CreateNoWindow = true, UseShellExecute = false
        };
        using (var child = Process.Start(info)) {
            if (child == null) throw new IOException("Netcheck Center를 시작할 수 없습니다.");
            if (command == "") {
                // A second launch forwards to an existing desktop and exits promptly.
                if (!child.WaitForExit(1200)) return;
            } else if (!child.WaitForExit(90000)) {
                throw new IOException("Netcheck Center가 아직 작업 중입니다. 작업이 끝나면 다시 실행하세요.");
            }
            if (child.ExitCode != 0)
                throw new IOException(command == "--internal-prepare-update" ?
                    "점검과 보고서 저장을 마치고 트레이에서 프로그램을 종료한 뒤 다시 시도하세요." :
                    "Netcheck Center 실행을 확인할 수 없습니다. 설치 파일과 사용자 권한을 확인하세요.");
        }
    }

    private static void RequireStopped(string directory)
    {
        string expected = Path.Combine(directory, InstallerState.Exe);
        int ownPid;
        using (var self = Process.GetCurrentProcess()) ownPid = self.Id;
        foreach (var proc in Process.GetProcessesByName(BuildInfo.Product)) {
            using (proc) {
                if (proc.Id == ownPid) continue;
                try {
                    var module = proc.MainModule;
                    if (module != null && String.Equals(module.FileName, expected, StringComparison.OrdinalIgnoreCase) &&
                        !proc.WaitForExit(8000))
                        throw new IOException("Netcheck Center를 종료하고 다시 시도하세요.");
                } catch (InvalidOperationException) { /* already exited */ }
                catch (System.ComponentModel.Win32Exception) {
                    // Processes belonging to other users need no access. Inno
                    // cannot replace a locked EXE and never forces a shutdown.
                }
            }
        }
    }

    private static void Install(string directory, PackageAction action)
    {
        string work = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(),
            BuildInfo.Product + "-setup-" + Guid.NewGuid().ToString("N"))).FullName;
        string setup = Path.Combine(work, "Setup.exe");
        try {
            using (Stream resource = Assembly.GetExecutingAssembly().GetManifestResourceStream("Netcheck.Setup")) {
                if (resource == null) throw new InvalidDataException("설치 패키지가 없습니다.");
                using (var output = new FileStream(setup, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    resource.CopyTo(output);
            }
            using (var locked = File.OpenRead(setup)) {
                if (InstallerState.Digest(locked) != BuildInfo.SetupHash)
                    throw new InvalidDataException("설치 파일 검증에 실패했습니다. 다시 다운로드하세요.");
                if (action == PackageAction.Upgrade) Start(directory, "--internal-prepare-update");
                RequireStopped(directory);

                string incomplete = Path.Combine(directory, InstallerState.Incomplete);
                using (var previous = action == PackageAction.Install ? null : new InstallBackup(directory)) {
                    try {
                        var info = new ProcessStartInfo(setup, "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-") {
                            WorkingDirectory = work, UseShellExecute = false, CreateNoWindow = true
                        };
                        info.EnvironmentVariables["NETCHECK_SETUP_BUILD"] = BuildInfo.Commit;
                        using (var proc = Process.Start(info)) {
                            if (proc == null) throw new IOException("설치를 시작할 수 없습니다.");
                            proc.WaitForExit();
                            if (proc.ExitCode != 0)
                                throw new IOException("설치가 완료되지 않았습니다. 설치 종료 코드 " + proc.ExitCode);
                        }
                        string installed = InstallerState.InstalledVersion();
                        var result = InstallerState.Inspect(directory, Version.Parse(BuildInfo.Version), installed, true);
                        if (installed != BuildInfo.Version || result.Action != PackageAction.Open || result.Commit != BuildInfo.Commit)
                            throw new InvalidDataException("설치된 파일의 버전과 빌드 정보를 확인할 수 없습니다.");
                        Start(directory, "--internal-install-probe");
                        File.Delete(incomplete);
                    } catch {
                        if (previous != null) previous.Restore();
                        if (action == PackageAction.Upgrade) File.Delete(incomplete);
                        throw;
                    }
                }
            }
        } finally {
            try { File.Delete(setup); Directory.Delete(work); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    private static int Execute(bool silent)
    {
        string home = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData,
                                                Environment.SpecialFolderOption.Create);
        if (String.IsNullOrEmpty(home)) throw new IOException("Windows 사용자 폴더를 확인할 수 없습니다.");
        string directory = Path.Combine(home,
                                        "Programs", BuildInfo.Product);
        if (Directory.Exists(Path.GetDirectoryName(directory))) InstallerState.RejectLink(Path.GetDirectoryName(directory));
        if (String.Equals(Path.Combine(directory, InstallerState.Exe), Assembly.GetExecutingAssembly().Location,
                          StringComparison.OrdinalIgnoreCase))
            throw new IOException("다운로드한 파일을 설치 위치 밖으로 옮긴 뒤 실행하세요.");
        var candidate = Version.Parse(BuildInfo.Version);
        var state = InstallerState.Inspect(directory, candidate, InstallerState.InstalledVersion());
        if (state.Action == PackageAction.Block)
            throw new IOException("기존 설치 위치나 버전을 확인할 수 없습니다. 기존 파일은 유지했습니다. 최신 설치 파일을 확인하세요.");
        if (state.Action == PackageAction.Repair && (silent || MessageBox(IntPtr.Zero,
            "일부 설치 파일이 없거나 일치하지 않습니다. 설정과 이력을 유지하고 프로그램만 복구할까요?",
            "Netcheck Center", 0x124) != 6)) return 2;
        if (state.Action != PackageAction.Open) {
            bool created;
            using (var maintenance = new Mutex(false, InstallerState.Maintenance, out created)) {
                if (!created) throw new IOException("다른 설치 또는 제거 작업이 진행 중입니다.");
                Install(directory, state.Action);
            }
        }
        if (!silent) Start(directory, "");
        return 0;
    }

    [STAThread]
    private static int Main(string[] args)
    {
        bool silent;
        if (!ParseArgs(args, out silent)) return 2;
        try {
            using (var identity = WindowsIdentity.GetCurrent()) {
                if (new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                    throw new IOException("관리자 권한을 해제하고 현재 사용자로 실행하세요.");
                string name = @"Local\" + BuildInfo.Product + ".Download." + identity.User.Value;
                using (var gate = new Mutex(false, name)) {
                    try {
                        if (!gate.WaitOne(TimeSpan.FromMinutes(4)))
                            throw new IOException("다른 Netcheck Center 설치가 진행 중입니다.");
                    } catch (AbandonedMutexException) { /* verify again under the acquired lock */ }
                    try { return Execute(silent); }
                    finally { gate.ReleaseMutex(); }
                }
            }
        } catch (Exception ex) {
            if (!silent) MessageBox(IntPtr.Zero, ex.Message, "Netcheck Center", 0x10);
            else if (Console.IsErrorRedirected) Console.Error.WriteLine(ex.Message);
            return 1;
        }
    }
}
