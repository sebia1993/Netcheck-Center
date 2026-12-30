// Package policy shared between the Windows bootstrapper and offline tests.
// Use the Windows-provided .NET Framework compiler's C# 5 language level.
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

[DataContract]
internal sealed class PackageIdentity
{
    [DataMember] internal string product { get; set; }
    [DataMember] internal string app_id { get; set; }
    [DataMember] internal string version { get; set; }
    [DataMember] internal string commit { get; set; }
    [DataMember] internal string executable_sha256 { get; set; }

    internal static PackageIdentity Read(string path)
    {
        if (!File.Exists(path)) return null;
        InstallerState.RejectLink(path);
        if (new FileInfo(path).Length > 16384) return null;
        try {
            // Windows PowerShell may write a UTF-8 BOM.
            using (var json = new MemoryStream(Encoding.UTF8.GetBytes(File.ReadAllText(path))))
                return (PackageIdentity)new DataContractJsonSerializer(typeof(PackageIdentity)).ReadObject(json);
        } catch (SerializationException) {
            return null;
        }
    }
}

internal enum PackageAction { Install, Open, Upgrade, Repair, Block }

internal sealed class InstallerState
{
    internal const string Exe = BuildInfo.Product + ".exe";
    internal const string Marker = "netcheck-installed.json";
    internal const string Incomplete = "netcheck-incomplete.flag";
    internal const string Registration =
        @"Software\Microsoft\Windows\CurrentVersion\Uninstall\{" + BuildInfo.AppId + "}_is1";
    internal const string Maintenance = @"Local\" + BuildInfo.Product + ".Maintenance." + BuildInfo.AppId;
    internal readonly PackageAction Action;
    internal readonly string Commit;

    private InstallerState(PackageAction action, string commit = null)
    {
        Action = action;
        Commit = commit;
    }

    internal static string Digest(Stream input)
    {
        using (var sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(input)).Replace("-", "");
    }

    internal static void RejectLink(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("설치 경로에 연결된 폴더 또는 파일이 있습니다. 원래 설치 위치를 확인하세요.");
    }

    internal static Version Parse(string version)
    {
        Version result;
        if (String.IsNullOrEmpty(version) || !Version.TryParse(version, out result) ||
            result.Build < 0 || result.Revision >= 0 || result.ToString() != version ||
            Math.Max(result.Major, Math.Max(result.Minor, result.Build)) > 65534) return null;
        return result;
    }

    private static bool CompleteWeb(string runtime)
    {
        string web = Path.Combine(runtime, "web");
        if (!Directory.Exists(web)) return false;
        RejectLink(web);
        foreach (var name in new[] { "icon.ico", "index.html", "app.css", "app.js", "topology.js",
                                      "driver-review.js", "local-session.js" }) {
            string file = Path.Combine(web, name);
            if (!File.Exists(file)) return false;
            RejectLink(file);
        }
        return true;
    }

    internal static InstallerState Inspect(string directory, Version candidate, string registered, bool probing = false)
    {
        string exe = Path.Combine(directory, Exe);
        string runtime = Path.Combine(directory, "_internal");
        if (Directory.Exists(directory)) RejectLink(directory);
        if (Directory.Exists(runtime)) RejectLink(runtime);
        var marker = PackageIdentity.Read(Path.Combine(directory, Marker));
        var payload = PackageIdentity.Read(Path.Combine(runtime, "build-info.json"));
        Version reg = Parse(registered);
        Version stamp = marker == null ? null : Parse(marker.version);
        Version core = payload == null ? null : Parse(payload.version);
        bool ours = marker != null && marker.product == BuildInfo.Product && marker.app_id == BuildInfo.AppId;
        // Do not replace unrecognised folders or another application's installation.
        if (registered == null && !ours) {
            bool empty = !Directory.Exists(directory) || Directory.GetFileSystemEntries(directory).Length == 0;
            return new InstallerState(empty ? PackageAction.Install : PackageAction.Block);
        }
        if ((registered != null && reg == null) || (marker != null && !ours))
            return new InstallerState(PackageAction.Block);

        bool valid = reg != null && reg == stamp && core == stamp &&
            Regex.IsMatch(marker.commit ?? "", "^[a-f0-9]{40}$") && payload.commit == marker.commit &&
            File.Exists(exe) && File.Exists(Path.Combine(runtime, "base_library.zip")) &&
            CompleteWeb(runtime) && (probing || !File.Exists(Path.Combine(directory, Incomplete))) &&
            Directory.GetFiles(runtime, "python3??.dll").Length > 0 &&
            Directory.GetFiles(directory, "unins???.exe").Length > 0 &&
            Directory.GetFiles(directory, "unins???.dat").Length > 0;
        if (valid) {
            RejectLink(exe);
            using (var input = File.OpenRead(exe))
                valid = String.Equals(Digest(input), marker.executable_sha256, StringComparison.OrdinalIgnoreCase);
        }
        if (valid)
            return new InstallerState(reg >= candidate ? PackageAction.Open : PackageAction.Upgrade, marker.commit);

        // A broken installation must never become a back door to an older version.
        if ((reg == null && stamp == null) || (reg != null && reg > candidate) ||
            (stamp != null && stamp > candidate) || (core != null && core > candidate))
            return new InstallerState(PackageAction.Block);
        return new InstallerState(PackageAction.Repair);
    }

    internal static string InstalledVersion()
    {
        using (var key = Registry.CurrentUser.OpenSubKey(Registration))
            return key == null ? null : (key.GetValue("DisplayVersion") as string ?? "");
    }
}

// Back up only files managed by the installer. No profile, data directory or ZIP
// is moved. Restore the previous app and uninstall registration on a failed update.
internal sealed class InstallBackup : IDisposable
{
    private readonly string backup;
    private readonly Dictionary<string, string> originals = new Dictionary<string, string>();
    private readonly Dictionary<string, object> registry = new Dictionary<string, object>();
    private readonly Dictionary<string, RegistryValueKind> kinds = new Dictionary<string, RegistryValueKind>();
    private bool retain;

    internal InstallBackup(string directory, bool systemState = true)
    {
        backup = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(),
            BuildInfo.Product + "-previous-" + Guid.NewGuid().ToString("N"))).FullName;
        try {
            SaveRuntime(directory);
            if (!systemState) return;
            foreach (var folder in new[] { Environment.SpecialFolder.DesktopDirectory, Environment.SpecialFolder.Programs }) {
                string path = Environment.GetFolderPath(folder);
                if (!String.IsNullOrEmpty(path)) Save(Path.Combine(path, "Netcheck Center.lnk"));
            }
            using (var key = Registry.CurrentUser.OpenSubKey(InstallerState.Registration)) {
                if (key == null) return;
                foreach (string name in key.GetValueNames()) {
                    registry[name] = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    kinds[name] = key.GetValueKind(name);
                }
            }
        } catch {
            Dispose();
            throw;
        }
    }

    private void Save(string source)
    {
        if (!File.Exists(source)) return;
        InstallerState.RejectLink(source);
        string copy = Path.Combine(backup, originals.Count.ToString());
        File.Copy(source, copy);
        originals.Add(source, copy);
    }

    private void SaveRuntime(string directory)
    {
        if (!Directory.Exists(directory)) return;
        InstallerState.RejectLink(directory);
        Save(Path.Combine(directory, InstallerState.Exe));
        Save(Path.Combine(directory, InstallerState.Marker));
        foreach (var file in Directory.GetFiles(directory, "unins???.*")) Save(file);
        string runtime = Path.Combine(directory, "_internal");
        if (Directory.Exists(runtime)) SaveTree(runtime);
    }

    private void SaveTree(string directory)
    {
        InstallerState.RejectLink(directory);
        foreach (var file in Directory.GetFiles(directory)) Save(file);
        foreach (var sub in Directory.GetDirectories(directory)) SaveTree(sub);
    }

    internal void Restore()
    {
        retain = true;
        try {
            foreach (var file in originals) {
                string parent = Path.GetDirectoryName(file.Key);
                Directory.CreateDirectory(parent);
                InstallerState.RejectLink(parent);
                if (File.Exists(file.Key)) InstallerState.RejectLink(file.Key);
                File.Copy(file.Value, file.Key, true);
            }
            if (registry.Count > 0) {
                using (var key = Registry.CurrentUser.CreateSubKey(InstallerState.Registration))
                    foreach (var pair in registry) key.SetValue(pair.Key, pair.Value, kinds[pair.Key]);
            }
        } catch (Exception ex) {
            try {
                var paths = new List<string>();
                foreach (var file in originals) paths.Add(Path.GetFileName(file.Value) + "\t" + file.Key);
                File.WriteAllLines(Path.Combine(backup, "paths.txt"), paths, Encoding.UTF8);
            } catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            throw new IOException("이전 프로그램 복원이 필요합니다. 백업 위치 " + backup, ex);
        }
        retain = false;
    }

    public void Dispose()
    {
        if (retain) return;
        try {
            foreach (string file in originals.Values) File.Delete(file);
            Directory.Delete(backup);
        } catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
