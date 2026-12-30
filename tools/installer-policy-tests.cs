using System;
using System.IO;
using System.Text;

internal static class InstallerPolicyTests
{
    private static void Require(bool result, string name)
    {
        if (!result) throw new Exception(name);
    }

    private static int Main()
    {
        bool silent;
        Require(DownloadLauncher.ParseArgs(new string[0], out silent) && !silent, "normal");
        Require(DownloadLauncher.ParseArgs(new[] { "/VERYSILENT", "/NORESTART", "/SUPPRESSMSGBOXES" }, out silent) && silent, "silent");
        foreach (string arg in new[] { "/DIR=C:\\Temp", "/ALLUSERS", "/LOADINF=x", "--internal-uninstall-keep", "/review" })
            Require(!DownloadLauncher.ParseArgs(new[] { arg, "/silent" }, out silent), "rejected " + arg);
        foreach (string bad in new[] { "", "1.0", "1.00.0", "1.2.3.4", "1.0.65535", "1.3.x", "1.2.3-rc1" })
            Require(InstallerState.Parse(bad) == null, "invalid version " + bad);
        var same = new Version(1, 10, 0);
        var lower = new Version(1, 9, 9);
        var higher = new Version(1, 10, 1);
        string root = Directory.CreateDirectory(Path.Combine(Path.GetTempPath(), "netcheck-tests-" + Guid.NewGuid().ToString("N"))).FullName;
        string runtime = Path.Combine(root, "_internal");
        string marker = Path.Combine(root, InstallerState.Marker);
        string build = Path.Combine(runtime, "build-info.json");
        string exe = Path.Combine(root, InstallerState.Exe);
        string registered = same.ToString();
        try {
            Require(InstallerState.Inspect(root, same, null).Action == PackageAction.Install, "empty");
            File.WriteAllText(exe, "unrelated");
            Require(InstallerState.Inspect(root, same, null).Action == PackageAction.Block, "foreign");
            Directory.CreateDirectory(Path.Combine(runtime, "web"));
            foreach (string file in new[] { "python312.dll", "base_library.zip", "web/index.html", "web/app.js",
                                              "web/icon.ico", "web/app.css", "web/topology.js",
                                              "web/driver-review.js", "web/local-session.js" })
                File.WriteAllText(Path.Combine(runtime, file), "fixture");
            foreach (string suffix in new[] { ".exe", ".dat" }) File.WriteAllText(Path.Combine(root, "unins000" + suffix), "fixture");
            string hash;
            using (var app = File.OpenRead(exe)) hash = InstallerState.Digest(app);
            string commit = new string('e', 40);
            string json = "{\"version\":\"1.10.0\",\"commit\":\"" + commit + "\"";
            string installed = json + ",\"app_id\":\"" + BuildInfo.AppId + "\",\"product\":\"" +
                BuildInfo.Product + "\",\"executable_sha256\":\"" + hash + "\"}";
            File.WriteAllText(build, json + "}", Encoding.UTF8);
            File.WriteAllText(marker, installed);
            Require(InstallerState.Inspect(root, same, registered).Action == PackageAction.Open, "same");
            using (var backup = new InstallBackup(root, false)) {
                File.WriteAllText(exe, "candidate");
                File.Delete(marker);
                File.Delete(Path.Combine(runtime, "web", "local-session.js"));
                backup.Restore();
            }
            Require(InstallerState.Inspect(root, same, registered).Action == PackageAction.Open, "rollback");
            File.WriteAllText(Path.Combine(root, InstallerState.Incomplete), "failed");
            Require(InstallerState.Inspect(root, same, registered).Action == PackageAction.Repair, "unverified install");
            Require(InstallerState.Inspect(root, same, registered, true).Action == PackageAction.Open, "probe");
            File.Delete(Path.Combine(root, InstallerState.Incomplete));
            Require(InstallerState.Inspect(root, lower, registered).Action == PackageAction.Open, "downgrade");
            Require(InstallerState.Inspect(root, higher, registered).Action == PackageAction.Upgrade, "upgrade");
            Require(InstallerState.Inspect(root, same, "1.11.0").Action == PackageAction.Block, "stale marker");
            Require(InstallerState.Inspect(root, lower, null).Action == PackageAction.Block, "missing registration");
            Require(InstallerState.Inspect(root, same, "unknown").Action == PackageAction.Block, "unreadable registration");
            File.WriteAllText(exe, "changed");
            Require(InstallerState.Inspect(root, same, registered).Action == PackageAction.Repair, "wrong exe");
            File.WriteAllText(exe, "unrelated");
            File.WriteAllText(build, json.Replace(commit, new string('a', 40)) + "}");
            Require(InstallerState.Inspect(root, same, registered).Action == PackageAction.Repair, "mismatched build");
            File.WriteAllText(build, json + "}");
            File.Delete(marker);
            Require(InstallerState.Inspect(root, lower, registered).Action == PackageAction.Block, "downgrade with missing marker");
            Require(InstallerState.Inspect(root, same, registered).Action == PackageAction.Repair, "missing marker");
            File.WriteAllText(marker, installed.Replace(BuildInfo.AppId, "foreign"));
            Require(InstallerState.Inspect(root, higher, registered).Action == PackageAction.Block, "foreign marker");
            File.WriteAllText(marker, installed);
            File.Delete(build);
            Require(InstallerState.Inspect(root, same, registered).Action == PackageAction.Repair, "missing build");
            Console.WriteLine("Installer version, ownership and repair policy passed.");
            return 0;
        } finally {
            Directory.Delete(root, true);
        }
    }
}
