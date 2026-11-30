using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Management;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

namespace ZeroDelay;

public class AppEntry
{
    public string Mode { get; set; } = "B_REMOTE";              // A_SANDBOX | B_REMOTE | C_GPUP
    public string Profile { get; set; } = "3d_high_refresh";    // seamless_2d | 3d_high_refresh
    public string LocalPath { get; set; } = @"C:\IsolatedApps\app.exe";
    public string Host { get; set; } = "192.168.0.10";
    public string RemoteApp { get; set; } = "TargetApp";
    public string VmName { get; set; } = "IsolatedAppVM";
    public string Resolution { get; set; } = "1920x1080";
    public int Fps { get; set; } = 144;
    public int Bitrate { get; set; } = 80000;
    public string Codec { get; set; } = "HEVC";
    public bool Ifeo { get; set; } = false;
}

public class RootConfig
{
    public string SandboxName { get; set; } = "ZeroDelayBox";
    public Dictionary<string, AppEntry> Apps { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}

internal static class Program
{
    private static readonly string ConfigDir =
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ZeroDelay");
    private static readonly string ConfigPath = Path.Combine(ConfigDir, "apps_config.json");
    private static readonly string BundledMoonlight =
        Path.Combine(AppContext.BaseDirectory, "moonlight", "Moonlight.exe");
    private static readonly string SandboxieStart =
        @"C:\Program Files\Sandboxie-Plus\Start.exe";

    private static readonly HashSet<string> ProtectedExes = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe", "svchost.exe", "csrss.exe", "lsass.exe", "winlogon.exe",
        "cmd.exe", "powershell.exe", "pwsh.exe", "moonlight.exe", "start.exe",
        "taskmgr.exe", "regedit.exe", "zerodelay.exe"
    };

    [DllImport("powrprof.dll")]
    private static extern uint PowerSetActiveScheme(IntPtr userRootPowerKey, ref Guid schemeGuid);

    [STAThread]
    static void Main(string[] args)
    {
        if (args.Length >= 1 && args[0] == "--cleanup-ifeo")
        {
            CleanupAllIfeo();
            return;
        }

        if (args.Length >= 2 && args[0] == "--intercept")
        {
            string exeName = Path.GetFileName(args[1]);
            string[] extraArgs = args.Length > 2 ? args[2..] : Array.Empty<string>();
            var cfg = LoadConfig();
            LaunchApp(exeName, cfg, extraArgs);
            return;
        }

        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new MainForm());
    }

    public static bool IsAdmin()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static void RestartAsAdmin()
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = Environment.ProcessPath!,
                UseShellExecute = true,
                Verb = "runas"
            });
            Application.Exit();
        }
        catch { }
    }

    public static RootConfig LoadConfig()
    {
        Directory.CreateDirectory(ConfigDir);
        if (!File.Exists(ConfigPath))
        {
            var def = new RootConfig();
            def.Apps["SampleApp.exe"] = new AppEntry();
            SaveConfig(def);
            return def;
        }
        try
        {
            var json = File.ReadAllText(ConfigPath);
            var cfg = JsonSerializer.Deserialize<RootConfig>(json) ?? new RootConfig();
            cfg.Apps = new Dictionary<string, AppEntry>(cfg.Apps, StringComparer.OrdinalIgnoreCase);
            return cfg;
        }
        catch
        {
            return new RootConfig();
        }
    }

    public static void SaveConfig(RootConfig cfg)
    {
        Directory.CreateDirectory(ConfigDir);
        if (IsAdmin()) EnsureConfigDirWritable();
        var json = JsonSerializer.Serialize(cfg, new JsonSerializerOptions { WriteIndented = true });
        File.WriteAllText(ConfigPath, json);
    }

    private static void EnsureConfigDirWritable()
    {
        try
        {
            var dirInfo = new DirectoryInfo(ConfigDir);
            var sec = dirInfo.GetAccessControl();
            var usersSid = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
            sec.AddAccessRule(new FileSystemAccessRule(
                usersSid,
                FileSystemRights.Modify,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            dirInfo.SetAccessControl(sec);
        }
        catch { }
    }

    public static (bool ok, string msg) SetIfeo(string exeName, bool enable)
    {
        if (ProtectedExes.Contains(exeName.Trim()))
            return (false, $"시스템 보호 대상({exeName})은 차단할 수 없습니다.");
        if (!IsAdmin())
            return (false, "ADMIN_REQUIRED");

        string subKey = $@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\{exeName}";
        try
        {
            if (enable)
            {
                using var key = Registry.LocalMachine.CreateSubKey(subKey, true);
                key?.SetValue("Debugger", $"\"{Environment.ProcessPath}\" --intercept", RegistryValueKind.String);
                return (true, $"[IFEO 활성] {exeName} 로컬 직접 실행 차단 완료");
            }
            else
            {
                Registry.LocalMachine.DeleteSubKeyTree(subKey, false);
                return (true, $"[IFEO 해제] {exeName} 차단 해제 완료");
            }
        }
        catch (Exception ex)
        {
            return (false, $"레지스트리 오류: {ex.Message}");
        }
    }

    private static void CleanupAllIfeo()
    {
        var cfg = LoadConfig();
        foreach (var kv in cfg.Apps)
        {
            if (kv.Value.Ifeo) SetIfeo(kv.Key, false);
        }
    }

    public static (bool ok, string msg) ApplyZeroDelayOsTuning()
    {
        if (!IsAdmin()) return (false, "ADMIN_REQUIRED");

        try
        {
            Guid highPerf = new("8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c");
            PowerSetActiveScheme(IntPtr.Zero, ref highPerf);

            using (var gpuKey = Registry.LocalMachine.CreateSubKey(@"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", true))
                gpuKey?.SetValue("HwSchMode", 2, RegistryValueKind.DWord);

            using (var mmKey = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile", true))
            {
                mmKey?.SetValue("NetworkThrottlingIndex", unchecked((int)0xFFFFFFFF), RegistryValueKind.DWord);
                mmKey?.SetValue("SystemResponsiveness", 0, RegistryValueKind.DWord);
            }

            using (var nicRoot = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces", true))
            {
                if (nicRoot != null)
                {
                    foreach (var name in nicRoot.GetSubKeyNames())
                    {
                        using var iface = nicRoot.OpenSubKey(name, true);
                        if (iface == null) continue;
                        if (iface.GetValue("IPAddress") != null || iface.GetValue("DhcpIPAddress") != null)
                        {
                            iface.SetValue("TcpAckFrequency", 1, RegistryValueKind.DWord);
                            iface.SetValue("TCPNoDelay", 1, RegistryValueKind.DWord);
                        }
                    }
                }
            }

            return (true, "초저지연 OS 튜닝(고성능 전원·HAGS·Nagle 해제·스로틀링 해제) 적용 완료.\n재부팅 후 완전히 반영됩니다.");
        }
        catch (Exception ex)
        {
            return (false, $"튜닝 실패: {ex.Message}");
        }
    }

    private static bool CheckSunshineReady(string host, int port = 47984, int timeoutMs = 400)
    {
        try
        {
            using var tcp = new TcpClient();
            var task = tcp.ConnectAsync(host, port);
            return task.Wait(timeoutMs) && tcp.Connected;
        }
        catch { return false; }
    }

    private static void StartHyperVVmNative(string vmName)
    {
        try
        {
            var scope = new ManagementScope(@"\\.\root\virtualization\v2");
            scope.Connect();
            var safeName = vmName.Replace("'", "''");
            using var searcher = new ManagementObjectSearcher(
                scope,
                new ObjectQuery($"SELECT * FROM Msvm_ComputerSystem WHERE ElementName = '{safeName}'"));
            foreach (ManagementObject vm in searcher.Get())
            {
                using var inParams = vm.GetMethodParameters("RequestStateChange");
                inParams["RequestedState"] = 2;
                vm.InvokeMethod("RequestStateChange", inParams, null);
            }
        }
        catch { }
    }

    public static (bool ok, string msg) LaunchApp(string exeName, RootConfig cfg, string[]? extraArgs = null)
    {
        if (!cfg.Apps.TryGetValue(exeName, out var app))
            return (false, $"등록되지 않은 앱: {exeName}");

        if (app.Mode == "A_SANDBOX")
        {
            if (!File.Exists(SandboxieStart))
                return (false, $"Sandboxie-Plus가 설치되어 있지 않습니다 ({SandboxieStart})");

            var psi = new ProcessStartInfo(SandboxieStart) { UseShellExecute = false };
            psi.ArgumentList.Add($"/box:{cfg.SandboxName}");
            psi.ArgumentList.Add(app.LocalPath);
            if (extraArgs != null)
            {
                foreach (var a in extraArgs) psi.ArgumentList.Add(a);
            }
            var p = Process.Start(psi);
            if (p != null) try { p.PriorityClass = ProcessPriorityClass.High; } catch { }
            return (true, $"[A: Sandboxie] {exeName} 실행");
        }

        if (app.Mode == "C_GPUP" && !CheckSunshineReady(app.Host))
        {
            StartHyperVVmNative(app.VmName);
            bool ready = false;
            for (int i = 0; i < 50; i++)
            {
                if (CheckSunshineReady(app.Host, 47984, 400)) { ready = true; break; }
                Thread.Sleep(500);
            }
            if (!ready) return (false, $"VM({app.VmName}) 응답 시간 초과 ({app.Host}:47984)");
        }

        string moonlightPath = File.Exists(BundledMoonlight)
            ? BundledMoonlight
            : @"C:\Program Files\Moonlight Game Streaming\Moonlight.exe";

        if (!File.Exists(moonlightPath))
            return (false, $"내장 Moonlight를 찾을 수 없습니다: {moonlightPath}");

        var mPsi = new ProcessStartInfo(moonlightPath)
        {
            UseShellExecute = false,
            WorkingDirectory = Path.GetDirectoryName(moonlightPath)!
        };

        mPsi.ArgumentList.Add("stream");
        mPsi.ArgumentList.Add(app.Host);
        mPsi.ArgumentList.Add(app.RemoteApp);
        mPsi.ArgumentList.Add("--resolution"); mPsi.ArgumentList.Add(app.Resolution);
        mPsi.ArgumentList.Add("--fps"); mPsi.ArgumentList.Add(app.Fps.ToString());
        mPsi.ArgumentList.Add("--bitrate"); mPsi.ArgumentList.Add(app.Bitrate.ToString());
        mPsi.ArgumentList.Add("--video-codec"); mPsi.ArgumentList.Add(app.Codec);
        mPsi.ArgumentList.Add("--video-decoder"); mPsi.ArgumentList.Add("hardware");
        mPsi.ArgumentList.Add("--no-vsync");

        if (app.Profile == "3d_high_refresh")
        {
            mPsi.ArgumentList.Add("--display-mode"); mPsi.ArgumentList.Add("fullscreen");
            mPsi.ArgumentList.Add("--no-absolute-mouse");
            mPsi.ArgumentList.Add("--capture-system-keys"); mPsi.ArgumentList.Add("always");
        }
        else
        {
            mPsi.ArgumentList.Add("--display-mode"); mPsi.ArgumentList.Add("borderless");
            mPsi.ArgumentList.Add("--absolute-mouse");
        }

        var proc = Process.Start(mPsi);
        if (proc != null) try { proc.PriorityClass = ProcessPriorityClass.High; } catch { }
        return (true, $"[{app.Mode}] {exeName} -> {app.Host} 스트리밍 시작");
    }
}

public class MainForm : Form
{
    private RootConfig _cfg;
    private readonly ListView _list;
    private readonly Label _status;
    private readonly NotifyIcon _tray;
    private bool _exiting = false;

    public MainForm()
    {
        _cfg = Program.LoadConfig();
        Text = Program.IsAdmin()
            ? "ZeroDelay 런처 [관리자 권한]"
            : "ZeroDelay 런처 [일반 권한 - IFEO/튜닝 시 자동 승격]";
        Width = 820;
        Height = 460;
        StartPosition = FormStartPosition.CenterScreen;

        _list = new ListView
        {
            Dock = DockStyle.Fill,
            View = View.Details,
            FullRowSelect = true,
            GridLines = true
        };
        _list.Columns.Add("EXE 파일명", 140);
        _list.Columns.Add("모드", 95);
        _list.Columns.Add("프로파일", 115);
        _list.Columns.Add("대상 호스트 / 경로", 210);
        _list.Columns.Add("해상도 / FPS / Bitrate", 160);
        _list.Columns.Add("IFEO 차단", 75);

        var btnBar = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 44, Padding = new Padding(6) };
        var bLaunch = new Button { Text = "실행", Width = 75, Height = 30 };
        var bAdd = new Button { Text = "추가/수정", Width = 90, Height = 30 };
        var bIfeo = new Button { Text = "IFEO 토글", Width = 95, Height = 30 };
        var bTune = new Button { Text = "초저지연 OS 튜닝", Width = 130, Height = 30 };
        var bDel = new Button { Text = "삭제", Width = 70, Height = 30 };
        var bHide = new Button { Text = "트레이 숨김", Width = 95, Height = 30 };

        bLaunch.Click += (_, _) => OnLaunch();
        bAdd.Click += (_, _) => OnAddEdit();
        bIfeo.Click += (_, _) => OnToggleIfeo();
        bTune.Click += (_, _) => OnTune();
        bDel.Click += (_, _) => OnDelete();
        bHide.Click += (_, _) => Hide();

        btnBar.Controls.AddRange(new Control[] { bLaunch, bAdd, bIfeo, bTune, bDel, bHide });

        _status = new Label { Dock = DockStyle.Bottom, Height = 24, BorderStyle = BorderStyle.Fixed3D, Text = "준비 완료" };

        Controls.Add(_list);
        Controls.Add(btnBar);
        Controls.Add(_status);

        var menu = new ContextMenuStrip();
        menu.Items.Add("열기", null, (_, _) => { Show(); WindowState = FormWindowState.Normal; Activate(); });
        menu.Items.Add("완전 종료", null, (_, _) => { _exiting = true; _tray!.Visible = false; Application.Exit(); });

        _tray = new NotifyIcon
        {
            Icon = CreateTrayIcon(),
            Text = "ZeroDelay 런처",
            ContextMenuStrip = menu,
            Visible = true
        };
        _tray.DoubleClick += (_, _) => { Show(); WindowState = FormWindowState.Normal; Activate(); };

        FormClosing += (_, e) =>
        {
            if (!_exiting)
            {
                e.Cancel = true;
                Hide();
            }
        };

        RefreshList();
    }

    private static Icon CreateTrayIcon()
    {
        using var bmp = new Bitmap(32, 32);
        using (var g = Graphics.FromImage(bmp))
        {
            g.Clear(Color.FromArgb(24, 34, 48));
            using var b = new SolidBrush(Color.FromArgb(0, 200, 140));
            g.FillRectangle(b, 7, 7, 18, 18);
        }
        return Icon.FromHandle(bmp.GetHicon());
    }

    private string? SelectedExe() => _list.SelectedItems.Count > 0 ? _list.SelectedItems[0].Text : null;

    private void RefreshList()
    {
        _list.Items.Clear();
        foreach (var kv in _cfg.Apps)
        {
            var a = kv.Value;
            var target = a.Mode == "A_SANDBOX" ? a.LocalPath : $"{a.Host} ({a.RemoteApp})";
            var spec = a.Mode == "A_SANDBOX" ? "0ms 네이티브" : $"{a.Resolution} / {a.Fps}Hz / {a.Bitrate / 1000}M";
            var item = new ListViewItem(new[] { kv.Key, a.Mode, a.Profile, target, spec, a.Ifeo ? "ON" : "OFF" });
            _list.Items.Add(item);
        }
    }

    private void OnLaunch()
    {
        var exe = SelectedExe();
        if (exe == null) return;
        var (ok, msg) = Program.LaunchApp(exe, _cfg);
        _status.Text = msg;
        if (!ok) MessageBox.Show(msg, "실행 실패", MessageBoxButtons.OK, MessageBoxIcon.Error);
    }

    private void OnToggleIfeo()
    {
        var exe = SelectedExe();
        if (exe == null) return;
        var app = _cfg.Apps[exe];
        if (app.Mode == "A_SANDBOX")
        {
            MessageBox.Show("모드 A(Sandboxie)는 IFEO 사용 시 무한 루프가 발생합니다.\nSandboxie의 ForceProcess를 사용하세요.", "경고");
            return;
        }

        var (ok, msg) = Program.SetIfeo(exe, !app.Ifeo);
        if (!ok && msg == "ADMIN_REQUIRED")
        {
            if (MessageBox.Show("IFEO 레지스트리 변경에는 관리자 권한이 필요합니다.\n관리자 권한으로 다시 시작할까요?", "권한 승격", MessageBoxButtons.YesNo) == DialogResult.Yes)
                Program.RestartAsAdmin();
            return;
        }
        if (ok)
        {
            app.Ifeo = !app.Ifeo;
            Program.SaveConfig(_cfg);
            RefreshList();
        }
        _status.Text = msg;
    }

    private void OnTune()
    {
        var (ok, msg) = Program.ApplyZeroDelayOsTuning();
        if (!ok && msg == "ADMIN_REQUIRED")
        {
            if (MessageBox.Show("OS 튜닝에는 관리자 권한이 필요합니다.\n관리자 권한으로 다시 시작할까요?", "권한 승격", MessageBoxButtons.YesNo) == DialogResult.Yes)
                Program.RestartAsAdmin();
            return;
        }
        MessageBox.Show(msg, ok ? "완료" : "오류", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Error);
    }

    private void OnDelete()
    {
        var exe = SelectedExe();
        if (exe == null) return;
        if (_cfg.Apps[exe].Ifeo)
        {
            var (ok, msg) = Program.SetIfeo(exe, false);
            if (!ok && msg == "ADMIN_REQUIRED")
            {
                MessageBox.Show("IFEO가 켜진 앱을 삭제하려면 먼저 관리자 권한으로 실행해 IFEO를 해제해야 합니다.");
                return;
            }
        }
        _cfg.Apps.Remove(exe);
        Program.SaveConfig(_cfg);
        RefreshList();
        _status.Text = $"{exe} 삭제 완료";
    }

    private void OnAddEdit()
    {
        var existingExe = SelectedExe();
        var baseApp = existingExe != null ? _cfg.Apps[existingExe] : new AppEntry();

        using var dlg = new Form { Text = "앱 등록 / 수정", Width = 440, Height = 430, FormBorderStyle = FormBorderStyle.FixedDialog, StartPosition = FormStartPosition.CenterParent };
        var fields = new (string label, string val)[]
        {
            ("EXE 파일명", existingExe ?? "TargetApp.exe"),
            ("모드 (B_REMOTE / C_GPUP / A_SANDBOX)", baseApp.Mode),
            ("프로파일 (3d_high_refresh / seamless_2d)", baseApp.Profile),
            ("호스트 IP (B/C용)", baseApp.Host),
            ("Sunshine 앱 이름", baseApp.RemoteApp),
            ("VM 이름 (C용)", baseApp.VmName),
            ("로컬 경로 (A용)", baseApp.LocalPath),
            ("해상도", baseApp.Resolution),
            ("FPS", baseApp.Fps.ToString()),
            ("Bitrate (Kbps)", baseApp.Bitrate.ToString()),
            ("Codec (HEVC / AV1 / H264)", baseApp.Codec)
        };

        var boxes = new TextBox[fields.Length];
        for (int i = 0; i < fields.Length; i++)
        {
            dlg.Controls.Add(new Label { Text = fields[i].label, Left = 12, Top = 14 + i * 30, Width = 210 });
            boxes[i] = new TextBox { Text = fields[i].val, Left = 228, Top = 10 + i * 30, Width = 180 };
            dlg.Controls.Add(boxes[i]);
        }

        var btnSave = new Button { Text = "저장", Left = 328, Top = 350, Width = 80, DialogResult = DialogResult.OK };
        dlg.Controls.Add(btnSave);
        dlg.AcceptButton = btnSave;

        if (dlg.ShowDialog(this) == DialogResult.OK)
        {
            var exeName = boxes[0].Text.Trim();
            if (string.IsNullOrEmpty(exeName)) return;

            _cfg.Apps[exeName] = new AppEntry
            {
                Mode = boxes[1].Text.Trim(),
                Profile = boxes[2].Text.Trim(),
                Host = boxes[3].Text.Trim(),
                RemoteApp = boxes[4].Text.Trim(),
                VmName = boxes[5].Text.Trim(),
                LocalPath = boxes[6].Text.Trim(),
                Resolution = boxes[7].Text.Trim(),
                Fps = int.TryParse(boxes[8].Text, out var fps) ? fps : 144,
                Bitrate = int.TryParse(boxes[9].Text, out var br) ? br : 80000,
                Codec = boxes[10].Text.Trim(),
                Ifeo = baseApp.Ifeo
            };
            Program.SaveConfig(_cfg);
            RefreshList();
        }
    }
}
