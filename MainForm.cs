using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;

namespace ZeroDelaySandbox;

public class MainForm : Form
{
    private readonly List<SandboxSession> _sessions = new();
    private readonly Panel _dropZone;
    private readonly Label _dropLabel;
    private readonly RadioButton _rbAppContainer;
    private readonly RadioButton _rbLowIntegrity;
    private readonly CheckBox _chkInternet;
    private readonly CheckBox _chkClipboard;
    private readonly CheckBox _chkAutoClean;
    private readonly ListView _list;
    private readonly Label _statusBar;
    private readonly System.Windows.Forms.Timer _monitorTimer;

    public MainForm(string? initialPath = null)
    {
        Text = "ZeroDelay Sandbox — 무지연 단일 PC 격리 실행기";
        Width = 840;
        Height = 560;
        MinimumSize = new Size(740, 480);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Color.FromArgb(245, 247, 250);

        // 1. 상단 드래그 앤 드롭 존
        _dropZone = new Panel
        {
            Dock = DockStyle.Top,
            Height = 135,
            Padding = new Padding(12),
            BackColor = Color.FromArgb(22, 32, 46),
            AllowDrop = true,
            Cursor = Cursors.Hand
        };

        _dropLabel = new Label
        {
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleCenter,
            ForeColor = Color.FromArgb(230, 245, 240),
            Font = new Font("Malgun Gothic", 12F, FontStyle.Bold),
            Text = "여기에 .exe 파일(또는 앱 폴더)을 끌어다 놓으세요\n\n(클릭해서 파일 직접 선택 · 0ms 네이티브 속도 즉시 격리 실행)"
        };
        _dropZone.Controls.Add(_dropLabel);

        _dropZone.DragEnter += OnDragEnter;
        _dropZone.DragLeave += (_, _) => _dropZone.BackColor = Color.FromArgb(22, 32, 46);
        _dropZone.DragDrop += OnDragDrop;
        _dropLabel.AllowDrop = true;
        _dropLabel.DragEnter += OnDragEnter;
        _dropLabel.DragDrop += OnDragDrop;
        _dropZone.Click += (_, _) => PickAndLaunchExe();
        _dropLabel.Click += (_, _) => PickAndLaunchExe();

        // 2. 격리 옵션 바
        var optPanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 46,
            Padding = new Padding(10, 10, 10, 4),
            BackColor = Color.White
        };

        _rbAppContainer = new RadioButton
        {
            Text = "강력 격리 (AppContainer · 권장)",
            Checked = true,
            AutoSize = true,
            Margin = new Padding(4, 4, 14, 4),
            Font = new Font("Malgun Gothic", 9.5F, FontStyle.Bold)
        };
        _rbLowIntegrity = new RadioButton
        {
            Text = "호환 격리 (Low Integrity)",
            AutoSize = true,
            Margin = new Padding(4, 4, 18, 4),
            Font = new Font("Malgun Gothic", 9.5F)
        };
        _chkInternet = new CheckBox
        {
            Text = "인터넷 허용",
            Checked = true,
            AutoSize = true,
            Margin = new Padding(4, 5, 12, 4)
        };
        _chkClipboard = new CheckBox
        {
            Text = "클립보드 차단",
            Checked = true,
            AutoSize = true,
            Margin = new Padding(4, 5, 12, 4)
        };
        _chkAutoClean = new CheckBox
        {
            Text = "종료 시 흔적 자동 삭제",
            Checked = true,
            AutoSize = true,
            Margin = new Padding(4, 5, 4, 4)
        };

        _rbAppContainer.CheckedChanged += (_, _) => _chkInternet.Enabled = _rbAppContainer.Checked;

        optPanel.Controls.AddRange(new Control[]
        {
            _rbAppContainer, _rbLowIntegrity, _chkInternet, _chkClipboard, _chkAutoClean
        });

        // 3. 격리 실행 목록
        _list = new ListView
        {
            Dock = DockStyle.Fill,
            View = View.Details,
            FullRowSelect = true,
            GridLines = true,
            Font = new Font("Malgun Gothic", 9.5F)
        };
        _list.Columns.Add("앱 이름", 160);
        _list.Columns.Add("격리 방식", 125);
        _list.Columns.Add("PID", 70);
        _list.Columns.Add("상태", 155);
        _list.Columns.Add("격리 저장 공간", 290);

        // 4. 하단 제어 버튼
        var btnBar = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom,
            Height = 46,
            Padding = new Padding(8, 6, 8, 6),
            BackColor = Color.White
        };

        var bPick = new Button { Text = "EXE 열기...", Width = 95, Height = 32 };
        var bKill = new Button { Text = "강제 종료 (자식 포함)", Width = 145, Height = 32 };
        var bOpenBox = new Button { Text = "격리 폴더 열기", Width = 115, Height = 32 };
        var bClean = new Button { Text = "흔적 즉시 삭제", Width = 115, Height = 32 };
        var bRelaunch = new Button { Text = "다시 실행", Width = 90, Height = 32 };

        bPick.Click += (_, _) => PickAndLaunchExe();
        bKill.Click += (_, _) => KillSelected();
        bOpenBox.Click += (_, _) => OpenSelectedBox();
        bClean.Click += (_, _) => CleanSelected();
        bRelaunch.Click += (_, _) => RelaunchSelected();

        btnBar.Controls.AddRange(new Control[] { bPick, bKill, bOpenBox, bClean, bRelaunch });

        _statusBar = new Label
        {
            Dock = DockStyle.Bottom,
            Height = 26,
            BorderStyle = BorderStyle.Fixed3D,
            TextAlign = ContentAlignment.MiddleLeft,
            Text = "준비 완료 — 외부 도구 없이 Windows 커널 격리(0ms 지연)로 즉시 실행합니다."
        };

        Controls.Add(_list);
        Controls.Add(optPanel);
        Controls.Add(_dropZone);
        Controls.Add(btnBar);
        Controls.Add(_statusBar);

        _monitorTimer = new System.Windows.Forms.Timer { Interval = 1000 };
        _monitorTimer.Tick += (_, _) => PollSessions();
        _monitorTimer.Start();

        FormClosing += (_, _) =>
        {
            _monitorTimer.Stop();
            foreach (var s in _sessions.Where(x => !x.IsExited))
            {
                SandboxEngine.TerminateSession(s);
                if (s.AutoCleanupOnExit) SandboxEngine.CleanupSession(s);
            }
        };

        if (!string.IsNullOrWhiteSpace(initialPath))
        {
            Shown += (_, _) => HandleDroppedPath(initialPath);
        }
    }

    private void OnDragEnter(object? sender, DragEventArgs e)
    {
        if (e.Data?.GetDataPresent(DataFormats.FileDrop) == true)
        {
            e.Effect = DragDropEffects.Copy;
            _dropZone.BackColor = Color.FromArgb(14, 92, 72);
        }
    }

    private void OnDragDrop(object? sender, DragEventArgs e)
    {
        _dropZone.BackColor = Color.FromArgb(22, 32, 46);
        if (e.Data?.GetData(DataFormats.FileDrop) is string[] paths)
        {
            foreach (var p in paths)
            {
                HandleDroppedPath(p);
            }
        }
    }

    private void PickAndLaunchExe()
    {
        using var ofd = new OpenFileDialog
        {
            Title = "격리 실행할 .exe 파일 선택",
            Filter = "실행 파일 (*.exe)|*.exe|모든 파일 (*.*)|*.*"
        };
        if (ofd.ShowDialog(this) == DialogResult.OK)
        {
            HandleDroppedPath(ofd.FileName);
        }
    }

    private void HandleDroppedPath(string path)
    {
        string? exePath = null;

        if (File.Exists(path) && path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            exePath = path;
        }
        else if (Directory.Exists(path))
        {
            var exes = Directory.GetFiles(path, "*.exe", SearchOption.TopDirectoryOnly);
            if (exes.Length == 1)
            {
                exePath = exes[0];
            }
            else if (exes.Length > 1)
            {
                using var ofd = new OpenFileDialog
                {
                    Title = "폴더 내에서 실행할 메인 .exe를 선택하세요",
                    InitialDirectory = path,
                    Filter = "실행 파일 (*.exe)|*.exe"
                };
                if (ofd.ShowDialog(this) == DialogResult.OK)
                    exePath = ofd.FileName;
            }
            else
            {
                MessageBox.Show("선택한 폴더 안에 .exe 파일이 없습니다.", "안내", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
        }
        else
        {
            MessageBox.Show(".exe 파일 또는 .exe가 들어있는 폴더를 올려 주세요.", "안내", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        if (string.IsNullOrEmpty(exePath)) return;

        var opts = new LaunchOptions
        {
            Mode = _rbAppContainer.Checked ? IsolationMode.AppContainer : IsolationMode.LowIntegrity,
            AllowInternet = _chkInternet.Checked,
            BlockClipboard = _chkClipboard.Checked,
            AutoCleanupOnExit = _chkAutoClean.Checked
        };

        try
        {
            _statusBar.Text = $"격리 공간 준비 중: {Path.GetFileName(exePath)}...";
            Application.DoEvents();

            var session = SandboxEngine.LaunchIsolated(exePath, opts);
            _sessions.Insert(0, session);
            RefreshList();
            _statusBar.Text = $"[격리 실행 완료] {session.AppName} (PID {session.ProcessId}, {FormatMode(session.Mode)})";
        }
        catch (Exception ex)
        {
            _statusBar.Text = $"실행 실패: {ex.Message}";
            MessageBox.Show(ex.Message, "격리 실행 오류", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void PollSessions()
    {
        bool changed = false;
        foreach (var s in _sessions)
        {
            if (!s.IsExited && !SandboxEngine.IsProcessRunning(s))
            {
                SandboxEngine.TerminateSession(s);
                if (s.AutoCleanupOnExit)
                {
                    SandboxEngine.CleanupSession(s);
                }
                changed = true;
            }
        }
        if (changed) RefreshList();
    }

    private SandboxSession? SelectedSession()
    {
        if (_list.SelectedIndices.Count == 0) return null;
        int idx = _list.SelectedIndices[0];
        return idx >= 0 && idx < _sessions.Count ? _sessions[idx] : null;
    }

    private void KillSelected()
    {
        var s = SelectedSession();
        if (s == null) return;
        SandboxEngine.TerminateSession(s);
        if (s.AutoCleanupOnExit) SandboxEngine.CleanupSession(s);
        RefreshList();
        _statusBar.Text = $"[강제 종료] {s.AppName} 및 하위 프로세스를 모두 종료했습니다.";
    }

    private void OpenSelectedBox()
    {
        var s = SelectedSession();
        if (s == null) return;
        if (Directory.Exists(s.BoxDir))
        {
            Process.Start(new ProcessStartInfo("explorer.exe", s.BoxDir) { UseShellExecute = true });
        }
        else
        {
            MessageBox.Show("격리 폴더가 이미 삭제되었습니다.", "안내");
        }
    }

    private void CleanSelected()
    {
        var s = SelectedSession();
        if (s == null) return;
        SandboxEngine.CleanupSession(s);
        RefreshList();
        _statusBar.Text = $"[삭제 완료] {s.AppName} 격리 흔적을 제거했습니다.";
    }

    private void RelaunchSelected()
    {
        var s = SelectedSession();
        if (s == null) return;
        HandleDroppedPath(s.OriginalPath);
    }

    private static string FormatMode(IsolationMode m) =>
        m == IsolationMode.AppContainer ? "AppContainer (강력)" : "Low Integrity (호환)";

    private void RefreshList()
    {
        int selectedIdx = _list.SelectedIndices.Count > 0 ? _list.SelectedIndices[0] : -1;
        _list.BeginUpdate();
        _list.Items.Clear();
        foreach (var s in _sessions)
        {
            var item = new ListViewItem(new[]
            {
                s.AppName,
                FormatMode(s.Mode),
                s.ProcessId.ToString(),
                s.StatusText,
                s.IsCleaned ? "(삭제됨)" : s.BoxDir
            });
            _list.Items.Add(item);
        }
        if (selectedIdx >= 0 && selectedIdx < _list.Items.Count)
            _list.Items[selectedIdx].Selected = true;
        _list.EndUpdate();
    }
}
