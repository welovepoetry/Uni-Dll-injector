using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace UniInjector
{
    /// <summary>
    /// Main window in the style of Process Hacker: menu bar, toolbar with a filter box, a process
    /// list, a context menu that injects into the selected process, and a status bar.
    /// </summary>
    internal sealed class MainForm : Form
    {
        private const uint EM_SETCUEBANNER = 0x1501;

        private static readonly Color SystemRowColor = Color.FromArgb(231, 241, 251);
        private static readonly Color SuccessColor = Color.FromArgb(21, 128, 61);
        private static readonly Color FailureColor = Color.FromArgb(185, 28, 28);
        private static readonly Color ResultColor = Color.FromArgb(64, 70, 84);

        private ListView _processList;
        private ImageList _rowHeight;
        private TextBox _filterBox;
        private ToolStripButton _injectButton;
        private ToolStripStatusLabel _countLabel;
        private ToolStripStatusLabel _selectedLabel;
        private ToolStripStatusLabel _resultLabel;

        private List<ProcessEntry> _processes = new List<ProcessEntry>();
        private int _lastPid;
        private bool _busy;

        internal int ListedProcessCount
        {
            get { return _processes.Count; }
        }

        public MainForm()
        {
            SuspendLayout();

            Text = BuildWindowTitle();
            ClientSize = new Size(940, 620);
            MinimumSize = new Size(780, 460);
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Segoe UI", 9f);
            BackColor = Color.FromArgb(240, 240, 240);

            var menu = BuildMenu();
            var topBar = BuildTopBar();
            var list = BuildProcessList();
            var status = BuildStatusBar();

            var root = new TableLayoutPanel();
            root.Dock = DockStyle.Fill;
            root.ColumnCount = 1;
            root.RowCount = 4;
            root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.Absolute, 30f));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            menu.Dock = DockStyle.Fill;
            topBar.Dock = DockStyle.Fill;
            list.Dock = DockStyle.Fill;
            status.Dock = DockStyle.Fill;

            root.Controls.Add(menu, 0, 0);
            root.Controls.Add(topBar, 0, 1);
            root.Controls.Add(list, 0, 2);
            root.Controls.Add(status, 0, 3);
            Controls.Add(root);
            MainMenuStrip = menu;

            ResumeLayout(true);

            Load += OnFormLoad;
            FormClosed += delegate { _rowHeight.Dispose(); };
            _filterBox.TextChanged += delegate { ApplyFilter(); };
            _processList.SelectedIndexChanged += OnSelectionChanged;
            _processList.Resize += delegate { SizeColumns(); };
            _processList.DoubleClick += OnInjectClick;
        }

        private static string BuildWindowTitle()
        {
            string user = Environment.UserDomainName + "\\" + Environment.UserName;
            return "UNI DLL Injector [" + user + "]"
                   + (Injector.IsElevated ? " [Administrator]" : string.Empty);
        }

        // ---------------------------------------------------------------- menus

        private MenuStrip BuildMenu()
        {
            var menu = new MenuStrip();

            var file = new ToolStripMenuItem("&File");
            file.DropDownItems.Add(CreateMenuItem("&Inject DLL...", Keys.Control | Keys.I, OnInjectClick));
            file.DropDownItems.Add(CreateMenuItem("&Refresh", Keys.F5, OnRefreshClick));
            file.DropDownItems.Add(new ToolStripSeparator());
            file.DropDownItems.Add(CreateMenuItem("E&xit", Keys.None, delegate { Close(); }));

            var tools = new ToolStripMenuItem("&Tools");
            tools.DropDownItems.Add(CreateMenuItem("Run as &administrator", Keys.None, OnElevateClick));

            var help = new ToolStripMenuItem("&Help");
            help.DropDownItems.Add(CreateMenuItem("&About UNI DLL Injector", Keys.None, OnAboutClick));

            menu.Items.Add(file);
            menu.Items.Add(tools);
            menu.Items.Add(help);
            return menu;
        }

        private static ToolStripMenuItem CreateMenuItem(string text, Keys shortcut, EventHandler handler)
        {
            var item = new ToolStripMenuItem(text);
            item.Click += handler;

            if (shortcut != Keys.None)
            {
                item.ShortcutKeys = shortcut;
                item.ShowShortcutKeys = true;
            }

            return item;
        }

        private ContextMenuStrip BuildContextMenu()
        {
            var context = new ContextMenuStrip();
            context.Items.Add(CreateMenuItem("&Inject DLL...", Keys.None, OnInjectClick));
            context.Items.Add(new ToolStripSeparator());
            context.Items.Add(CreateMenuItem("&Copy PID", Keys.None, OnCopyPidClick));
            context.Items.Add(CreateMenuItem("Re&fresh list", Keys.None, OnRefreshClick));
            return context;
        }

        // -------------------------------------------------------------- toolbar

        /// <summary>Toolbar on the left, filter box on the right, both laid out by a grid.</summary>
        private Control BuildTopBar()
        {
            var bar = new TableLayoutPanel();
            bar.ColumnCount = 2;
            bar.RowCount = 1;
            bar.Margin = new Padding(0);
            bar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            bar.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 300f));
            bar.RowStyles.Add(new RowStyle(SizeType.Percent, 100f));

            var toolbar = new ToolStrip();
            toolbar.Dock = DockStyle.Fill;
            toolbar.GripStyle = ToolStripGripStyle.Hidden;
            toolbar.RenderMode = ToolStripRenderMode.System;
            toolbar.Padding = new Padding(2, 1, 2, 1);

            _injectButton = new ToolStripButton("Inject DLL");
            _injectButton.Image = CreateInjectIcon();
            _injectButton.DisplayStyle = ToolStripItemDisplayStyle.ImageAndText;
            _injectButton.ToolTipText = "Inject a DLL into the selected process (Ctrl+I)";
            _injectButton.Click += OnInjectClick;

            var refreshButton = new ToolStripButton("Refresh");
            refreshButton.Image = CreateRefreshIcon();
            refreshButton.DisplayStyle = ToolStripItemDisplayStyle.ImageAndText;
            refreshButton.ToolTipText = "Refresh the process list (F5)";
            refreshButton.Click += OnRefreshClick;

            toolbar.Items.Add(_injectButton);
            toolbar.Items.Add(refreshButton);

            var filterPanel = new TableLayoutPanel();
            filterPanel.ColumnCount = 2;
            filterPanel.RowCount = 1;
            filterPanel.Dock = DockStyle.Fill;
            filterPanel.Margin = new Padding(0);
            filterPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            filterPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));

            var filterLabel = new Label();
            filterLabel.Text = "Filter:";
            filterLabel.AutoSize = true;
            filterLabel.Anchor = AnchorStyles.Left;
            filterLabel.Margin = new Padding(0, 9, 6, 0);

            _filterBox = new TextBox();
            _filterBox.BorderStyle = BorderStyle.FixedSingle;
            _filterBox.Dock = DockStyle.Fill;
            _filterBox.Margin = new Padding(0, 6, 8, 5);

            filterPanel.Controls.Add(filterLabel, 0, 0);
            filterPanel.Controls.Add(_filterBox, 1, 0);

            bar.Controls.Add(toolbar, 0, 0);
            bar.Controls.Add(filterPanel, 1, 0);
            return bar;
        }

        private static Image CreateInjectIcon()
        {
            var bitmap = new Bitmap(16, 16);
            using (Graphics graphics = Graphics.FromImage(bitmap))
            {
                graphics.SmoothingMode = SmoothingMode.AntiAlias;
                using (var brush = new SolidBrush(Color.FromArgb(32, 140, 72)))
                {
                    graphics.FillPolygon(brush, new[]
                    {
                        new Point(4, 2), new Point(13, 8), new Point(4, 14)
                    });
                }
            }

            return bitmap;
        }

        private static Image CreateRefreshIcon()
        {
            var bitmap = new Bitmap(16, 16);
            using (Graphics graphics = Graphics.FromImage(bitmap))
            {
                graphics.SmoothingMode = SmoothingMode.AntiAlias;
                using (var pen = new Pen(Color.FromArgb(30, 106, 196), 2f))
                {
                    graphics.DrawArc(pen, 2, 3, 11, 11, 40, 290);
                }
                using (var brush = new SolidBrush(Color.FromArgb(30, 106, 196)))
                {
                    graphics.FillPolygon(brush, new[]
                    {
                        new Point(10, 0), new Point(15, 4), new Point(9, 6)
                    });
                }
            }

            return bitmap;
        }

        // ----------------------------------------------------------- process list

        private ListView BuildProcessList()
        {
            _rowHeight = new ImageList();
            _rowHeight.ImageSize = new Size(1, 21);

            _processList = new ListView();
            _processList.View = View.Details;
            _processList.FullRowSelect = true;
            _processList.MultiSelect = false;
            _processList.HideSelection = false;
            _processList.BorderStyle = BorderStyle.None;
            _processList.BackColor = Color.White;
            _processList.ForeColor = Color.FromArgb(26, 30, 38);
            _processList.SmallImageList = _rowHeight;
            _processList.ShowItemToolTips = true;
            _processList.ContextMenuStrip = BuildContextMenu();
            _processList.Columns.Add("Process", 230);
            _processList.Columns.Add("PID", 70, HorizontalAlignment.Right);
            _processList.Columns.Add("Arch", 60);
            _processList.Columns.Add("Session", 64, HorizontalAlignment.Right);
            _processList.Columns.Add("Path", 420);
            return _processList;
        }

        private StatusStrip BuildStatusBar()
        {
            var status = new StatusStrip();

            _countLabel = new ToolStripStatusLabel("Processes: 0");
            _countLabel.BorderSides = ToolStripStatusLabelBorderSides.Right;
            _countLabel.BorderStyle = Border3DStyle.Etched;

            _selectedLabel = new ToolStripStatusLabel(string.Empty);
            _selectedLabel.BorderSides = ToolStripStatusLabelBorderSides.Right;
            _selectedLabel.BorderStyle = Border3DStyle.Etched;
            _selectedLabel.AutoSize = false;
            _selectedLabel.Width = 260;
            _selectedLabel.TextAlign = ContentAlignment.MiddleLeft;
            _selectedLabel.AutoToolTip = true;

            _resultLabel = new ToolStripStatusLabel("Ready");
            _resultLabel.Spring = true;
            _resultLabel.TextAlign = ContentAlignment.MiddleLeft;
            _resultLabel.AutoToolTip = true;

            var environmentLabel = new ToolStripStatusLabel(
                Injector.ArchText(Injector.CurrentArch) + (Injector.IsElevated ? " - Administrator" : " - Standard user"));

            environmentLabel.Margin = new Padding(6, 3, 12, 2);

            status.Items.Add(_countLabel);
            status.Items.Add(_selectedLabel);
            status.Items.Add(_resultLabel);
            status.Items.Add(environmentLabel);
            return status;
        }

        // ---------------------------------------------------------------- events

        private void OnFormLoad(object sender, EventArgs e)
        {
            Native.SendMessage(_filterBox.Handle, EM_SETCUEBANNER, (IntPtr)1, "Search name, PID or path");
            Injector.EnableDebugPrivilege();
            LoadProcesses(false);
        }

        private void OnRefreshClick(object sender, EventArgs e)
        {
            LoadProcesses(true);
        }

        private void OnSelectionChanged(object sender, EventArgs e)
        {
            ProcessEntry entry = SelectedEntry();
            if (entry == null)
            {
                _selectedLabel.Text = string.Empty;
                return;
            }

            _lastPid = entry.Pid;
            _selectedLabel.Text = entry.Name + " (" + entry.Pid + "), " + entry.ArchText
                                  + (entry.Session >= 0 ? ", session " + entry.Session : string.Empty);
        }

        private void OnCopyPidClick(object sender, EventArgs e)
        {
            ProcessEntry entry = SelectedEntry();
            if (entry == null) return;

            try
            {
                Clipboard.SetText(entry.Pid.ToString());
                SetResult("Copied PID " + entry.Pid + " to the clipboard.", true);
            }
            catch (Exception ex)
            {
                SetResult("Could not copy the PID: " + ex.Message, false);
            }
        }

        private async void OnInjectClick(object sender, EventArgs e)
        {
            if (_busy) return;

            ProcessEntry entry = SelectedEntry();
            if (entry == null)
            {
                SetResult("Select a process first.", false);
                return;
            }

            string dllPath;
            using (var dialog = new InjectDialog(entry))
            {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                dllPath = dialog.DllPath;
            }

            _busy = true;
            _injectButton.Enabled = false;
            SetResult("Injecting " + Path.GetFileName(dllPath) + " into " + entry.Name + "...", null);

            int pid = entry.Pid;
            InjectResult result;
            try
            {
                result = await Task.Run(() => CrossArch.Run(pid, dllPath));
            }
            catch (Exception ex)
            {
                result = InjectResult.Failure(ex.Message);
            }
            finally
            {
                _busy = false;
                _injectButton.Enabled = true;
            }

            SetResult(result.Message, result.Ok);
            if (!result.Ok)
            {
                MessageBox.Show(this, result.Message, "DLL injection failed",
                                MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void OnElevateClick(object sender, EventArgs e)
        {
            try
            {
                var start = new ProcessStartInfo(Application.ExecutablePath);
                start.UseShellExecute = true;
                start.Verb = "runas";
                Process.Start(start);
                Close();
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Could not restart as administrator: " + ex.Message,
                                "Run as administrator", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        private void OnAboutClick(object sender, EventArgs e)
        {
            MessageBox.Show(this,
                            "UNI DLL Injector" + Environment.NewLine + Environment.NewLine
                            + "Injects a DLL of your choice into a running process using the native loader"
                            + " (ntdll!LdrLoadDll) from a remote thread, the same loader path Process Hacker uses."
                            + Environment.NewLine + Environment.NewLine
                            + "Run as administrator for protected processes.",
                            "About UNI DLL Injector", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        // ------------------------------------------------------------------ data

        private void LoadProcesses(bool manual)
        {
            if (_busy) return;

            Cursor previous = Cursor;
            Cursor = Cursors.WaitCursor;
            try
            {
                _processes = ProcessList.Get();
                ApplyFilter();
                SizeColumns();
            }
            catch (Exception ex)
            {
                SetResult("Could not enumerate processes: " + ex.Message, false);
            }
            finally
            {
                Cursor = previous;
            }

            _countLabel.Text = "Processes: " + _processes.Count;
            if (manual)
            {
                SetResult("Process list refreshed (" + _processes.Count + " processes).", true);
            }
        }

        private void ApplyFilter()
        {
            string query = (_filterBox.Text ?? string.Empty).Trim();
            int keep = _lastPid;

            _processList.BeginUpdate();
            try
            {
                _processList.Items.Clear();
                foreach (ProcessEntry entry in _processes)
                {
                    if (!ProcessList.Matches(entry, query)) continue;

                    var item = new ListViewItem(entry.Name);
                    item.Tag = entry;
                    item.ToolTipText = entry.Path ?? string.Empty;
                    item.SubItems.Add(entry.Pid.ToString());
                    item.SubItems.Add(entry.ArchText);
                    item.SubItems.Add(entry.Session >= 0 ? entry.Session.ToString() : "-");
                    item.SubItems.Add(entry.Path ?? string.Empty);

                    item.UseItemStyleForSubItems = false;
                    for (int i = 0; i < item.SubItems.Count; i++) item.SubItems[i].ForeColor = _processList.ForeColor;
                    item.SubItems[2].ForeColor = entry.Arch == TargetArch.X86
                        ? Color.FromArgb(178, 106, 22)
                        : entry.Arch == TargetArch.X64 ? Color.FromArgb(31, 106, 196) : Color.Gray;

                    // Session 0 holds services and system processes; Process Hacker tints those rows.
                    if (entry.Session == 0)
                    {
                        item.BackColor = SystemRowColor;
                        for (int i = 0; i < item.SubItems.Count; i++) item.SubItems[i].BackColor = SystemRowColor;
                    }

                    _processList.Items.Add(item);
                    if (entry.Pid == keep)
                    {
                        item.Selected = true;
                        _processList.FocusedItem = item;
                    }
                }
            }
            finally
            {
                _processList.EndUpdate();
            }

            SizeColumns();
        }

        private void SizeColumns()
        {
            if (_processList.Columns.Count < 5) return;

            int used = 0;
            for (int i = 0; i < 4; i++) used += _processList.Columns[i].Width;

            bool scrollBar = _processList.Items.Count * 21 > _processList.ClientSize.Height;
            int reserve = scrollBar ? SystemInformation.VerticalScrollBarWidth + 2 : 4;
            int remaining = _processList.ClientSize.Width - used - reserve;
            _processList.Columns[4].Width = Math.Max(140, remaining);
        }

        private ProcessEntry SelectedEntry()
        {
            if (_processList.SelectedItems.Count == 0) return null;
            return _processList.SelectedItems[0].Tag as ProcessEntry;
        }

        private void SetResult(string message, bool? ok)
        {
            _resultLabel.Text = message ?? string.Empty;
            _resultLabel.ForeColor = !ok.HasValue
                ? ResultColor
                : ok.Value ? SuccessColor : FailureColor;
        }
    }
}
