using System;
using System.Drawing;
using System.IO;
using System.Windows.Forms;

namespace UniInjector
{
    /// <summary>The small "Inject DLL" dialog, modelled on the one Process Hacker opens.</summary>
    internal sealed class InjectDialog : Form
    {
        private static string _lastPath = string.Empty;

        private readonly TextBox _pathBox;

        public string DllPath
        {
            get { return (_pathBox.Text ?? string.Empty).Trim().Trim('"'); }
        }

        public InjectDialog(ProcessEntry target)
        {
            Text = "Inject DLL";
            FormBorderStyle = FormBorderStyle.FixedDialog;
            StartPosition = FormStartPosition.CenterParent;
            MinimizeBox = false;
            MaximizeBox = false;
            ShowInTaskbar = false;
            Font = new Font("Segoe UI", 9f);
            ClientSize = new Size(560, 172);
            BackColor = Color.FromArgb(240, 240, 240);
            AutoScaleMode = AutoScaleMode.Dpi;

            var targetLabel = new Label();
            targetLabel.AutoSize = true;
            targetLabel.Margin = new Padding(0, 0, 0, 2);
            targetLabel.Text = "Target:  " + target.Name + "  (PID " + target.Pid + ", "
                               + (target.Arch == TargetArch.Unknown ? "architecture unknown" : target.ArchText) + ")";
            targetLabel.ForeColor = Color.FromArgb(45, 50, 62);

            var hintLabel = new Label();
            hintLabel.AutoSize = true;
            hintLabel.Margin = new Padding(0, 0, 0, 14);
            hintLabel.Text = "The DLL must match the target architecture.";
            hintLabel.ForeColor = Color.FromArgb(110, 116, 130);

            var nameLabel = new Label();
            nameLabel.AutoSize = true;
            nameLabel.Margin = new Padding(0, 0, 0, 4);
            nameLabel.Text = "DLL &file name:";

            _pathBox = new TextBox();
            _pathBox.Text = _lastPath;
            _pathBox.BorderStyle = BorderStyle.FixedSingle;
            _pathBox.Dock = DockStyle.Fill;
            _pathBox.Margin = new Padding(0, 3, 8, 0);

            var browseButton = new Button();
            browseButton.Text = "&Browse...";
            browseButton.AutoSize = true;
            browseButton.MinimumSize = new Size(92, 25);
            browseButton.Margin = new Padding(0, 1, 0, 0);
            browseButton.Click += OnBrowseClick;

            var body = new TableLayoutPanel();
            body.Dock = DockStyle.Fill;
            body.ColumnCount = 2;
            body.RowCount = 4;
            body.Padding = new Padding(14, 12, 14, 6);
            body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f));
            body.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            body.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            body.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            body.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            body.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            body.Controls.Add(targetLabel, 0, 0);
            body.SetColumnSpan(targetLabel, 2);
            body.Controls.Add(hintLabel, 0, 1);
            body.SetColumnSpan(hintLabel, 2);
            body.Controls.Add(nameLabel, 0, 2);
            body.SetColumnSpan(nameLabel, 2);
            body.Controls.Add(_pathBox, 0, 3);
            body.Controls.Add(browseButton, 1, 3);

            var buttons = new FlowLayoutPanel();
            buttons.Dock = DockStyle.Bottom;
            buttons.AutoSize = true;
            buttons.FlowDirection = FlowDirection.RightToLeft;
            buttons.Padding = new Padding(0, 4, 14, 12);

            var cancelButton = new Button();
            cancelButton.Text = "Cancel";
            cancelButton.DialogResult = DialogResult.Cancel;
            cancelButton.Size = new Size(88, 28);

            var injectButton = new Button();
            injectButton.Text = "&Inject";
            injectButton.DialogResult = DialogResult.OK;
            injectButton.Size = new Size(88, 28);

            buttons.Controls.Add(cancelButton);
            buttons.Controls.Add(injectButton);

            AcceptButton = injectButton;
            CancelButton = cancelButton;

            Controls.Add(body);
            Controls.Add(buttons);

            FormClosing += OnFormClosing;
        }

        private void OnBrowseClick(object sender, EventArgs e)
        {
            using (var dialog = new OpenFileDialog())
            {
                dialog.Title = "Select the DLL to inject";
                dialog.Filter = "Dynamic link libraries (*.dll)|*.dll|All files (*.*)|*.*";
                dialog.CheckFileExists = true;

                string current = DllPath;
                if (current.Length > 0 && File.Exists(current)) dialog.FileName = current;

                if (dialog.ShowDialog(this) == DialogResult.OK) _pathBox.Text = dialog.FileName;
            }
        }

        private void OnFormClosing(object sender, FormClosingEventArgs e)
        {
            if (DialogResult != DialogResult.OK) return;

            string path = DllPath;
            if (path.Length == 0 || !File.Exists(path))
            {
                MessageBox.Show(this, "Select an existing DLL file first.", "Inject DLL",
                                MessageBoxButtons.OK, MessageBoxIcon.Warning);
                e.Cancel = true;
                return;
            }

            _lastPath = path;
        }
    }
}
