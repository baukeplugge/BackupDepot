// Backup Depot Setup: the window.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Runtime.Versioning;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

[assembly: AssemblyTitle("Backup Depot Setup")]
[assembly: AssemblyProduct("Backup Depot")]
[assembly: AssemblyDescription("Backup target for VMware Cloud Foundation")]
[assembly: AssemblyVersion("1.46.0.0")]
[assembly: TargetFramework(".NETFramework,Version=v4.8")]

namespace BackupDepot
{
    static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new SetupForm(args.Length > 0 ? args[0] : ""));
        }
    }

    /// <summary>A product that backs up to the appliance, with the folder it gets.</summary>
    class Product
    {
        public CheckBox Box;
        public Label PathLabel;
        public string Name, Hint, Folder, Match;
        public bool Default;
    }

    class SetupForm : Form
    {
        readonly Product[] products =
        {
            new Product { Name = "vCenter", Hint = "File-based backup from the vCenter management interface", Folder = "vcf/vcenter", Match = "^vcenter$", Default = true },
            new Product { Name = "SDDC Manager and NSX Manager", Hint = "One backup location for both, set in VCF Operations", Folder = "vcf/sddc-manager", Match = "^sddc(-manager)?$", Default = true },
            new Product { Name = "NSX Manager without SDDC Manager", Hint = "Only for an NSX Manager that SDDC Manager does not manage", Folder = "vcf/nsx", Match = "^nsx(-manager)?$" },
            new Product { Name = "VCF Operations and VCF Automation", Hint = "VCF Management backup, one location per VCF instance", Folder = "vcf/operations", Match = "^(vcf-)?operations(-automation)?$" }
        };
        TextBox otherFolders, exportFile, exportPassphrase;
        Label exportInfo;
        ConfigExport export;
        static readonly Color Blue = ColorTranslator.FromHtml("#0072a3");
        static readonly Color Navy = ColorTranslator.FromHtml("#0f2440");
        static readonly Color Light = ColorTranslator.FromHtml("#49afd9");
        static readonly Color Muted = ColorTranslator.FromHtml("#5b6b7c");

        readonly string folder = AppDomain.CurrentDomain.BaseDirectory;
        readonly Dictionary<string, Control> fields = new Dictionary<string, Control>();
        readonly Dictionary<string, Panel> pages = new Dictionary<string, Panel>();
        readonly Dictionary<string, Button> steps = new Dictionary<string, Button>();
        readonly string[] wizard = { "vCenter", "Restore", "Network", "Accounts", "Machine", "Backups", "Install" };
        readonly string[] updateWizard = { "vCenter", "Update", "Install" };
        // Only for an appliance that has no web interface yet, for example after a failed installation.
        readonly string[] firstInstallWizard = { "vCenter", "Update", "Backups", "Install" };
        readonly List<Control> firstInstall = new List<Control>();
        ApplianceState appliance;       // read from the VM; null = not yet
        Label versions;
        LinkLabel newer;
        Release release;                // a newer setup program on GitHub
        const string Repository = "https://github.com/baukeplugge/BackupDepot";
        static readonly string Version = Assembly.GetExecutingAssembly().GetName().Version.ToString(3);
        Dictionary<string, string> stored = new Dictionary<string, string>();

        Panel content;
        Label title, subtitle, status, banner;
        ProgressBar working;
        Button back, next, connect, modeDeploy, modeUpdate;
        TextBox log;
        CheckBox keep;
        bool updating, busy, finished;     // finished: the next button closes the program
        string page = "vCenter", thumbprint = "";
        VSphereClient vc;
        List<Target> targets;
        CancellationTokenSource cancel;

        public SetupForm(string firstPage)
        {
            Text = "Backup Depot Setup";
            Font = new Font("Segoe UI", 9.5f);
            AutoScaleDimensions = new SizeF(96, 96);
            AutoScaleMode = AutoScaleMode.Dpi;
            ClientSize = new Size(880, 620);
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.White;
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            Build();
            LoadSettings();
            Show(wizard.Contains(firstPage) ? firstPage : "vCenter");
            Shown += (s, e) => CheckForRelease();
            FormClosing += (s, e) =>
            {
                if (busy) { e.Cancel = true; Problem("An installation is running. Wait until it finishes or click Cancel."); return; }
                if (vc != null) vc.Dispose();
            };
        }

        // ------------------------------------------------------------- new versions
        /// <summary>Looks quietly; without internet or releases nothing is shown.</summary>
        async void CheckForRelease()
        {
            Updates.RemoveOld(Application.ExecutablePath);
            string key = Updates.PublicKey();
            if (key == null) return;
            try { release = await Task.Run(() => Updates.Check(Updates.Releases, key, new System.Version(Version))); }
            catch (Exception) { return; }
            if (release == null || IsDisposed) return;
            newer.Text = "Version " + release.Version.ToString(3) + " available";
            newer.Visible = true;
        }

        async void InstallRelease()
        {
            if (busy) { Problem("Wait until the installation is finished."); return; }
            if (!Ask("Download version " + release.Version.ToString(3) + " from GitHub and restart? Your settings and logs stay.\n\n"
                + "Afterwards, use 'Update appliance' to bring the appliance up to date.")) return;
            string program = Application.ExecutablePath;
            Enabled = false;
            status.Text = "Downloading the new version...";
            try
            {
                await Task.Run(() => Updates.Install(release, program));
                System.Diagnostics.Process.Start(program);
                Close();
            }
            catch (Exception error)
            {
                Enabled = true;
                status.Text = "";
                Problem("Updating failed: " + error.Message + "\n\nDownload it yourself: " + Updates.Releases);
            }
        }

        // ------------------------------------------------------------- layout
        void Build()
        {
            var side = new Panel { Bounds = new Rectangle(0, 0, 230, 620), BackColor = Navy };
            var logo = new Panel { Bounds = new Rectangle(24, 24, 56, 56) };
            logo.Paint += DrawLogo;
            side.Controls.Add(logo);
            side.Controls.Add(new Label { Text = "Backup Depot", Bounds = new Rectangle(20, 90, 200, 30), ForeColor = Color.White, Font = new Font("Segoe UI Semibold", 15) });
            side.Controls.Add(new Label { Text = "Backup target for\nVMware Cloud Foundation", Bounds = new Rectangle(22, 122, 200, 40), ForeColor = Light });

            modeDeploy = Flat("New appliance", Navy, Color.White);
            modeUpdate = Flat("Update appliance", Navy, Color.White);
            modeDeploy.Bounds = new Rectangle(12, 484, 206, 36);
            modeUpdate.Bounds = new Rectangle(12, 524, 206, 36);
            modeDeploy.Click += (s, e) => SetMode(false);
            modeUpdate.Click += (s, e) => SetMode(true);
            side.Controls.Add(modeDeploy);
            side.Controls.Add(modeUpdate);

            int top = 190;
            foreach (string name in wizard.Concat(new[] { "Update" }))
            {
                var step = Flat(name, Navy, Light);
                step.TextAlign = ContentAlignment.MiddleLeft;
                step.Padding = new Padding(12, 0, 0, 0);
                step.Bounds = new Rectangle(12, top, 206, 36);
                string target = name;
                step.Click += (s, e) => { if (!busy) Show(target); };
                steps[name] = step;
                side.Controls.Add(step);
                top += 40;
            }
            side.Controls.Add(new Label { Text = "Version " + Version, Bounds = new Rectangle(22, 592, 200, 20), ForeColor = Light, Font = new Font("Segoe UI", 8.5f) });
            var repository = new LinkLabel { Text = "GitHub", Bounds = new Rectangle(150, 592, 66, 20), TextAlign = ContentAlignment.TopRight, LinkColor = Light, ActiveLinkColor = Color.White, Font = new Font("Segoe UI", 8.5f) };
            repository.LinkClicked += (s, e) =>
            {
                try { System.Diagnostics.Process.Start(Repository); }
                catch (Exception) { Problem("Open this address in your browser: " + Repository); }
            };
            new ToolTip().SetToolTip(repository, Repository);
            side.Controls.Add(repository);
            newer = new LinkLabel { Bounds = new Rectangle(22, 568, 200, 20), LinkColor = Color.White, ActiveLinkColor = Light, Font = new Font("Segoe UI Semibold", 8.5f), Visible = false };
            newer.LinkClicked += (s, e) => InstallRelease();
            side.Controls.Add(newer);
            Controls.Add(side);

            title = new Label { Bounds = new Rectangle(262, 24, 590, 34), Font = new Font("Segoe UI Light", 18), ForeColor = Navy };
            subtitle = new Label { Bounds = new Rectangle(264, 62, 590, 22), ForeColor = Muted };
            content = new Panel { Bounds = new Rectangle(264, 96, 590, 440) };
            status = new Label { Bounds = new Rectangle(264, 562, 360, 40), ForeColor = Muted, TextAlign = ContentAlignment.MiddleLeft };
            back = Flat("Back", Color.White, Navy);
            back.FlatAppearance.BorderSize = 1;
            back.Bounds = new Rectangle(634, 566, 100, 34);
            next = Flat("Next", Blue, Color.White);
            next.Bounds = new Rectangle(744, 566, 110, 34);
            back.Click += (s, e) => Back();
            next.Click += (s, e) => Next();
            Controls.AddRange(new Control[] { title, subtitle, content, status, back, next });
            AcceptButton = next;

            Panel p = Page("vCenter");
            Field(p, "VCenter", "vCenter server", "", 0);
            Field(p, "VCenterUser", "User name", "administrator@vsphere.local", 1);
            Password(p, "VCenterPassword", "Password", 2);
            connect = Flat("Connect", Blue, Color.White);
            connect.Bounds = new Rectangle(210, 132, 120, 32);
            connect.Click += (s, e) => Connect();
            p.Controls.Add(connect);
            working = new ProgressBar { Style = ProgressBarStyle.Marquee, MarqueeAnimationSpeed = 25, Bounds = new Rectangle(210, 170, 370, 6), Visible = false };
            banner = new Label
            {
                Bounds = new Rectangle(0, 184, 580, 62), Font = new Font("Segoe UI Semibold", 11), TextAlign = ContentAlignment.MiddleLeft,
                Padding = new Padding(14, 0, 14, 0), Visible = false
            };
            p.Controls.Add(working);
            p.Controls.Add(banner);
            Note(p, "The password is only used for this session and is never saved.", 262);

            p = Page("Restore");
            p.Controls.Add(new Label { Text = "Optional: restore the configuration of an earlier appliance. Leave empty to start fresh.", Bounds = new Rectangle(0, 0, 585, 24), ForeColor = Navy });
            p.Controls.Add(new Label { Text = "Configuration file", Bounds = new Rectangle(0, 44, 205, 22), ForeColor = Navy });
            exportFile = new TextBox { Bounds = new Rectangle(210, 40, 270, 28), BorderStyle = BorderStyle.FixedSingle };
            var browse = Flat("Browse...", Color.White, Navy);
            browse.FlatAppearance.BorderSize = 1;
            browse.Bounds = new Rectangle(490, 39, 90, 28);
            browse.Click += (s, e) =>
            {
                using (var dialog = new OpenFileDialog { Filter = "Configuration file (*.json)|*.json|All files|*.*" })
                    if (dialog.ShowDialog(this) == DialogResult.OK) exportFile.Text = dialog.FileName;
            };
            p.Controls.Add(new Label { Text = "Passphrase (if encrypted)", Bounds = new Rectangle(0, 84, 205, 22), ForeColor = Navy });
            exportPassphrase = new TextBox { Bounds = new Rectangle(210, 80, 370, 28), BorderStyle = BorderStyle.FixedSingle, UseSystemPasswordChar = true };
            var open = Flat("Check file", Blue, Color.White);
            open.Bounds = new Rectangle(210, 122, 120, 32);
            open.Click += (s, e) => { string problem = OpenExport(); if (problem != null) Problem(problem); };
            exportInfo = new Label { Bounds = new Rectangle(0, 170, 580, 190), ForeColor = Navy, Padding = new Padding(12), Visible = false, BackColor = ColorTranslator.FromHtml("#e3f4e4") };
            p.Controls.AddRange(new Control[] { exportFile, browse, exportPassphrase, open, exportInfo });
            Note(p, "Use the file downloaded from the web app (management page, Backup). It holds settings, not backup files. It never holds the root password.", 380);
            exportFile.TextChanged += (s, e) => ForgetExport();
            exportPassphrase.TextChanged += (s, e) => ForgetExport();

            p = Page("Network");
            Field(p, "HostName", "Host name (FQDN)", "", 0);
            Field(p, "IPAddress", "IP address", "", 1);
            Field(p, "Prefix", "Prefix length", "24", 2);
            Field(p, "Gateway", "Default gateway", "", 3);
            Field(p, "DnsServers", "DNS servers (comma separated)", "", 4);
            Field(p, "SearchDomain", "DNS search domain (optional)", "", 5);
            Field(p, "NtpServers", "NTP servers", "pool.ntp.org", 6);

            p = Page("Accounts");
            Password(p, "RootPassword", "Root password", 0);
            Password(p, "RootPassword2", "Repeat root password", 1);
            Check(p, "RootSsh", "Allow root login over SSH", 2);
            Field(p, "SftpUser", "SFTP user", "backup", 3);
            Password(p, "SftpPassword", "SFTP user password", 4);
            Password(p, "SftpPassword2", "Repeat SFTP password", 5);
            Password(p, "WebPassword", "Web password (user admin)", 6);
            Password(p, "WebPassword2", "Repeat web password", 7);
            Field(p, "OpsServer", "VCF Operations FQDN (optional)", "", 8);
            Note(p, "Passwords need at least 12 characters of 3 kinds (lower, upper, digit, other).", 366);

            p = Page("Machine");
            Field(p, "VmName", "VM name in vCenter", "", 0);
            List(p, "Cluster", "Cluster or host", 1);
            List(p, "Datastore", "Datastore", 2);
            List(p, "Network", "Network (port group)", 3);
            List(p, "VmFolder", "VM folder", 4);
            Field(p, "DataDiskGB", "Backup disk (GB)", "500", 5);
            Field(p, "Cpu", "vCPUs", "2", 6);
            Field(p, "MemoryGB", "Memory (GB)", "4", 7);
            Field(p, "OvaPath", "Own OVA file (optional)", "", 8);
            ((ComboBox)fields["Cluster"]).SelectedIndexChanged += (s, e) => FillTarget();

            p = Page("Backups");
            p.Controls.Add(new Label { Text = "Select everything this appliance receives backups from. You can pick several.", Bounds = new Rectangle(0, 0, 585, 24), ForeColor = Navy });
            int y = 34;
            foreach (Product product in products)
            {
                product.Box = new CheckBox { Text = product.Name, Checked = product.Default, Bounds = new Rectangle(0, y, 380, 26), Font = new Font("Segoe UI Semibold", 10), ForeColor = Navy };
                product.PathLabel = new Label { Text = "/" + product.Folder, Bounds = new Rectangle(385, y + 4, 195, 22), ForeColor = Blue, TextAlign = ContentAlignment.TopRight };
                p.Controls.Add(product.Box);
                p.Controls.Add(product.PathLabel);
                p.Controls.Add(new Label { Text = product.Hint, Bounds = new Rectangle(18, y + 27, 560, 22), ForeColor = Muted });
                y += 60;
            }
            p.Controls.Add(new Label { Text = "Other folders (optional, separated by spaces)", Bounds = new Rectangle(0, y + 8, 585, 22), ForeColor = Navy });
            otherFolders = new TextBox { Bounds = new Rectangle(0, y + 32, 580, 28), BorderStyle = BorderStyle.FixedSingle };
            p.Controls.Add(otherFolders);
            Note(p, "Each choice gets its own folder on the appliance. You enter that path in the product.", y + 70);

            p = Page("Update");
            Field(p, "UpdateVm", "VM name of the appliance", "", 0);
            Password(p, "UpdateRoot", "Root password of the appliance", 1);
            Check(p, "UpdateReset", "Reset the web password of admin", 2);
            int before = p.Controls.Count;
            Password(p, "UpdateWeb", "New web password", 3);
            Password(p, "UpdateWeb2", "Repeat web password", 4);
            List<Control> reset = p.Controls.Cast<Control>().Skip(before).ToList();
            foreach (Control control in reset) control.Visible = false;
            var resetBox = (CheckBox)fields["UpdateReset"];
            resetBox.CheckedChanged += (s, e) =>
            {
                foreach (Control control in reset) control.Visible = resetBox.Checked;
                if (!resetBox.Checked) fields["UpdateWeb"].Text = fields["UpdateWeb2"].Text = "";
            };
            before = p.Controls.Count;
            Field(p, "UpdateHost", "Host name (FQDN)", "", 5);
            Field(p, "UpdateIP", "IP address", "", 6);
            Field(p, "UpdateSftpUser", "SFTP user", "backup", 7);
            Field(p, "UpdateOps", "VCF Operations FQDN (optional)", "", 8);
            firstInstall.AddRange(p.Controls.Cast<Control>().Skip(before));
            foreach (Control control in firstInstall) control.Visible = false;
            versions = new Label { Bounds = new Rectangle(0, 366, 585, 66), ForeColor = Navy };
            p.Controls.Add(versions);
            fields["UpdateVm"].TextChanged += (s, e) => ForgetAppliance();
            fields["UpdateRoot"].TextChanged += (s, e) => ForgetAppliance();
            ForgetAppliance();

            p = Page("Install");
            keep = new CheckBox { Text = "Keep the VM if the deployment fails (to look at its logs)", Bounds = new Rectangle(0, 0, 590, 24) };
            log = new TextBox
            {
                Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Bounds = new Rectangle(0, 30, 590, 410),
                Font = new Font("Consolas", 9), BackColor = ColorTranslator.FromHtml("#f4f6f8"), BorderStyle = BorderStyle.FixedSingle
            };
            p.Controls.Add(keep);
            p.Controls.Add(log);

            // Another server or user: the lists no longer apply.
            fields["VCenter"].TextChanged += (s, e) => Disconnect();
            fields["VCenterUser"].TextChanged += (s, e) => Disconnect();
        }

        static void DrawLogo(object sender, PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.ScaleTransform(((Control)sender).Width / 64f, ((Control)sender).Height / 64f);
            using (var shape = new GraphicsPath())
            using (var blue = new SolidBrush(Blue))
            using (var navy = new SolidBrush(Navy))
            {
                shape.AddArc(0, 0, 24, 24, 180, 90);
                shape.AddArc(40, 0, 24, 24, 270, 90);
                shape.AddArc(40, 40, 24, 24, 0, 90);
                shape.AddArc(0, 40, 24, 24, 90, 90);
                shape.CloseFigure();
                g.FillPath(blue, shape);
                g.FillPolygon(Brushes.White, new[] { new Point(10, 10), new Point(48, 10), new Point(54, 16), new Point(54, 54), new Point(10, 54) });
                g.FillRectangle(navy, 20, 10, 22, 15);
                g.FillRectangle(navy, 17, 34, 30, 20);
                g.FillRectangle(Brushes.White, 33, 13, 6, 9);
            }
        }

        static Button Flat(string text, Color background, Color foreground)
        {
            var button = new Button { Text = text, BackColor = background, ForeColor = foreground, FlatStyle = FlatStyle.Flat, Cursor = Cursors.Hand };
            button.FlatAppearance.BorderSize = 0;
            button.FlatAppearance.BorderColor = Muted;
            return button;
        }

        Panel Page(string name)
        {
            var panel = new Panel { Size = new Size(590, 440), Visible = false };
            content.Controls.Add(panel);
            pages[name] = panel;
            return panel;
        }

        void Row(Panel panel, string key, string label, Control control, int row)
        {
            panel.Controls.Add(new Label { Text = label, Bounds = new Rectangle(0, row * 40 + 4, 205, 22), ForeColor = Navy });
            control.Bounds = new Rectangle(210, row * 40, 370, 28);
            panel.Controls.Add(control);
            fields[key] = control;
        }

        void Field(Panel p, string key, string label, string value, int row)
        {
            Row(p, key, label, new TextBox { Text = value, BorderStyle = BorderStyle.FixedSingle }, row);
        }

        void Password(Panel p, string key, string label, int row)
        {
            Row(p, key, label, new TextBox { UseSystemPasswordChar = true, BorderStyle = BorderStyle.FixedSingle }, row);
        }

        void List(Panel p, string key, string label, int row)
        {
            Row(p, key, label, new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList }, row);
        }

        void Check(Panel p, string key, string label, int row)
        {
            Row(p, key, "", new CheckBox { Text = label }, row);
        }

        static void Note(Panel p, string text, int top)
        {
            p.Controls.Add(new Label { Text = text, Bounds = new Rectangle(0, top, 585, 40), ForeColor = Muted });
        }

        // ------------------------------------------------------------- navigation
        string[] Sequence { get { return !updating ? wizard : FirstInstall ? firstInstallWizard : updateWizard; } }

        bool FirstInstall { get { return appliance != null && !appliance.Configured; } }

        void ForgetAppliance()
        {
            appliance = null;
            foreach (Control control in firstInstall) control.Visible = false;
            versions.Text = "Version to install: " + Version + "\nClick Next to read the version on the appliance.\nBackups, settings and passwords stay as they are.";
            if (page == "Update" && updating) Show(page);
        }

        /// <summary>Reads the version on the appliance. False: stay on this page.</summary>
        async Task<bool> ApplianceIsRead()
        {
            if (appliance != null) return true;
            VSphereClient client = vc;
            if (client == null) { Problem("Connect to vCenter first."); return false; }
            string name = V("UpdateVm"), root = V("UpdateRoot");
            next.Enabled = back.Enabled = false;
            status.Text = "Reading the appliance...";
            UseWaitCursor = true;
            ApplianceState found;
            try { found = await Task.Run(() => Deployer.ReadState(client, name, root, CancellationToken.None)); }
            catch (Exception error) { status.Text = ""; Problem("Reading the appliance failed: " + error.Message); return false; }
            finally { next.Enabled = back.Enabled = true; UseWaitCursor = false; }
            status.Text = "";
            if (page != "Update" || name != V("UpdateVm") || root != V("UpdateRoot")) return false;      // changed meanwhile
            appliance = found;
            string installed = found.Version != "" ? found.Version : found.Configured ? "unknown (an old one)" : "none";
            versions.Text = "Version on the appliance: " + installed + "\nVersion to install: " + Version + VersionRemark()
                + (found.Configured ? "\nSettings and passwords on the appliance are not changed." : "\nThere are no settings yet: fill in the fields above.");
            foreach (Control control in firstInstall) control.Visible = FirstInstall;
            if (FirstInstall) { ((CheckBox)fields["UpdateReset"]).Checked = true; Show(page); }
            return !FirstInstall;
        }

        string VersionRemark()
        {
            System.Version old;
            if (appliance == null || !System.Version.TryParse(appliance.Version, out old)) return "";
            int order = old.CompareTo(new System.Version(Version));
            return order == 0 ? "  (the same: reinstalls it)" : order > 0 ? "  (OLDER than on the appliance)" : "";
        }

        void SetMode(bool update)
        {
            if (busy) return;
            updating = update;
            Show("vCenter");
        }

        void Show(string name)
        {
            if (name == "Update") updating = true;
            else if (name == "Restore" || name == "Network" || name == "Accounts" || name == "Machine") updating = false;
            page = name;
            finished = false;
            foreach (var entry in pages) entry.Value.Visible = entry.Key == name;
            int number = 1, top = 190;
            foreach (var entry in steps)
            {
                entry.Value.Visible = Sequence.Contains(entry.Key);
                bool current = entry.Key == name;
                entry.Value.BackColor = current ? Blue : Navy;
                entry.Value.ForeColor = current ? Color.White : Light;
            }
            foreach (string step in Sequence)
            {
                steps[step].Text = number++ + "   " + step;
                steps[step].Top = top * steps[step].Parent.Height / 620;
                top += 40;
            }
            modeDeploy.ForeColor = updating ? Light : Color.White;
            modeUpdate.ForeColor = updating ? Color.White : Light;
            modeDeploy.Text = (updating ? "" : "●  ") + "New appliance";
            modeUpdate.Text = (updating ? "●  " : "") + "Update appliance";

            title.Text = name == "vCenter" ? "Connect to vCenter" : name == "Network" ? "Network of the appliance" : name == "Accounts" ? "Accounts"
                : name == "Machine" ? "Virtual machine" : name == "Backups" ? "What do you back up?" : name == "Restore" ? "Restore a configuration" : name == "Update" ? "Update an appliance" : updating ? "Update" : "Install";
            subtitle.Text = name == "Install" && updating && appliance != null
                ? "Version " + (appliance.Version == "" ? "unknown" : appliance.Version) + " on the appliance, installing " + Version + VersionRemark() + "."
                : name == "Machine" || name == "Install" ? "Check the values before you start." : updating ? "For an appliance that is already running." : "Deploys a new Photon OS appliance.";
            back.Enabled = name != Sequence[0] && !busy;
            next.Text = busy ? "Cancel" : name != "Install" ? "Next" : updating ? "Update" : "Deploy";
            keep.Visible = !updating;
            status.Text = "";
        }

        void Back()
        {
            int index = Array.IndexOf(Sequence, page);
            if (index > 0) Show(Sequence[index - 1]);
        }

        async void Next()
        {
            if (busy) { CancelRun(); return; }
            if (finished) { Close(); return; }
            string problem = Problems(page);
            if (problem != null) { Problem(problem); return; }
            if (page == "Install") { Start(); return; }
            if (page == "Network" && !await DnsIsFine()) return;
            if (page == "Update" && !await ApplianceIsRead()) return;
            Show(Sequence[Array.IndexOf(Sequence, page) + 1]);
        }

        /// <summary>Looks up the new appliance in DNS; the user may continue when something is wrong.</summary>
        async Task<bool> DnsIsFine()
        {
            string name = V("HostName"), address = V("IPAddress");
            next.Enabled = back.Enabled = false;
            status.Text = "Checking DNS for " + name + "...";
            UseWaitCursor = true;
            List<string> problems;
            try { problems = await Task.Run(() => DnsCheck.Problems(name, address)); }
            finally { next.Enabled = back.Enabled = true; UseWaitCursor = false; status.Text = ""; }
            if (page != "Network" || name != V("HostName") || address != V("IPAddress")) return false;      // changed meanwhile
            return problems.Count == 0 || Ask("DNS check:\n\n" + string.Join("\n", problems.ToArray())
                + "\n\nVCF needs a correct name for its backup target. Continue anyway?");
        }

        // ------------------------------------------------------------- export
        void ForgetExport()
        {
            export = null;
            exportInfo.Visible = false;
        }

        /// <summary>Reads and (if needed) decrypts the export and fills in what it knows. Returns what is wrong, or null.</summary>
        string OpenExport()
        {
            ForgetExport();
            if (exportFile.Text.Trim() == "") return "Choose the configuration file first.";
            UseWaitCursor = true;
            try { export = ConfigExport.Read(exportFile.Text.Trim().Trim('"'), exportPassphrase.Text); }
            catch (Exception error) { return error.Message; }
            finally { UseWaitCursor = false; }
            if (export.Folders.Length > 0) ShowFolders(string.Join(" ", export.Folders));
            if (export.NtpServers.Length > 0) fields["NtpServers"].Text = string.Join(" ", export.NtpServers);
            FillFromExport();
            exportInfo.Text = "Configuration of " + export.Created.ToString("yyyy-MM-dd HH:mm") + (export.IsEncrypted ? ", encrypted" : ", not encrypted")
                + "\n\nFolders: " + string.Join(", ", export.Folders)
                + "\nBackup users: " + (export.BackupUsers.Length == 0 ? "no extra ones" : string.Join(", ", export.BackupUsers))
                + "\nWeb users: " + string.Join(", ", export.WebUsers)
                + "\n\n" + (export.Settings.Count == 0
                    ? "Older file without network and machine settings: fill those in yourself."
                    : "Network and machine settings are filled in: check them on the next pages.")
                + "\n" + (export.SftpHash != ""
                    ? "Enter a root password. SFTP and web passwords may stay empty."
                    : "Enter all passwords; set those of other users the log lists afterwards.")
                + "\nRetention is restored switched off.";
            exportInfo.Visible = true;
            return null;
        }

        // ------------------------------------------------------------- input
        string V(string key)
        {
            Control control = fields[key];
            var box = control as CheckBox;
            if (box != null) return box.Checked ? "y" : "n";
            var list = control as ComboBox;
            if (list != null) return list.SelectedItem == null ? "" : list.SelectedItem.ToString();
            var text = (TextBox)control;
            return text.UseSystemPasswordChar ? text.Text : text.Text.Trim();
        }

        string PasswordPair(string key, string repeat, string what)
        {
            if (!Rules.StrongPassword(V(key))) return "The " + what + " needs at least 12 characters of 3 kinds.";
            return V(key) == V(repeat) ? null : "The " + what + " and its repeat differ.";
        }

        /// <summary>An empty password pair that the encrypted export can supply.</summary>
        bool FromExport(string key)
        {
            return export != null && export.SftpHash != "" && V(key) == "" && V(key + "2") == "";
        }

        /// <summary>Puts the settings of the export in the fields; the vCenter connection stays as it is.</summary>
        void FillFromExport()
        {
            foreach (var entry in export.Settings)
            {
                Control control = fields[entry.Key];
                if (control is CheckBox) ((CheckBox)control).Checked = entry.Value == "y";
                else if (control is TextBox) control.Text = entry.Value;
                else
                {
                    stored[entry.Key] = entry.Value;        // selected by name, now or after connecting
                    stored.Remove(entry.Key + "Id");
                }
            }
            if (targets == null) return;
            Select((ComboBox)fields["Cluster"], "Cluster");
            FillTarget();
        }

        /// <summary>The folders of the selected products and the other ones.</summary>
        string Folders()
        {
            return string.Join(" ", products.Where(p => p.Box.Checked).Select(p => p.Folder)
                .Concat(Rules.SplitList(otherFolders.Text)).Select(f => f.Trim('/')).Distinct().ToArray());
        }

        /// <summary>Selects the products of saved folders, keeping their paths; the rest goes under other folders.</summary>
        void ShowFolders(string saved)
        {
            var left = Rules.SplitList(saved).ToList();
            if (left.Count == 0) return;
            foreach (Product product in products)
            {
                string found = left.FirstOrDefault(f => f == product.Folder)
                    ?? left.FirstOrDefault(f => Regex.IsMatch(f.Substring(f.LastIndexOf('/') + 1), product.Match));
                product.Box.Checked = found != null;
                if (found == null) continue;
                product.Folder = found;
                product.PathLabel.Text = "/" + found;
                left.Remove(found);
            }
            otherFolders.Text = string.Join(" ", left.ToArray());
        }

        string Problems(string name)
        {
            var problems = new List<string>();
            Action<bool, string> need = (ok, text) => { if (!ok) problems.Add(text); };
            if (name == "vCenter") need(vc != null, "Click Connect first.");
            if (name == "Restore" && export == null && exportFile.Text.Trim() != "")
            {
                string problem = OpenExport();
                need(problem == null, problem);
            }
            if (name == "Network")
            {
                need(Rules.Match(V("HostName"), Rules.HostName), "Invalid host name.");
                bool ip = Rules.IsIPv4(V("IPAddress")), gateway = Rules.IsIPv4(V("Gateway")), prefix = Rules.InRange(V("Prefix"), 8, 30);
                need(ip, "Invalid IP address.");
                need(prefix, "The prefix length must be 8 to 30.");
                need(gateway, "Invalid gateway.");
                if (ip && gateway && prefix) need(Rules.SameSubnet(V("IPAddress"), V("Gateway"), int.Parse(V("Prefix"))), "The gateway is not in the same subnet.");
                string[] dns = Rules.SplitList(V("DnsServers"));
                need(dns.Length > 0 && dns.All(Rules.IsIPv4), "Invalid DNS server.");
                need(V("SearchDomain") == "" || Rules.Match(V("SearchDomain"), Rules.Domain), "Invalid search domain.");
                need(V("NtpServers") != "" && Rules.Match(V("NtpServers"), @"^[A-Za-z0-9., -]+\z"), "Invalid NTP server.");
                if (problems.Count == 0 && V("VmName") == "") fields["VmName"].Text = V("HostName").Split('.')[0];
            }
            if (name == "Accounts")
            {
                foreach (string problem in new[] { PasswordPair("RootPassword", "RootPassword2", "root password"),
                    FromExport("SftpPassword") ? null : PasswordPair("SftpPassword", "SftpPassword2", "SFTP password"),
                    FromExport("WebPassword") ? null : PasswordPair("WebPassword", "WebPassword2", "web password") })
                    need(problem == null, problem);
                need(Rules.Match(V("SftpUser"), Rules.SftpUser) && V("SftpUser") != "root", "Invalid SFTP user.");
                need(V("OpsServer") == "" || Rules.Match(V("OpsServer"), Rules.Domain), "Invalid VCF Operations address (the name only).");
            }
            if (name == "Machine")
            {
                need(V("VmName") != "", "The VM name is missing.");
                need(V("Cluster") != "" && V("Datastore") != "" && V("Network") != "" && V("VmFolder") != "", "Choose cluster, datastore, network and VM folder.");
                need(Rules.InRange(V("DataDiskGB"), 10, 63488), "The backup disk must be 10 to 63488 GB.");
                need(Rules.InRange(V("Cpu"), 1, 64), "vCPUs must be 1 to 64.");
                need(Rules.InRange(V("MemoryGB"), 2, 256), "Memory must be 2 to 256 GB.");
                need(V("OvaPath") == "" || File.Exists(V("OvaPath")), "The OVA file does not exist.");
            }
            if (name == "Backups")
            {
                need(Folders() != "", "Choose at least one product or enter a folder.");
                need(Folders() == "" || Rules.Match(Folders(), Rules.Folders), "Invalid folder names: use letters, digits, - and _, with / for subfolders.");
            }
            if (name == "Update")
            {
                need(V("UpdateVm") != "", "The VM name is missing.");
                if (FirstInstall)
                {
                    need(Rules.Match(V("UpdateHost"), Rules.HostName), "Invalid host name.");
                    need(Rules.IsIPv4(V("UpdateIP")), "Invalid IP address.");
                    need(Rules.Match(V("UpdateSftpUser"), Rules.SftpUser), "Invalid SFTP user.");
                    need(V("UpdateOps") == "" || Rules.Match(V("UpdateOps"), Rules.Domain), "Invalid VCF Operations address.");
                    need(V("UpdateReset") == "y", "A first installation needs a web password: tick the box and enter one.");
                }
                need(V("UpdateRoot") != "", "Enter the root password of the appliance.");
                need(V("UpdateReset") != "y" || (V("UpdateWeb").Length >= 12 && V("UpdateWeb") == V("UpdateWeb2")), "A new web password needs at least 12 characters, twice the same.");
            }
            if (name == "Install" && updating) need(appliance != null, "Update: click Next there to read the appliance.");
            if (name == "Install")
                foreach (string earlier in Sequence.Where(p => p != "Install"))
                {
                    string problem = Problems(earlier);
                    need(problem == null, earlier + ": " + problem);
                }
            return problems.Count == 0 ? null : string.Join("\n", problems.ToArray());
        }

        void Problem(string text)
        {
            MessageBox.Show(this, text, Text, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }

        bool Ask(string text)
        {
            return MessageBox.Show(this, text, Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes;
        }

        // ------------------------------------------------------------- vCenter
        /// <summary>The large coloured message under the Connect button; no text hides it.</summary>
        void Banner(string text, string background, string foreground)
        {
            banner.Visible = text != null;
            if (text == null) return;
            banner.Text = text;
            banner.BackColor = ColorTranslator.FromHtml(background);
            banner.ForeColor = ColorTranslator.FromHtml(foreground);
        }

        void ConnectButton(string text, Color color)
        {
            connect.Text = text;
            connect.BackColor = color;
        }
        void Disconnect()
        {
            if (vc != null) vc.Dispose();
            vc = null;
            targets = null;
            if (versions != null) ForgetAppliance();
            if (banner != null) { Banner(null, null, null); ConnectButton("Connect", Blue); }
            foreach (string key in new[] { "Cluster", "Datastore", "Network", "VmFolder" })
                if (fields.ContainsKey(key)) ((ComboBox)fields[key]).Items.Clear();
        }

        async void Connect()
        {
            string server = V("VCenter"), user = V("VCenterUser"), password = V("VCenterPassword");
            if (!(Rules.Match(server, Rules.Domain) || server.StartsWith("http://127.0.0.1:")) || user == "" || password == "")
            {
                Problem("Enter the vCenter name (without https://), user name and password.");
                return;
            }
            Disconnect();
            connect.Enabled = next.Enabled = false;
            status.Text = "";
            ConnectButton("Connecting...", Muted);
            Banner("Connecting to " + server + " and reading the inventory. Please wait...", "#fff4d6", "#6b4e00");
            working.Visible = true;
            UseWaitCursor = true;
            try
            {
                string pinned = thumbprint;
                while (true)
                {
                    var client = new VSphereClient(server, pinned);
                    string untrusted = null;
                    try
                    {
                        List<Target> found = await Task.Run(() => { client.Login(user, password); return Inventory.Load(client); });
                        vc = client;
                        targets = found;
                        thumbprint = pinned;
                        break;
                    }
                    catch (UntrustedCertificateException error) { untrusted = error.Fingerprint; }
                    catch (Exception) { client.Dispose(); throw; }
                    if (!Ask("Windows does not trust the certificate of " + server + ".\n\nSHA-256 fingerprint:\n" + untrusted
                        + "\n\nCompare it with the certificate of your vCenter. Trust it?")) { Banner("Not connected: the certificate was not accepted.", "#fde8e8", "#8a1c1c"); return; }
                    pinned = untrusted;
                }
                var clusters = (ComboBox)fields["Cluster"];
                clusters.Items.AddRange(targets.Cast<object>().ToArray());
                Select(clusters, "Cluster");
                ConnectButton("\u2713  Connected", ColorTranslator.FromHtml("#2e7d32"));
                Banner("\u2713  Connected to " + server + "\n" + targets.Count + " cluster(s) or host(s) found. Click Next to continue.", "#e3f4e4", "#1b5e20");
                next.Focus();
                if (targets.Count == 0) Problem("No cluster or connected host found for this account.");
            }
            catch (Exception error)
            {
                Banner("Connecting failed. Check the name, user and password.", "#fde8e8", "#8a1c1c");
                Problem("Connecting failed: " + error.Message);
            }
            finally
            {
                connect.Enabled = next.Enabled = true;
                working.Visible = false;
                UseWaitCursor = false;
                if (vc == null) ConnectButton("Connect", Blue);
                else next.Focus();
            }
        }

        /// <summary>Selects the remembered item (by id, then name), or the only one.</summary>
        void Select(ComboBox list, string key)
        {
            string id, name;
            stored.TryGetValue(key + "Id", out id);
            stored.TryGetValue(key, out name);
            var items = list.Items.Cast<Choice>().ToList();
            Choice match = items.FirstOrDefault(i => i.Ref.Type + "-" + i.Ref.Value == id)
                ?? items.FirstOrDefault(i => i.Name == name || i.Name.StartsWith(name + "  ("));
            if (match == null && items.Count == 1) match = items[0];
            if (match != null) list.SelectedItem = match;
        }

        void FillTarget()
        {
            var target = (Target)((ComboBox)fields["Cluster"]).SelectedItem;
            if (target == null) return;
            Action<string, List<Choice>> fill = (key, items) =>
            {
                var list = (ComboBox)fields[key];
                list.Items.Clear();
                list.Items.AddRange(items.Cast<object>().ToArray());
                Select(list, key);
            };
            fill("Datastore", target.Datastores);
            fill("Network", target.Networks);
            fill("VmFolder", target.Folders);
        }

        // ------------------------------------------------------------- settings
        string SettingsPath { get { return Path.Combine(folder, "settings.json"); } }

        void LoadSettings()
        {
            try { stored = Settings.Load(SettingsPath); }
            catch (Exception) { stored = new Dictionary<string, string>(); }
            foreach (var entry in stored)
            {
                Control control;
                if (!fields.TryGetValue(entry.Key, out control)) continue;
                if (control is CheckBox) ((CheckBox)control).Checked = entry.Value == "y" || entry.Value == "j";
                else if (control is TextBox && !((TextBox)control).UseSystemPasswordChar) control.Text = entry.Value;
            }
            var update = new Dictionary<string, string> { { "UpdateVm", "VmName" }, { "UpdateHost", "HostName" }, { "UpdateIP", "IPAddress" },
                { "UpdateSftpUser", "SftpUser" }, { "UpdateOps", "OpsServer" } };
            if (stored.ContainsKey("Folders")) ShowFolders(stored["Folders"]);
            foreach (var entry in update)
                if (stored.ContainsKey(entry.Value) && stored[entry.Value] != "") fields[entry.Key].Text = stored[entry.Value];
            stored.TryGetValue("VCenterThumbprint", out thumbprint);
        }

        void SaveSettings()
        {
            var values = new Dictionary<string, string>(stored);
            values["VCenter"] = V("VCenter");
            values["VCenterUser"] = V("VCenterUser");
            values["VCenterThumbprint"] = thumbprint ?? "";
            if (updating)
            {
                values["VmName"] = V("UpdateVm");
                if (FirstInstall)
                {
                    values["HostName"] = V("UpdateHost"); values["IPAddress"] = V("UpdateIP");
                    values["SftpUser"] = V("UpdateSftpUser"); values["Folders"] = Folders(); values["OpsServer"] = V("UpdateOps");
                }
            }
            else
            {
                foreach (string key in new[] { "HostName", "IPAddress", "Prefix", "Gateway", "DnsServers", "SearchDomain", "NtpServers", "RootSsh",
                    "SftpUser", "OpsServer", "DataDiskGB", "Cpu", "MemoryGB", "VmName" }) values[key] = V(key);
                values["Folders"] = Folders();
                foreach (string key in new[] { "Cluster", "Datastore", "Network", "VmFolder" })
                {
                    var choice = (Choice)((ComboBox)fields[key]).SelectedItem;
                    values[key] = key == "Datastore" ? choice.Name.Split(new[] { "  (" }, StringSplitOptions.None)[0] : choice.Name;
                    values[key + "Id"] = choice.Ref.Type + "-" + choice.Ref.Value;
                }
            }
            stored = values;
            Settings.Save(SettingsPath, values);
        }

        // ------------------------------------------------------------- run
        Plan MakePlan()
        {
            var config = new ApplianceConfig
            {
                HostName = V("HostName"), IPAddress = V("IPAddress"), Prefix = int.Parse(V("Prefix")), Gateway = V("Gateway"),
                DnsServers = Rules.SplitList(V("DnsServers")), SearchDomain = V("SearchDomain"),
                NtpServers = string.Join(" ", Rules.SplitList(V("NtpServers"))), SftpUser = V("SftpUser"), Folders = Folders(),
                VCenter = V("VCenter"), OpsServer = V("OpsServer"), RootSsh = V("RootSsh") == "y" ? "yes" : "no",
                RootHash = Hashes.Sha512Crypt(V("RootPassword"), null),
                // Left empty: the password in the export is used.
                SftpHash = FromExport("SftpPassword") ? export.SftpHash : Hashes.Sha512Crypt(V("SftpPassword"), null),
                // Left empty: the restore replaces the web users, so this one only has to be unguessable.
                WebHash = Hashes.WebPassword(FromExport("WebPassword") ? Guid.NewGuid().ToString("N") : V("WebPassword"))
            };
            config.Placement = Inventory.Placement(V("VmName"), (Target)((ComboBox)fields["Cluster"]).SelectedItem,
                (Choice)((ComboBox)fields["Datastore"]).SelectedItem, (Choice)((ComboBox)fields["Network"]).SelectedItem,
                (Choice)((ComboBox)fields["VmFolder"]).SelectedItem);
            return new Plan
            {
                Config = config, Target = (Target)((ComboBox)fields["Cluster"]).SelectedItem,
                Datastore = (Choice)((ComboBox)fields["Datastore"]).SelectedItem, Network = (Choice)((ComboBox)fields["Network"]).SelectedItem,
                Folder = (Choice)((ComboBox)fields["VmFolder"]).SelectedItem, VmName = V("VmName"), OvaPath = V("OvaPath"),
                RootPassword = V("RootPassword"), Cpu = int.Parse(V("Cpu")), MemoryGB = int.Parse(V("MemoryGB")),
                DataDiskGB = int.Parse(V("DataDiskGB")), KeepFailedVM = keep.Checked, Export = export
            };
        }

        async void Start()
        {
            string question = updating
                ? "Install version " + Version + " on VM '" + V("UpdateVm") + "'" + (appliance.Version == "" ? "" : " (now " + appliance.Version + ")") + "?" + (V("UpdateWeb") == "" ? "" : " The web password of 'admin' is replaced.")
                : "Deploy VM '" + V("VmName") + "' (" + V("IPAddress") + "/" + V("Prefix") + ") on " + V("Cluster") + ", datastore " + V("Datastore")
                    + ", network " + V("Network") + (export == null ? "?" : ", and restore the configuration?");
            if (!Ask(question)) return;
            bool update = updating;
            VSphereClient client = vc;
            try
            {
                SaveSettings();
                var report = new Reporter(Path.Combine(folder, "logs", (update ? "update-" : "deploy-") + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".log"),
                    text => { if (IsHandleCreated) BeginInvoke((Action)(() => log.AppendText(text.Replace("\r\n", "\n").Replace("\n", "\r\n") + "\r\n"))); });
                log.Clear();
                cancel = new CancellationTokenSource();
                CancellationToken token = cancel.Token;
                Action work;
                if (update)
                {
                    var config = new ApplianceConfig
                    {
                        KeepSettings = true, VCenter = V("VCenter"),
                        WebHash = V("UpdateWeb") == "" ? "" : Hashes.WebPassword(V("UpdateWeb"))      // empty: keep the current one
                    };
                    if (FirstInstall)
                    {
                        config.HostName = V("UpdateHost"); config.IPAddress = V("UpdateIP"); config.SftpUser = V("UpdateSftpUser");
                        config.Folders = Folders(); config.OpsServer = V("UpdateOps");
                    }
                    string name = V("UpdateVm"), root = V("UpdateRoot");
                    List<Target> inventory = targets;
                    work = () =>
                    {
                        var found = Inventory.FindVm(client, name);
                        if (found.Count != 1) throw new VSphereException("VM '" + name + "' not found (or not unique).");
                        VimObject vm = client.Get(found[0].Ref, "runtime.powerState", "runtime.host");
                        if (vm.Text("runtime.powerState") != "poweredOn") throw new VSphereException("VM '" + name + "' is powered off.");
                        string host = client.Get(MoRef.From(vm.Value("runtime.host")), "summary.config.sslThumbprint").Text("summary.config.sslThumbprint");
                        config.Placement = Inventory.PlacementOf(client, vm.Ref, name, inventory);
                        Deployer.InstallWeb(client, vm.Ref, host, config, root, report, token);
                        report.Write("Updated to version " + Version + ".");
                    };
                }
                else
                {
                    Plan plan = MakePlan();
                    work = () => Deployer.Deploy(client, plan, folder, report, token);
                }
                SetBusy(true);
                status.Text = update ? "Updating..." : "Deploying...";
                string outcome = update ? "The appliance is updated." : "The appliance is ready. The log shows paths and fingerprints.";
                string failure = null;
                try { await Task.Run(work); }
                catch (OperationCanceledException) { failure = "Cancelled."; report.Write(failure); }
                catch (Exception error)
                {
                    failure = token.IsCancellationRequested ? "Cancelled." : "Failed: " + error.Message;
                    report.Write(failure);
                }
                SetBusy(false);
                if (update && failure == null) ForgetAppliance();
                status.Text = failure == null ? outcome + " You can close the program." : "Not completed. See the log.";
                if (failure == null)
                {
                    finished = true;
                    next.Text = "Close";
                    next.Focus();
                }
                if (failure != null) Problem(failure + "\n\nLog: " + report.LogFile);
            }
            catch (Exception error) { SetBusy(false); Problem(error.Message); }
        }

        void SetBusy(bool value)
        {
            busy = value;
            next.Text = value ? "Cancel" : updating ? "Update" : "Deploy";
            next.Enabled = true;
            back.Enabled = !value;
            keep.Enabled = !value;
            modeDeploy.Enabled = modeUpdate.Enabled = !value;
        }

        void CancelRun()
        {
            string question = updating ? "Stop the update? The appliance may be left half updated."
                : keep.Checked ? "Abort the deployment? The VM is kept." : "Abort the deployment? A VM that was already created is permanently deleted.";
            if (!Ask(question) || !busy) return;
            next.Enabled = false;
            status.Text = "Cancelling and cleaning up...";
            cancel.Cancel();
        }
    }
}
