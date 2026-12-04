// Deploys the Photon OS OVA and installs or updates the web interface.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Xml.Linq;

namespace BackupDepot
{
    public class Choice
    {
        public MoRef Ref;
        public string Name;
        public override string ToString() { return Name; }
    }

    /// <summary>A cluster or a standalone host, with what can be chosen in it.</summary>
    public class Target : Choice
    {
        public MoRef ResourcePool;
        public List<Choice> Datastores, Networks, Folders;
        public Choice Host;
        public string HostThumbprint;
    }

    public class Plan
    {
        public ApplianceConfig Config;
        public Target Target;
        public Choice Datastore, Network, Folder;
        public string VmName, OvaPath, RootPassword;
        public int Cpu, MemoryGB, DataDiskGB;
        public bool KeepFailedVM;
        public ConfigExport Export;
    }

    public class Reporter
    {
        readonly string logFile;
        readonly Action<string> show;

        public Reporter(string path, Action<string> screen)
        {
            logFile = path;
            show = screen;
            Directory.CreateDirectory(Path.GetDirectoryName(path));
        }

        public string LogFile { get { return logFile; } }

        public void Write(string message)
        {
            // Never write password hashes or long base64 blocks.
            string clean = Regex.Replace(Regex.Replace(message, @"\$6\$[./0-9A-Za-z$]+", "<hash>"), "[A-Za-z0-9+/=]{200,}", "<base64>");
            lock (this) File.AppendAllText(logFile, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss ") + clean + Environment.NewLine);
            show(clean);
        }
    }

    public static class Inventory
    {
        public static List<Target> Load(VSphereClient vc)
        {
            var datastores = vc.All("Datastore", "name", "summary.freeSpace").ToDictionary(d => d.Ref.Value);
            var networks = vc.All("Network", "name").ToDictionary(n => n.Ref.Value);
            var hosts = vc.All("HostSystem", "name", "runtime.connectionState", "hardware.memorySize",
                "summary.quickStats.overallMemoryUsage", "summary.config.sslThumbprint").ToDictionary(h => h.Ref.Value);
            var folders = vc.All("Folder", "name", "parent", "childType").ToDictionary(f => f.Ref.Value);
            var datacenters = vc.All("Datacenter", "name", "parent", "vmFolder").ToDictionary(d => d.Ref.Value);

            var result = new List<Target>();
            foreach (VimObject compute in vc.All("ComputeResource", "name", "parent", "host", "resourcePool", "datastore", "network"))
            {
                VimObject best = compute.Refs("host").Where(h => hosts.ContainsKey(h.Value)).Select(h => hosts[h.Value])
                    .Where(h => h.Text("runtime.connectionState") == "connected")
                    .OrderByDescending(h => Number(h.Text("hardware.memorySize")) / 1048576 - Number(h.Text("summary.quickStats.overallMemoryUsage")))
                    .FirstOrDefault();
                if (best == null) continue;
                // The datacenter of this cluster decides which VM folders fit.
                MoRef up = MoRef.From(compute.Value("parent"));
                while (up != null && folders.ContainsKey(up.Value)) up = MoRef.From(folders[up.Value].Value("parent"));
                if (up == null || !datacenters.ContainsKey(up.Value)) continue;
                MoRef top = MoRef.From(datacenters[up.Value].Value("vmFolder"));

                var target = new Target
                {
                    Ref = compute.Ref, Name = compute.Text("name"), ResourcePool = MoRef.From(compute.Value("resourcePool")),
                    Host = new Choice { Ref = best.Ref, Name = best.Text("name") },
                    HostThumbprint = best.Text("summary.config.sslThumbprint"),
                    Datastores = compute.Refs("datastore").Where(d => datastores.ContainsKey(d.Value)).Select(d => new Choice
                    {
                        Ref = d,
                        Name = datastores[d.Value].Text("name") + "  (" + Number(datastores[d.Value].Text("summary.freeSpace")) / 1073741824 + " GB free)"
                    }).OrderBy(c => c.Name).ToList(),
                    Networks = compute.Refs("network").Where(n => networks.ContainsKey(n.Value))
                        .Select(n => new Choice { Ref = n, Name = networks[n.Value].Text("name") }).OrderBy(c => c.Name).ToList(),
                    Folders = new List<Choice>()
                };
                if (top != null && folders.ContainsKey(top.Value))
                {
                    target.Folders.Add(new Choice { Ref = top, Name = "vm" });
                    foreach (VimObject folder in folders.Values)
                    {
                        string path = folder.Text("name");
                        MoRef parent = MoRef.From(folder.Value("parent"));
                        while (parent != null && parent.Value != top.Value && folders.ContainsKey(parent.Value))
                        {
                            path = folders[parent.Value].Text("name") + "/" + path;
                            parent = MoRef.From(folders[parent.Value].Value("parent"));
                        }
                        if (parent != null && parent.Value == top.Value) target.Folders.Add(new Choice { Ref = folder.Ref, Name = path });
                    }
                    target.Folders = target.Folders.OrderBy(c => c.Name).ToList();
                }
                result.Add(target);
            }
            return result.OrderBy(t => t.Name).ToList();
        }

        public static long Number(string text)
        {
            long value;
            return long.TryParse(text, out value) ? value : 0;
        }

        /// <summary>The names under which a VM is placed, as the setup shows them.</summary>
        public static Dictionary<string, string> Placement(string vmName, Target target, Choice datastore, Choice network, Choice folder)
        {
            var result = new Dictionary<string, string> { { "vmName", vmName } };
            if (target != null) result["cluster"] = target.Name;
            if (datastore != null) result["datastore"] = datastore.Name.Split(new[] { "  (" }, StringSplitOptions.None)[0];
            if (network != null) result["network"] = network.Name;
            if (folder != null) result["folder"] = folder.Name;
            return result;
        }

        /// <summary>Placement of a VM that already exists; what cannot be determined is left out.</summary>
        public static Dictionary<string, string> PlacementOf(VSphereClient vc, MoRef vm, string vmName, List<Target> targets)
        {
            VimObject machine = vc.Get(vm, "runtime.host", "datastore", "network", "parent");
            MoRef host = MoRef.From(machine.Value("runtime.host")), parent = MoRef.From(machine.Value("parent"));
            MoRef compute = host == null ? null : MoRef.From(vc.Get(host, "parent").Value("parent"));
            Target target = targets.FirstOrDefault(t => compute != null && t.Ref.Value == compute.Value);
            if (target == null) return Placement(vmName, null, null, null, null);
            Func<List<Choice>, List<MoRef>, Choice> pick = (choices, used) => choices.FirstOrDefault(c => used.Any(u => u.Value == c.Ref.Value));
            return Placement(vmName, target, pick(target.Datastores, machine.Refs("datastore")), pick(target.Networks, machine.Refs("network")),
                target.Folders.FirstOrDefault(f => parent != null && f.Ref.Value == parent.Value));
        }

        public static List<VimObject> FindVm(VSphereClient vc, string name)
        {
            return vc.All("VirtualMachine", "name").Where(v => string.Equals(Uri.UnescapeDataString(v.Text("name")), name,
                StringComparison.OrdinalIgnoreCase)).ToList();
        }
    }

    public static class Ova
    {
        public const string Url = "https://packages.vmware.com/photon/5.0/GA/ova/photon-hw15-5.0-dde71ec57.x86_64.ova";
        const string Sha512 = "6bd6a307745adb00b8452013f2c308c9abefd24a9d82611e8a1551afb965873388ebde81a34296dc0ad2fa7f0f7b4cd3924701abde0c963ea40b363c444bb037";

        /// <summary>The chosen file, or the official OVA next to the program (downloaded and checked).</summary>
        public static string Prepare(string chosen, string folder, Reporter report, CancellationToken cancel)
        {
            if (!string.IsNullOrEmpty(chosen))
            {
                if (!File.Exists(chosen)) throw new FileNotFoundException("OVA not found: " + chosen);
                return chosen;      // your own file: not verified
            }
            string path = Path.Combine(folder, Url.Substring(Url.LastIndexOf('/') + 1));
            if (!File.Exists(path))
            {
                report.Write("Downloading the Photon OS OVA (about 308 MB)...");
                string part = path + ".part";
                var request = (HttpWebRequest)WebRequest.Create(Url);
                using (var response = request.GetResponse())
                using (var source = response.GetResponseStream())
                using (var target = File.Create(part))
                    Copy(source, target, response.ContentLength, "Downloading", report, cancel);
                File.Move(part, path);
            }
            report.Write("Checking the SHA-512 of the OVA...");
            using (var sha = SHA512.Create())
            using (var stream = File.OpenRead(path))
                if (!string.Equals(BitConverter.ToString(sha.ComputeHash(stream)).Replace("-", ""), Sha512, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("SHA-512 of " + path + " does not match. Delete the file and try again.");
            return path;
        }

        public static void Copy(Stream source, Stream target, long total, string label, Reporter report, CancellationToken cancel, long limit = long.MaxValue, Action<int> progress = null)
        {
            var buffer = new byte[1 << 20];
            long done = 0;
            int shown = 0;
            while (done < limit)
            {
                cancel.ThrowIfCancellationRequested();
                int read = source.Read(buffer, 0, (int)Math.Min(buffer.Length, limit - done));
                if (read == 0) break;
                target.Write(buffer, 0, read);
                done += read;
                int percent = total > 0 ? (int)(done * 100 / total) : 0;
                if (progress != null) progress(percent);
                if (percent >= shown + 10) { shown = percent / 10 * 10; report.Write("  " + label + ": " + shown + "%"); }
            }
        }
    }

    public class GuestSession
    {
        readonly VSphereClient vc;
        readonly MoRef vm, files, processes;
        readonly string auth, hostThumbprint;

        public GuestSession(VSphereClient client, MoRef machine, string rootPassword, string thumbprint)
        {
            vc = client;
            vm = machine;
            hostThumbprint = thumbprint;
            VimObject manager = vc.Get(vc.GuestOperations, "fileManager", "processManager");
            files = MoRef.From(manager.Value("fileManager"));
            processes = MoRef.From(manager.Value("processManager"));
            auth = "<auth xsi:type=\"NamePasswordAuthentication\"><interactiveSession>false</interactiveSession><username>root</username>"
                + Soap.Tag("password", rootPassword) + "</auth>";
        }

        string Address(string url)
        {
            return url.Replace("://*", "://" + vc.HostName);
        }

        /// <summary>The certificates that may answer a transfer: the host the VM runs on now (DRS may have moved it),
        /// the host named in the address, the host of the import and vCenter as the user trusted it.</summary>
        string Trusted(string url)
        {
            var thumbprints = new List<string> { hostThumbprint, vc.Thumbprint };
            MoRef current = MoRef.From(vc.Get(vm, "runtime.host").Value("runtime.host"));
            if (current != null) thumbprints.Add(vc.Get(current, "summary.config.sslThumbprint").Text("summary.config.sslThumbprint"));
            string named = new Uri(url).Host;
            thumbprints.AddRange(vc.All("HostSystem", "name", "summary.config.sslThumbprint")
                .Where(h => string.Equals(h.Text("name"), named, StringComparison.OrdinalIgnoreCase))
                .Select(h => h.Text("summary.config.sslThumbprint")));
            return string.Join("|", thumbprints.Where(t => !string.IsNullOrEmpty(t)).ToArray());
        }

        WebResponse Transfer(string url, byte[] upload)
        {
            string refused = null;
            HttpWebRequest request = Http.Create(url, Trusted(url), f => refused = f);
            try
            {
                if (upload != null)
                {
                    request.Method = "PUT";
                    request.ContentType = "application/octet-stream";
                    request.ContentLength = upload.Length;
                    using (Stream stream = request.GetRequestStream()) stream.Write(upload, 0, upload.Length);
                }
                return request.GetResponse();
            }
            catch (WebException error)
            {
                string host = new Uri(url).Host;
                if (refused != null) throw new VSphereException("The certificate of " + host + " is not the one vCenter reports (SHA-256 " + refused + ").");
                throw new VSphereException("File transfer with " + host + " failed: " + error.Message);
            }
        }

        public void Upload(byte[] data, string path)
        {
            string url = vc.Invoke("InitiateFileTransferToGuest", VSphereClient.This(files) + vm.Xml("vm") + auth + Soap.Tag("guestFilePath", path)
                + "<fileAttributes/>" + Soap.Tag("fileSize", data.Length.ToString()) + "<overwrite>true</overwrite>").Value;
            Transfer(Address(url), data).Close();
        }

        public byte[] Download(string path)
        {
            XElement info = vc.Invoke("InitiateFileTransferFromGuest", VSphereClient.This(files) + vm.Xml("vm") + auth + Soap.Tag("guestFilePath", path));
            using (var response = Transfer(Address(Soap.Text(info, "url")), null))
            using (var stream = response.GetResponseStream())
            {
                var copy = new MemoryStream();
                stream.CopyTo(copy);
                return copy.ToArray();
            }
        }

        /// <summary>Runs a bash command and returns its exit code.</summary>
        public int Run(string command, CancellationToken cancel)
        {
            string arguments = "-c '" + command.Replace("'", "'\\''") + "'";
            string pid = vc.Invoke("StartProgramInGuest", VSphereClient.This(processes) + vm.Xml("vm") + auth
                + "<spec><programPath>/bin/bash</programPath>" + Soap.Tag("arguments", arguments) + "</spec>").Value;
            var clock = Stopwatch.StartNew();
            while (clock.Elapsed < TimeSpan.FromMinutes(15))
            {
                VSphereClient.Pause(2000, cancel);
                XElement process = vc.Invoke("ListProcessesInGuest", VSphereClient.This(processes) + vm.Xml("vm") + auth + Soap.Tag("pids", pid));
                if (Soap.Text(process, "endTime").Length > 0) return int.Parse(Soap.Text(process, "exitCode"));
            }
            throw new VSphereException("The command in the VM did not finish in 15 minutes.");
        }
    }

    /// <summary>What is on an appliance now.</summary>
    public class ApplianceState
    {
        public string Version = "";     // empty: unknown
        public bool Configured;         // has web interface settings, which an update keeps
    }

    public static class Deployer
    {
        public static ApplianceState ReadState(VSphereClient vc, string vmName, string rootPassword, CancellationToken cancel)
        {
            var found = Inventory.FindVm(vc, vmName);
            if (found.Count != 1) throw new VSphereException("VM '" + vmName + "' not found (or not unique).");
            VimObject vm = vc.Get(found[0].Ref, "runtime.powerState", "runtime.host");
            if (vm.Text("runtime.powerState") != "poweredOn") throw new VSphereException("VM '" + vmName + "' is powered off.");
            string host = vc.Get(MoRef.From(vm.Value("runtime.host")), "summary.config.sslThumbprint").Text("summary.config.sslThumbprint");
            WaitForTools(vc, vm.Ref, cancel);
            var guest = new GuestSession(vc, vm.Ref, rootPassword, host);
            guest.Run("{ cat /opt/backupweb/appversion.py; test -s /etc/backupweb/config.json && echo CONFIGURED; } >/root/backupdepot-version.txt 2>/dev/null", cancel);
            string text = Encoding.UTF8.GetString(guest.Download("/root/backupdepot-version.txt"));
            return new ApplianceState
            {
                Version = Regex.Match(text, "VERSION\\s*=\\s*\"([0-9.]+)\"").Groups[1].Value,
                Configured = Regex.IsMatch(text, @"(?m)^CONFIGURED\s*$")
            };
        }

        static void WaitForTools(VSphereClient vc, MoRef vm, CancellationToken cancel)
        {
            var clock = Stopwatch.StartNew();
            while (vc.Get(vm, "guest.toolsRunningStatus").Text("guest.toolsRunningStatus") != "guestToolsRunning")
            {
                if (clock.Elapsed > TimeSpan.FromMinutes(3)) throw new VSphereException("VMware Tools does not answer in the VM.");
                VSphereClient.Pause(5000, cancel);
            }
        }

        /// <summary>Sends the web interface with VMware Tools and runs its installer (with self-tests).</summary>
        public static void InstallWeb(VSphereClient vc, MoRef vm, string hostThumbprint, ApplianceConfig config, string rootPassword,
            Reporter report, CancellationToken cancel)
        {
            WaitForTools(vc, vm, cancel);
            var guest = new GuestSession(vc, vm, rootPassword, hostThumbprint);
            report.Write("Copying the web interface to the appliance...");
            guest.Upload(Packages.WebPackage(config), "/root/backupweb.tar.gz");
            report.Write("Installing (including self-test)...");
            int code = guest.Run("set -e; exec >/root/backupweb-install.log 2>&1; d=$(mktemp -d); trap \"rm -rf $d /root/backupweb.tar.gz\" EXIT; "
                + "python3 -m tarfile -e /root/backupweb.tar.gz \"$d\"; bash \"$d/install-web.sh\"", cancel);
            report.Write(Encoding.UTF8.GetString(guest.Download("/root/backupweb-install.log")).TrimEnd());
            if (code != 0) throw new VSphereException("The installation failed (exit code " + code + ").");
        }

        /// <summary>Restores a configuration export on the new appliance, with the same code as the management page.</summary>
        public static void Restore(VSphereClient vc, MoRef vm, string hostThumbprint, ConfigExport export, string applianceAddress,
            string rootPassword, Reporter report, CancellationToken cancel)
        {
            report.Write("Restoring the configuration of " + export.Created.ToString("yyyy-MM-dd HH:mm") + "...");
            // The firewall rules of the export must not lock out this computer.
            string own;
            using (var probe = new System.Net.Sockets.UdpClient())
            {
                probe.Connect(applianceAddress, 5480);
                own = ((IPEndPoint)probe.Client.LocalEndPoint).Address.ToString();
            }
            var guest = new GuestSession(vc, vm, rootPassword, hostThumbprint);
            guest.Upload(export.File, "/root/restore.json");
            guest.Upload(Encoding.UTF8.GetBytes(export.Passphrase + "\n"), "/root/restore.pass");
            int code = guest.Run("exec >/root/backupdepot-restore.log 2>&1; trap \"rm -f /root/restore.json /root/restore.pass\" EXIT; set -e; "
                + "chmod 600 /root/restore.json /root/restore.pass; python3 /opt/backupmgmt/backupmgmt.py --restore /root/restore.json " + own
                + " </root/restore.pass; systemctl restart backupweb backupmgmt", cancel);
            report.Write(Encoding.UTF8.GetString(guest.Download("/root/backupdepot-restore.log")).TrimEnd());
            if (code != 0) throw new VSphereException("The restore failed (exit code " + code + ").");
        }

        static Dictionary<string, string> ApplianceInfo(VSphereClient vc, MoRef vm)
        {
            var result = new Dictionary<string, string>();
            XElement extra = vc.Get(vm, "config.extraConfig").Value("config.extraConfig");
            if (extra == null) return result;
            foreach (XElement option in extra.Elements())
            {
                string key = Soap.Text(option, "key");
                if (key.StartsWith("guestinfo.appliance.")) result[key.Substring(key.LastIndexOf('.') + 1)] = Soap.Text(option, "value");
            }
            return result;
        }

        static string ExtraConfig(IEnumerable<KeyValuePair<string, string>> values)
        {
            return string.Concat(values.Select(v => "<extraConfig>" + Soap.Tag("key", v.Key)
                + "<value xsi:type=\"xsd:string\">" + Soap.Escape(v.Value) + "</value></extraConfig>").ToArray());
        }

        static MoRef Import(VSphereClient vc, Plan plan, string ovaPath, Reporter report, CancellationToken cancel, Action<MoRef> created)
        {
            var entries = OvaEntry.List(ovaPath);
            OvaEntry descriptorEntry = entries.FirstOrDefault(e => e.Name.EndsWith(".ovf", StringComparison.OrdinalIgnoreCase));
            if (descriptorEntry == null) throw new InvalidDataException("The OVA has no OVF descriptor.");
            var bytes = new byte[descriptorEntry.Size];
            using (var file = File.OpenRead(ovaPath))
            {
                file.Position = descriptorEntry.Offset;
                int done = 0;
                while (done < bytes.Length) done += file.Read(bytes, done, bytes.Length - done);
            }
            string descriptor = Encoding.UTF8.GetString(bytes).TrimStart('﻿');
            string mappings = string.Concat(XDocument.Parse(descriptor).Descendants().Where(e => e.Name.LocalName == "Network"
                && e.Parent.Name.LocalName == "NetworkSection").Select(e => "<networkMapping>"
                + Soap.Tag("name", e.Attributes().First(a => a.Name.LocalName == "name").Value) + plan.Network.Ref.Xml("network") + "</networkMapping>").ToArray());

            XElement specification = vc.Invoke("CreateImportSpec", VSphereClient.This(vc.Ovf) + Soap.Tag("ovfDescriptor", descriptor)
                + plan.Target.ResourcePool.Xml("resourcePool") + plan.Datastore.Ref.Xml("datastore")
                + "<cisp><locale>en-US</locale><deploymentOption></deploymentOption>" + Soap.Tag("entityName", plan.VmName) + mappings
                + "<diskProvisioning>thin</diskProvisioning></cisp>");
            string errors = string.Join("; ", specification.Elements(Soap.Vim + "error").Select(e => Soap.Text(e, "localizedMessage")).ToArray());
            XElement importSpec = Soap.Child(specification, "importSpec");
            if (errors.Length > 0 || importSpec == null) throw new VSphereException("vCenter cannot import this OVA: " + errors);
            importSpec.Name = Soap.Vim + "spec";

            report.Write("Importing the OVA on host " + plan.Target.Host.Name + "...");
            MoRef lease = MoRef.From(vc.Invoke("ImportVApp", VSphereClient.This(plan.Target.ResourcePool) + importSpec.ToString(SaveOptions.DisableFormatting)
                + plan.Folder.Ref.Xml("folder") + plan.Target.Host.Ref.Xml("host")));
            bool complete = false;
            try
            {
                string state;
                while ((state = vc.Get(lease, "state").Text("state")) == "initializing") VSphereClient.Pause(1000, cancel);
                if (state != "ready") throw new VSphereException("Import failed: " + Soap.Text(vc.Get(lease, "error").Value("error"), "localizedMessage"));
                XElement info = vc.Get(lease, "info").Value("info");
                MoRef vm = MoRef.From(Soap.Child(info, "entity"));
                created(vm);

                foreach (XElement item in specification.Elements(Soap.Vim + "fileItem"))
                {
                    OvaEntry entry = entries.FirstOrDefault(e => e.Name == Soap.Text(item, "path"));
                    XElement device = info.Elements(Soap.Vim + "deviceUrl").FirstOrDefault(d => Soap.Text(d, "importKey") == Soap.Text(item, "deviceId"));
                    if (entry == null || device == null) throw new InvalidDataException("The OVA misses " + Soap.Text(item, "path") + ".");
                    Upload(vc, lease, Soap.Text(device, "url").Replace("://*", "://" + vc.HostName), Soap.Text(device, "sslThumbprint"),
                        Soap.Text(item, "create") == "true", ovaPath, entry, report, cancel);
                }
                vc.Call("HttpNfcLeaseComplete", VSphereClient.This(lease));
                complete = true;
                return vm;
            }
            finally
            {
                // Aborting the lease also removes the half imported VM.
                if (!complete && !plan.KeepFailedVM)
                    try { vc.Call("HttpNfcLeaseAbort", VSphereClient.This(lease)); }
                    catch (Exception error) { report.Write("Could not abort the import: " + error.Message); }
            }
        }

        static void Upload(VSphereClient vc, MoRef lease, string url, string thumbprint, bool create, string ovaPath, OvaEntry entry,
            Reporter report, CancellationToken cancel)
        {
            HttpWebRequest request = Http.Create(url, thumbprint, null);
            request.Method = create ? "PUT" : "POST";
            if (create) request.Headers.Add("Overwrite", "t");
            request.ContentType = "application/x-vnd.vmware-streamVmdk";
            request.ContentLength = entry.Size;
            request.AllowWriteStreamBuffering = false;
            request.Timeout = Timeout.Infinite;
            var clock = Stopwatch.StartNew();
            bool done = false;
            try
            {
                using (var source = File.OpenRead(ovaPath))
                using (Stream target = request.GetRequestStream())
                {
                    source.Position = entry.Offset;
                    Ova.Copy(source, target, entry.Size, "Uploading " + entry.Name, report, cancel, entry.Size, percent =>
                    {
                        if (clock.Elapsed.TotalSeconds < 10) return;      // keeps the lease alive
                        vc.Call("HttpNfcLeaseProgress", VSphereClient.This(lease) + Soap.Tag("percent", percent.ToString()));
                        clock.Restart();
                    });
                }
                request.GetResponse().Close();
                done = true;
            }
            finally { if (!done) request.Abort(); }
        }

        static void Configure(VSphereClient vc, MoRef vm, Plan plan, Reporter report, CancellationToken cancel)
        {
            XElement hardware = vc.Get(vm, "config.hardware.device").Value("config.hardware.device");
            var devices = hardware.Elements().ToList();
            XElement disk = devices.FirstOrDefault(d => ((string)d.Attribute(Soap.Xsi + "type") ?? "") == "VirtualDisk");
            if (disk == null) throw new VSphereException("The imported VM has no disk.");
            string controller = Soap.Text(disk, "controllerKey");
            var used = devices.Where(d => Soap.Text(d, "controllerKey") == controller).Select(d => Soap.Text(d, "unitNumber")).ToList();
            int unit = Enumerable.Range(0, 15).First(n => n != 7 && !used.Contains(n.ToString()));
            long kilobytes = plan.DataDiskGB * 1048576L;

            var changes = new StringBuilder();
            changes.Append("<deviceChange><operation>add</operation><fileOperation>create</fileOperation><device xsi:type=\"VirtualDisk\"><key>-101</key>"
                + "<backing xsi:type=\"VirtualDiskFlatVer2BackingInfo\"><fileName></fileName><diskMode>persistent</diskMode><thinProvisioned>true</thinProvisioned></backing>"
                + Soap.Tag("controllerKey", controller) + Soap.Tag("unitNumber", unit.ToString())
                + Soap.Tag("capacityInKB", kilobytes.ToString()) + "</device></deviceChange>");
            foreach (XElement card in devices.Where(d => d.Element(Soap.Vim + "macAddress") != null))
            {
                string type = (string)card.Attribute(Soap.Xsi + "type");
                changes.Append("<deviceChange><operation>edit</operation><device xsi:type=\"" + Soap.Escape(type) + "\">" + Soap.Tag("key", Soap.Text(card, "key"))
                    + "<connectable><startConnected>true</startConnected><allowGuestControl>true</allowGuestControl><connected>false</connected></connectable></device></deviceChange>");
            }

            report.Write("Setting CPU, memory, the backup disk of " + plan.DataDiskGB + " GB and the configuration...");
            var guestInfo = Packages.GuestInfo(plan.Config, Guid.NewGuid().ToString());
            vc.RunTask("ReconfigVM_Task", VSphereClient.This(vm) + "<spec>" + Soap.Tag("numCPUs", plan.Cpu.ToString())
                + Soap.Tag("memoryMB", (plan.MemoryGB * 1024L).ToString()) + changes + ExtraConfig(guestInfo) + "</spec>", cancel);
        }

        static void SaveGuestLogs(VSphereClient vc, MoRef vm, Plan plan, Reporter report)
        {
            string folder = Path.ChangeExtension(report.LogFile, null) + "-vm";
            Directory.CreateDirectory(folder);
            var guest = new GuestSession(vc, vm, plan.RootPassword, plan.Target.HostThumbprint);
            foreach (string name in new[] { "appliance-setup.log", "cloud-init.log", "cloud-init-output.log" })
                try
                {
                    string text = Encoding.UTF8.GetString(guest.Download("/var/log/" + name));
                    File.WriteAllText(Path.Combine(folder, name), Regex.Replace(text, @"\$6\$[./0-9A-Za-z$]+", "<hash>"));
                    report.Write("  fetched " + name + " to " + folder);
                }
                catch (Exception error) { report.Write("  could not fetch " + name + ": " + error.Message); }
        }

        public static void Deploy(VSphereClient vc, Plan plan, string programFolder, Reporter report, CancellationToken cancel)
        {
            if (Inventory.FindVm(vc, plan.VmName).Count > 0) throw new VSphereException("A VM named '" + plan.VmName + "' already exists.");
            string ova = Ova.Prepare(plan.OvaPath, programFolder, report, cancel);

            MoRef vm = null;      // only ever the VM created by this run
            bool deployed = false;
            try
            {
                Import(vc, plan, ova, report, cancel, machine => vm = machine);
                Configure(vc, vm, plan, report, cancel);
                report.Write("Starting the VM and waiting for the first configuration...");
                vc.RunTask("PowerOnVM_Task", VSphereClient.This(vm), cancel);

                var clock = Stopwatch.StartNew();
                Dictionary<string, string> info;
                string status;
                do
                {
                    VSphereClient.Pause(10000, cancel);
                    info = ApplianceInfo(vc, vm);
                    status = info.ContainsKey("status") ? info["status"] : "waiting for cloud-init";
                    report.Write("  status: " + status);
                }
                while (status != "OK" && !status.StartsWith("FAILED") && clock.Elapsed < TimeSpan.FromMinutes(10));

                if (status != "OK")
                {
                    if (info.ContainsKey("log")) report.Write("--- Log from the appliance ---\n" + Encoding.UTF8.GetString(Convert.FromBase64String(info["log"])));
                    throw new VSphereException("Configuration not completed (status: " + status + ").");
                }
                deployed = true;

                // Remove the configuration (with password hashes) from the VM settings.
                try
                {
                    vc.RunTask("ReconfigVM_Task", VSphereClient.This(vm) + "<spec>" + ExtraConfig(new Dictionary<string, string>
                    { { "guestinfo.userdata", "" }, { "guestinfo.userdata.encoding", "" } }) + "</spec>", cancel);
                }
                catch (VSphereException error) { report.Write("WARNING: remove the guestinfo.userdata settings from the VM yourself: " + error.Message); }

                if (!info.ContainsKey("gateway") || info["gateway"] != "ok")
                    report.Write("WARNING: no ping reply from gateway " + plan.Config.Gateway + ". Check the port group and VLAN.");
                report.Write("SFTP is ready: " + plan.Config.HostName + " (" + plan.Config.IPAddress + "), port 22, user " + plan.Config.SftpUser);
                foreach (string folder in Rules.SplitList(plan.Config.Folders)) report.Write("  Backup path: /" + folder);
                if (info.ContainsKey("ecdsa")) report.Write("  SSH ECDSA: " + info["ecdsa"]);
                if (info.ContainsKey("rsa")) report.Write("  SSH RSA: " + info["rsa"]);

                // SFTP already works, so a problem here is no reason to remove the VM.
                try
                {
                    InstallWeb(vc, vm, plan.Target.HostThumbprint, plan.Config, plan.RootPassword, report, cancel);
                    report.Write("Web interface: https://" + plan.Config.HostName + "/ (user admin)");
                    report.Write("Management:    https://" + plan.Config.HostName + ":5480/ (user root)");
                }
                catch (Exception error)
                {
                    throw new VSphereException("SFTP works, but the web interface was not installed: " + error.Message
                        + " Fix the cause and use 'Update appliance'." + (plan.Export == null ? "" : " Then restore the configuration on port 5480 under Backup."));
                }
                if (plan.Export != null)
                    try { Restore(vc, vm, plan.Target.HostThumbprint, plan.Export, plan.Config.IPAddress, plan.RootPassword, report, cancel); }
                    catch (Exception error)
                    {
                        throw new VSphereException("The appliance works, but the configuration was not restored: " + error.Message
                            + " Restore it on https://" + plan.Config.HostName + ":5480/ under Backup.");
                    }
            }
            finally
            {
                if (vm != null && !deployed) Cleanup(vc, vm, plan, report);
            }
        }

        static void Cleanup(VSphereClient vc, MoRef vm, Plan plan, Reporter report)
        {
            try
            {
                VimObject machine;
                try { machine = vc.Get(vm, "runtime.powerState"); }
                catch (VSphereException) { return; }      // already gone with the aborted import
                bool on = machine.Text("runtime.powerState") == "poweredOn";
                if (on) SaveGuestLogs(vc, vm, plan, report);
                if (plan.KeepFailedVM) { report.Write("The failed VM '" + plan.VmName + "' is kept."); return; }
                report.Write("Deployment failed: removing VM '" + plan.VmName + "'...");
                if (on) vc.RunTask("PowerOffVM_Task", VSphereClient.This(vm), CancellationToken.None);
                vc.RunTask("Destroy_Task", VSphereClient.This(vm), CancellationToken.None);
                report.Write("VM removed.");
            }
            catch (Exception error) { report.Write("Cleanup failed, remove VM '" + plan.VmName + "' yourself: " + error.Message); }
        }
    }
}
