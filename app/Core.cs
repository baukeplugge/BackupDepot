// Backup Depot Setup: input rules, password hashes, guest configuration and the web package.
// C# 5, so that the compiler that is part of Windows can build it.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;

namespace BackupDepot
{
    public static class Rules
    {
        public const string HostName = @"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\z";
        public const string Domain = @"^[A-Za-z0-9.-]+\z";
        public const string SftpUser = @"^[a-z_][a-z0-9_-]{0,30}\z";
        public const string Folders = @"^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*( [A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*)*\z";
        public const string Ntp = @"^[A-Za-z0-9. -]*\z";

        public static bool Match(string value, string pattern)
        {
            return Regex.IsMatch(value ?? "", pattern);
        }

        public static bool IsIPv4(string value)
        {
            return Match(value, @"^((25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(25[0-5]|2[0-4]\d|1?\d?\d)\z");
        }

        public static bool SameSubnet(string first, string second, int prefix)
        {
            uint mask = prefix == 0 ? 0u : 0xFFFFFFFFu << (32 - prefix);
            return (ToNumber(first) & mask) == (ToNumber(second) & mask);
        }

        static uint ToNumber(string address)
        {
            byte[] b = IPAddress.Parse(address).GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        public static bool InRange(string value, int minimum, int maximum)
        {
            int number;
            return Match(value, @"^\d{1,6}\z") && int.TryParse(value, out number) && number >= minimum && number <= maximum;
        }

        public static bool StrongPassword(string value)
        {
            int classes = new[] { "[a-z]", "[A-Z]", @"\d", "[^A-Za-z0-9]" }.Count(p => Regex.IsMatch(value, p));
            return value.Length >= 12 && classes >= 3;
        }

        public static string[] SplitList(string value)
        {
            return Regex.Split(value ?? "", @"[,\s]+").Where(v => v.Length > 0).ToArray();
        }
    }

    public static class DnsCheck
    {
        const ushort A = 1, Ptr = 12;
        const uint BypassCache = 0x8, NoHostsFile = 0x40;

        [System.Runtime.InteropServices.DllImport("dnsapi.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode, ExactSpelling = true)]
        static extern int DnsQuery_W(string name, ushort type, uint options, IntPtr extra, out IntPtr records, IntPtr reserved);

        [System.Runtime.InteropServices.DllImport("dnsapi.dll")]
        static extern void DnsRecordListFree(IntPtr records, int freeType);

        /// <summary>Asks the DNS server, not the Windows cache. Empty = the record does not exist.</summary>
        static List<string> Query(string name, ushort type)
        {
            IntPtr first;
            int error = DnsQuery_W(name, type, BypassCache | NoHostsFile, IntPtr.Zero, out first, IntPtr.Zero);
            if (error == 9003 || error == 9501) return new List<string>();     // no such name, or no record of this type
            if (error != 0) throw new Win32Exception(error);
            var result = new List<string>();
            try
            {
                // DNS_RECORD: next, name, type, length, flags, ttl, reserved, data.
                int typeAt = 2 * IntPtr.Size, dataAt = 2 * IntPtr.Size + 16;
                for (IntPtr record = first; record != IntPtr.Zero; record = Marshal.ReadIntPtr(record))
                {
                    if ((ushort)Marshal.ReadInt16(record, typeAt) != type) continue;
                    if (type == A)
                    {
                        var address = new byte[4];
                        Marshal.Copy(IntPtr.Add(record, dataAt), address, 0, 4);
                        result.Add(new IPAddress(address).ToString());
                    }
                    else result.Add(Marshal.PtrToStringUni(Marshal.ReadIntPtr(record, dataAt)).TrimEnd('.'));
                }
            }
            finally { DnsRecordListFree(first, 1); }
            return result;
        }

        /// <summary>What is wrong with the DNS records of the appliance; empty = fine.</summary>
        public static List<string> Problems(string name, string address)
        {
            var problems = new List<string>();
            name = name.TrimEnd('.');
            try
            {
                var found = Query(name, A);
                if (found.Count == 0) problems.Add("There is no DNS record for " + name + ".");
                else if (!found.Contains(address)) problems.Add(name + " points to " + string.Join(", ", found.ToArray()) + ", not to " + address + ".");
            }
            catch (Win32Exception error) { problems.Add("The record of " + name + " could not be checked: " + error.Message); }
            try
            {
                var reverse = Query(string.Join(".", address.Split('.').Reverse().ToArray()) + ".in-addr.arpa", Ptr);
                var others = reverse.Where(r => !string.Equals(r, name, StringComparison.OrdinalIgnoreCase)).ToArray();
                if (reverse.Count == 0) problems.Add("There is no reverse (PTR) record for " + address + ".");
                else if (others.Length > 0) problems.Add("The reverse (PTR) record of " + address + " also or only gives " + string.Join(", ", others) + ".");
            }
            catch (Win32Exception error) { problems.Add("The reverse record of " + address + " could not be checked: " + error.Message); }
            return problems;
        }
    }

    public static class Hashes
    {
        const string Alphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

        static byte[] Random(int count)
        {
            var bytes = new byte[count];
            using (var source = RandomNumberGenerator.Create()) source.GetBytes(bytes);
            return bytes;
        }

        static byte[] Join(params byte[][] parts)
        {
            var stream = new MemoryStream();
            foreach (byte[] part in parts) stream.Write(part, 0, part.Length);
            return stream.ToArray();
        }

        static byte[] Expand(byte[] source, int length)
        {
            var result = new byte[length];
            for (int i = 0; i < length; i++) result[i] = source[i % source.Length];
            return result;
        }

        /// <summary>SHA-512 crypt ($6$) as /etc/shadow expects it, 5000 rounds.</summary>
        public static string Sha512Crypt(string password, string salt)
        {
            if (string.IsNullOrEmpty(salt)) salt = new string(Random(16).Select(b => Alphabet[b & 63]).ToArray());
            byte[] key = Encoding.UTF8.GetBytes(password), slt = Encoding.UTF8.GetBytes(salt);
            using (var sha = SHA512.Create())
            {
                byte[] b = sha.ComputeHash(Join(key, slt, key));
                var parts = new List<byte[]> { key, slt, Expand(b, key.Length) };
                for (int n = key.Length; n > 0; n >>= 1) parts.Add((n & 1) != 0 ? b : key);
                byte[] a = sha.ComputeHash(Join(parts.ToArray()));
                byte[] p = Expand(sha.ComputeHash(Join(Enumerable.Repeat(key, key.Length).ToArray())), key.Length);
                byte[] s = Expand(sha.ComputeHash(Join(Enumerable.Repeat(slt, 16 + a[0]).ToArray())), slt.Length);
                byte[] c = a;
                for (int round = 0; round < 5000; round++)
                {
                    var stream = new List<byte[]> { round % 2 != 0 ? p : c };
                    if (round % 3 != 0) stream.Add(s);
                    if (round % 7 != 0) stream.Add(p);
                    stream.Add(round % 2 != 0 ? c : p);
                    c = sha.ComputeHash(Join(stream.ToArray()));
                }
                var text = new StringBuilder("$6$" + salt + "$");
                for (int i = 0; i < 21; i++)
                {
                    int[] index = { i, i + 21, i + 42 };
                    int turn = i % 3;
                    Emit(text, (c[index[turn]] << 16) | (c[index[(turn + 1) % 3]] << 8) | c[index[(turn + 2) % 3]], 4);
                }
                Emit(text, c[63], 2);
                return text.ToString();
            }
        }

        static void Emit(StringBuilder text, int value, int count)
        {
            for (int i = 0; i < count; i++) { text.Append(Alphabet[value & 63]); value >>= 6; }
        }

        /// <summary>PBKDF2-SHA256 in the format that backupweb.py verifies.</summary>
        public static string WebPassword(string password)
        {
            byte[] salt = Random(16);
            using (var derive = new Rfc2898DeriveBytes(password, salt, 210000, HashAlgorithmName.SHA256))
                return "pbkdf2$210000$" + Convert.ToBase64String(salt) + "$" + Convert.ToBase64String(derive.GetBytes(32));
        }
    }

    /// <summary>Everything the appliance is configured with. Holds hashes, never plain passwords.</summary>
    public class ApplianceConfig
    {
        public string HostName, IPAddress, Gateway, SearchDomain, NtpServers, SftpUser, Folders, VCenter, OpsServer;
        public string RootHash, SftpHash, WebHash, RootSsh;
        public int Prefix;
        public string[] DnsServers;
        public Dictionary<string, string> Placement;     // where the VM is in vCenter; ends up in the export
        public bool KeepSettings;                        // update: the settings on the appliance win
    }

    public static class Packages
    {
        /// <summary>A file that is built into the program (guest/setup.sh and guest/web).</summary>
        public static byte[] Resource(string name)
        {
            using (Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream(name))
            {
                if (stream == null) throw new InvalidOperationException("Missing in this program: " + name);
                var copy = new MemoryStream();
                stream.CopyTo(copy);
                return copy.ToArray();
            }
        }

        static string Text(byte[] data)
        {
            return new StreamReader(new MemoryStream(data), Encoding.UTF8).ReadToEnd().Replace("\r\n", "\n");
        }

        static string Base64(string text)
        {
            return Convert.ToBase64String(Encoding.UTF8.GetBytes(text));
        }

        /// <summary>The cloud-init guestinfo values (VMware datasource) for the appliance.</summary>
        public static Dictionary<string, string> GuestInfo(ApplianceConfig c, string instance)
        {
            // Everything that ends up in the shell script is checked again here.
            var values = new Dictionary<string, string[]>
            {
                { "HOSTNAME", new[] { c.HostName, Rules.HostName } },
                { "SFTPUSER", new[] { c.SftpUser, Rules.SftpUser } },
                { "FOLDERS", new[] { c.Folders, Rules.Folders } },
                { "NTPSERVERS", new[] { c.NtpServers, Rules.Ntp } },
                { "ROOTHASH", new[] { c.RootHash, @"^\$6\$[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{86}\z" } },
                { "SFTPHASH", new[] { c.SftpHash, @"^\$6\$[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{86}\z" } },
                { "ROOTSSH", new[] { c.RootSsh, @"^(yes|no)\z" } },
                { "IPADDRESS", new[] { c.IPAddress, @"^\d{1,3}(\.\d{1,3}){3}\z" } },
                { "GATEWAY", new[] { c.Gateway, @"^\d{1,3}(\.\d{1,3}){3}\z" } }
            };
            foreach (var entry in values)
                if (!Rules.Match(entry.Value[0], entry.Value[1])) throw new InvalidOperationException("Invalid value for " + entry.Key + ".");
            if (c.SftpUser == "root") throw new InvalidOperationException("The SFTP user may not be root.");

            string script = Text(Resource("setup.sh"));
            foreach (var entry in values) script = script.Replace("__" + entry.Key + "__", entry.Value[0]);
            script = script.Replace("__HOSTNAME_VALUE__", c.HostName);

            string dns = string.Join(", ", c.DnsServers.Select(d => "\"" + d + "\"").ToArray());
            string search = string.IsNullOrEmpty(c.SearchDomain) ? "" : "\"" + c.SearchDomain + "\"";
            string metadata = string.Join("\n", new[]
            {
                "instance-id: \"" + c.HostName + "-" + instance + "\"",
                "local-hostname: \"" + c.HostName + "\"",
                "network:",
                "  version: 2",
                "  ethernets:",
                "    eth0:",
                "      dhcp4: false",
                "      dhcp6: false",
                "      addresses: [\"" + c.IPAddress + "/" + c.Prefix + "\"]",
                "      gateway4: \"" + c.Gateway + "\"",
                "      nameservers:",
                "        addresses: [" + dns + "]",
                "        search: [" + search + "]"
            });
            string userdata = string.Join("\n", new[]
            {
                "#cloud-config",
                "hostname: \"" + c.HostName + "\"",
                "write_files:",
                "  - path: /root/appliance-setup.sh",
                "    permissions: \"0700\"",
                "    encoding: b64",
                "    content: " + Base64(script),
                "runcmd:",
                "  - [ /bin/bash, /root/appliance-setup.sh ]"
            });
            return new Dictionary<string, string>
            {
                { "guestinfo.metadata", Base64(metadata) },
                { "guestinfo.metadata.encoding", "base64" },
                { "guestinfo.userdata", Base64(userdata) },
                { "guestinfo.userdata.encoding", "base64" }
            };
        }

        /// <summary>tar.gz with the web interface and config.json.</summary>
        public static byte[] WebPackage(ApplianceConfig c)
        {
            var ancestors = new[] { c.VCenter, c.OpsServer }.Where(v => Rules.Match(v, Rules.Domain))
                .Select(v => "https://" + v.ToLowerInvariant()).ToArray();
            string config = new JavaScriptSerializer().Serialize(new Dictionary<string, object>
            {
                { "keep", c.KeepSettings }, { "sftpUser", c.SftpUser }, { "hostName", c.HostName }, { "ipAddress", c.IPAddress },
                { "folders", Rules.SplitList(c.Folders) }, { "passwordHash", c.WebHash }, { "frameAncestors", ancestors },
                { "deployment", new Dictionary<string, string>(c.Placement ?? new Dictionary<string, string>())
                    { { "vcenter", c.VCenter ?? "" }, { "opsServer", c.OpsServer ?? "" } } }
            });
            var output = new MemoryStream();
            using (var zip = new GZipStream(output, CompressionMode.Compress, true))
            {
                foreach (string name in Assembly.GetExecutingAssembly().GetManifestResourceNames().Where(n => n.StartsWith("web/")))
                {
                    byte[] data = Resource(name);
                    if (!name.EndsWith(".png")) data = new UTF8Encoding(false).GetBytes(Text(data));    // Unix line ends
                    TarEntry(zip, name.Substring(4), data);
                }
                TarEntry(zip, "config.json", new UTF8Encoding(false).GetBytes(config));
                zip.Write(new byte[1024], 0, 1024);
            }
            return output.ToArray();
        }

        static void TarEntry(Stream target, string name, byte[] data)
        {
            var header = new byte[512];
            Action<int, string> put = (offset, text) => Encoding.ASCII.GetBytes(text, 0, text.Length, header, offset);
            put(0, name);
            put(100, "0000644\0");
            put(108, "0000000\0");
            put(116, "0000000\0");
            put(124, Convert.ToString((long)data.Length, 8).PadLeft(11, '0') + "\0");
            put(136, "00000000000\0");
            put(148, "        ");
            put(156, "0");
            put(257, "ustar\0" + "00");
            put(148, Convert.ToString(header.Sum(b => (int)b), 8).PadLeft(6, '0') + "\0 ");
            target.Write(header, 0, 512);
            target.Write(data, 0, data.Length);
            target.Write(new byte[(512 - data.Length % 512) % 512], 0, (512 - data.Length % 512) % 512);
        }
    }

    /// <summary>One file inside an OVA (a tar archive).</summary>
    public class OvaEntry
    {
        public string Name;
        public long Offset, Size;

        public static List<OvaEntry> List(string path)
        {
            var entries = new List<OvaEntry>();
            using (var file = File.OpenRead(path))
            {
                var header = new byte[512];
                while (ReadFully(file, header) && header[0] != 0)
                {
                    string name = Encoding.ASCII.GetString(header, 0, 100).TrimEnd('\0');
                    long size;
                    if ((header[124] & 0x80) != 0)      // GNU: large sizes are binary
                    {
                        size = 0;
                        for (int i = 125; i < 136; i++) size = (size << 8) | header[i];
                    }
                    else size = Convert.ToInt64(Encoding.ASCII.GetString(header, 124, 12).Trim('\0', ' '), 8);
                    char type = (char)header[156];
                    if (type == '0' || type == '\0') entries.Add(new OvaEntry { Name = name, Offset = file.Position, Size = size });
                    file.Seek((size + 511) / 512 * 512, SeekOrigin.Current);
                }
            }
            return entries;
        }

        static bool ReadFully(Stream stream, byte[] buffer)
        {
            int done = 0;
            while (done < buffer.Length)
            {
                int read = stream.Read(buffer, done, buffer.Length - done);
                if (read == 0) return false;
                done += read;
            }
            return true;
        }
    }

    /// <summary>settings.json next to the program, compatible with the scripts. Never holds passwords.</summary>
    public static class Settings
    {
        public static Dictionary<string, string> Load(string path)
        {
            var result = new Dictionary<string, string>();
            if (!File.Exists(path)) return result;
            var stored = new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(File.ReadAllText(path));
            foreach (var entry in stored) result[entry.Key] = Convert.ToString(entry.Value);
            return result;
        }

        public static void Save(string path, Dictionary<string, string> values)
        {
            var lines = values.Where(v => v.Key.IndexOf("Password", StringComparison.OrdinalIgnoreCase) < 0).Select(v =>
                "  " + new JavaScriptSerializer().Serialize(v.Key) + ": " + new JavaScriptSerializer().Serialize(v.Value)).ToArray();
            File.WriteAllText(path, "{\r\n" + string.Join(",\r\n", lines) + "\r\n}\r\n");
        }
    }
}
