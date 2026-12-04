// Reads a configuration export of the management page (see mgmtextra.py: seal_with and open_backup).
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Web.Script.Serialization;

namespace BackupDepot
{
    public class ConfigExport
    {
        const string Plain = "backup-appliance-configuration", Encrypted = "backup-appliance-configuration-encrypted";

        public byte[] File;             // as it was read; an encrypted export stays encrypted on its way to the appliance
        public bool IsEncrypted;
        public string Passphrase = "";
        public DateTime Created;
        public string[] Folders, NtpServers, BackupUsers, WebUsers;
        /// <summary>Values for the fields of the setup, by field name. Empty for exports made before 1.44.</summary>
        public Dictionary<string, string> Settings = new Dictionary<string, string>();
        public string SftpHash = "";    // only in an encrypted export

        public static ConfigExport Read(string path, string passphrase)
        {
            var info = new FileInfo(path);
            if (!info.Exists) throw new InvalidDataException("The configuration file does not exist.");
            if (info.Length > 390000) throw new InvalidDataException("This file is too large to be a configuration export.");
            var result = new ConfigExport { File = System.IO.File.ReadAllBytes(path) };
            Dictionary<string, object> data = Parse(Encoding.UTF8.GetString(result.File));
            if (Text(data, "type") == Encrypted)
            {
                if (string.IsNullOrEmpty(passphrase)) throw new InvalidDataException("This file is encrypted: enter its passphrase.");
                result.IsEncrypted = true;
                result.Passphrase = passphrase;
                data = Parse(Decrypt(data, passphrase));
            }
            if (Text(data, "type") != Plain) throw new InvalidDataException("This is not a Backup Depot configuration file.");
            result.Created = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc).AddSeconds(Convert.ToDouble(Value(data, "created") ?? 0)).ToLocalTime();
            result.Folders = Strings(Value(data, "folders"));
            result.NtpServers = Value(data, "ntp") is string ? Rules.SplitList((string)Value(data, "ntp")) : Strings(Value(data, "ntp"));
            result.BackupUsers = Keys(Value(data, "backupUsers"));
            result.WebUsers = Keys(Value(data, "webUsers"));
            result.ReadSystem(data);
            return result;
        }

        void ReadSystem(Dictionary<string, object> data)
        {
            var system = Value(data, "system") as Dictionary<string, object>;
            if (system == null) return;
            Action<Dictionary<string, object>, string, string> take = (from, key, field) =>
            {
                string value = Text(from, key);
                if (value != "" && value != "0") Settings[field] = value;
            };
            take(system, "hostName", "HostName");
            take(system, "address", "IPAddress");
            take(system, "prefix", "Prefix");
            take(system, "gateway", "Gateway");
            take(system, "domain", "SearchDomain");
            take(system, "sftpUser", "SftpUser");
            take(system, "cpu", "Cpu");
            take(system, "memoryGB", "MemoryGB");
            take(system, "dataDiskGB", "DataDiskGB");
            string dns = string.Join(", ", Strings(Value(system, "dns")));
            if (dns != "") Settings["DnsServers"] = dns;
            var access = Value(system, "access") as Dictionary<string, object>;
            if (access != null && Value(access, "rootSsh") is bool) Settings["RootSsh"] = (bool)Value(access, "rootSsh") ? "y" : "n";
            var place = Value(system, "deployment") as Dictionary<string, object>;
            if (place != null)
            {
                take(place, "vmName", "VmName");
                take(place, "cluster", "Cluster");
                take(place, "datastore", "Datastore");
                take(place, "network", "Network");
                take(place, "folder", "VmFolder");
                take(place, "opsServer", "OpsServer");
            }
            var secrets = Value(data, "secrets") as Dictionary<string, object>;
            if (IsEncrypted && secrets != null && Rules.Match(Text(secrets, "sftpHash"), @"^\$6\$[./0-9A-Za-z]{1,16}\$[./0-9A-Za-z]{86}\z"))
                SftpHash = Text(secrets, "sftpHash");
        }

        static Dictionary<string, object> Parse(string json)
        {
            try
            {
                var data = new JavaScriptSerializer().DeserializeObject(json) as Dictionary<string, object>;
                if (data != null) return data;
            }
            catch (ArgumentException) { }
            throw new InvalidDataException("This is not a Backup Depot configuration export.");
        }

        static object Value(Dictionary<string, object> data, string key)
        {
            object value;
            return data.TryGetValue(key, out value) ? value : null;
        }

        static string Text(Dictionary<string, object> data, string key)
        {
            return Convert.ToString(Value(data, key));
        }

        static string[] Strings(object value)
        {
            var list = value as IEnumerable;
            return list == null || value is string ? new string[0] : list.Cast<object>().Select(Convert.ToString).ToArray();
        }

        static string[] Keys(object value)
        {
            var map = value as Dictionary<string, object>;
            return map == null ? new string[0] : map.Keys.ToArray();
        }

        static byte[] Derive(byte[] password, byte[] salt, int rounds, int length)
        {
            using (var derive = new Rfc2898DeriveBytes(password, salt, rounds, HashAlgorithmName.SHA256))
                return derive.GetBytes(length);
        }

        static string Decrypt(Dictionary<string, object> data, string passphrase)
        {
            byte[] salt, encrypted;
            int rounds;
            try
            {
                salt = Convert.FromBase64String(Text(data, "salt"));
                encrypted = Convert.FromBase64String(Text(data, "data"));
                rounds = Convert.ToInt32(Value(data, "rounds"));
            }
            catch (FormatException) { throw new InvalidDataException("The export is incomplete or damaged."); }
            if (rounds < 100000 || rounds > 2000000 || salt.Length < 8 || encrypted.Length < 32) throw new InvalidDataException("The export is incomplete or damaged.");

            byte[] keys = Derive(Encoding.UTF8.GetBytes(passphrase), salt, rounds, 64);
            // Check before decrypting.
            string mac;
            using (var hmac = new HMACSHA256(keys.Skip(32).ToArray()))
                mac = BitConverter.ToString(hmac.ComputeHash(salt.Concat(encrypted).ToArray())).Replace("-", "").ToLowerInvariant();
            if (mac != Text(data, "mac")) throw new InvalidDataException("Wrong passphrase, or the file was changed.");

            // openssl enc -aes-256-cbc -pbkdf2 -iter 1: "Salted__", 8 bytes salt, ciphertext. The password is the hex key.
            string password = BitConverter.ToString(keys, 0, 32).Replace("-", "").ToLowerInvariant();
            byte[] material = Derive(Encoding.ASCII.GetBytes(password), encrypted.Skip(8).Take(8).ToArray(), 1, 48);
            using (var aes = Aes.Create())
            using (var transform = aes.CreateDecryptor(material.Take(32).ToArray(), material.Skip(32).ToArray()))
                return Encoding.UTF8.GetString(transform.TransformFinalBlock(encrypted, 16, encrypted.Length - 16));
        }
    }
}
