// Checks the GitHub releases for a newer setup program and installs it.
// A release is only accepted when it is signed with the key of app\release.ps1.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;

namespace BackupDepot
{
    public class Release
    {
        public Version Version;
        public string Sha256, Url;
    }

    public static class Updates
    {
        public const string Releases = "https://github.com/baukeplugge/BackupDepot/releases";
        const int MaximumSize = 50 * 1024 * 1024;

        /// <summary>The public key built into this program; null when it was built without one.</summary>
        public static string PublicKey()
        {
            using (Stream stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("update.pub"))
                return stream == null ? null : new StreamReader(stream, Encoding.UTF8).ReadToEnd();
        }

        static byte[] Get(string url, int maximum)
        {
            var request = (HttpWebRequest)WebRequest.Create(url);
            request.UserAgent = "BackupDepotSetup";
            request.Timeout = 20000;
            using (var response = request.GetResponse())
            using (var source = response.GetResponseStream())
            {
                var copy = new MemoryStream();
                var buffer = new byte[65536];
                int read;
                while ((read = source.Read(buffer, 0, buffer.Length)) > 0)
                {
                    copy.Write(buffer, 0, read);
                    if (copy.Length > maximum) throw new InvalidDataException("The download is too large.");
                }
                return copy.ToArray();
            }
        }

        /// <summary>The newest release when it is newer than the given version, otherwise null.</summary>
        public static Release Check(string releases, string publicKey, Version current)
        {
            byte[] manifest = Get(releases + "/latest/download/release.txt", 4096);
            byte[] signature = Convert.FromBase64String(Encoding.ASCII.GetString(Get(releases + "/latest/download/release.sig", 4096)).Trim());
            using (var rsa = new RSACryptoServiceProvider())
            {
                rsa.PersistKeyInCsp = false;
                rsa.FromXmlString(publicKey);
                if (!rsa.VerifyData(manifest, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1))
                    throw new InvalidDataException("The signature of the release is not valid.");
            }
            Dictionary<string, string> values = Encoding.ASCII.GetString(manifest).Split('\n').Select(l => l.Trim().Split(new[] { '=' }, 2))
                .Where(p => p.Length == 2).ToDictionary(p => p[0], p => p[1]);
            var version = new Version(values["version"]);
            if (version <= current) return null;      // never back to an older one
            return new Release { Version = version, Sha256 = values["sha256"], Url = releases + "/download/v" + version.ToString(3) + "/BackupDepotSetup.exe" };
        }

        /// <summary>Downloads the program of a release next to the target and puts it in its place.
        /// A running program can be renamed, not overwritten; the old one stays as .old until the next start.</summary>
        public static void Install(Release release, string target)
        {
            byte[] program = Get(release.Url, MaximumSize);
            using (var sha = SHA256.Create())
                if (!string.Equals(BitConverter.ToString(sha.ComputeHash(program)).Replace("-", ""), release.Sha256, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("The downloaded program is not the signed one.");
            File.WriteAllBytes(target + ".new", program);
            File.Delete(target + ".old");
            File.Move(target, target + ".old");
            try { File.Move(target + ".new", target); }
            catch (Exception) { File.Move(target + ".old", target); throw; }
        }

        public static void RemoveOld(string target)
        {
            try { File.Delete(target + ".old"); }
            catch (IOException) { }                      // still closing: next time
            catch (UnauthorizedAccessException) { }
        }
    }
}
