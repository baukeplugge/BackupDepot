// The part of the vSphere Web Services (SOAP) API that the setup needs.
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Threading;
using System.Xml.Linq;

namespace BackupDepot
{
    public class VSphereException : Exception
    {
        public VSphereException(string message) : base(message) { }
    }

    /// <summary>The certificate of a server is not trusted by Windows; the user can compare and accept it.</summary>
    public class UntrustedCertificateException : Exception
    {
        public readonly string Fingerprint;
        public UntrustedCertificateException(string fingerprint) : base("The certificate is not trusted.") { Fingerprint = fingerprint; }
    }

    public class MoRef
    {
        public string Type, Value;
        public MoRef(string type, string value) { Type = type; Value = value; }

        public static MoRef From(XElement element)
        {
            return element == null ? null : new MoRef((string)element.Attribute("type"), element.Value);
        }

        public string Xml(string name)
        {
            return "<" + name + " type=\"" + Soap.Escape(Type) + "\">" + Soap.Escape(Value) + "</" + name + ">";
        }
    }

    public static class Soap
    {
        public static readonly XNamespace Vim = "urn:vim25";
        public static readonly XNamespace Xsi = "http://www.w3.org/2001/XMLSchema-instance";

        public static string Escape(string text)
        {
            return SecurityElement.Escape(text ?? "");
        }

        public static string Tag(string name, string value)
        {
            return "<" + name + ">" + Escape(value) + "</" + name + ">";
        }

        public static string Text(XElement parent, params string[] path)
        {
            XElement element = Child(parent, path);
            return element == null ? "" : element.Value;
        }

        public static XElement Child(XElement parent, params string[] path)
        {
            foreach (string name in path)
            {
                if (parent == null) return null;
                parent = parent.Element(Vim + name);
            }
            return parent;
        }
    }

    /// <summary>One object with the properties that were asked for.</summary>
    public class VimObject
    {
        public MoRef Ref;
        public Dictionary<string, XElement> Properties = new Dictionary<string, XElement>();

        public string Text(string name)
        {
            return Properties.ContainsKey(name) ? Properties[name].Value : "";
        }

        public XElement Value(string name)
        {
            return Properties.ContainsKey(name) ? Properties[name] : null;
        }

        public List<MoRef> Refs(string name)
        {
            return Properties.ContainsKey(name) ? Properties[name].Elements().Select(MoRef.From).ToList() : new List<MoRef>();
        }
    }

    public static class Http
    {
        public static string Fingerprint(byte[] certificate, HashAlgorithm algorithm)
        {
            using (algorithm) return BitConverter.ToString(algorithm.ComputeHash(certificate)).Replace('-', ':');
        }

        /// <summary>Accepts a certificate that Windows trusts or that has exactly one of the given SHA-1 or SHA-256
        /// fingerprints (separated by |).</summary>
        public static HttpWebRequest Create(string url, string pinned, Action<string> rejected)
        {
            var request = (HttpWebRequest)WebRequest.Create(url);
            request.ServerCertificateValidationCallback = delegate(object sender, X509Certificate certificate, X509Chain chain, SslPolicyErrors errors)
            {
                if (errors == SslPolicyErrors.None) return true;
                if (certificate == null) return false;
                byte[] raw = certificate.GetRawCertData();
                string sha256 = Fingerprint(raw, SHA256.Create());
                string sha1 = Fingerprint(raw, SHA1.Create());
                if ((pinned ?? "").Split('|').Any(p => string.Equals(p, sha256, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(p, sha1, StringComparison.OrdinalIgnoreCase))) return true;
                if (rejected != null) rejected(sha256);
                return false;
            };
            return request;
        }
    }

    public class VSphereClient : IDisposable
    {
        readonly string url, thumbprint;
        public readonly string Server, HostName;
        public string Thumbprint { get { return thumbprint; } }
        readonly CookieContainer cookies = new CookieContainer();
        public MoRef Root, Properties, Sessions, Ovf, Views, GuestOperations;
        bool loggedIn;

        public VSphereClient(string server, string trustedThumbprint)
        {
            Server = server;
            // http only for a test server on this computer.
            url = server.StartsWith("http://127.0.0.1:") ? server + "/sdk" : "https://" + server + "/sdk";
            thumbprint = trustedThumbprint;
            HostName = new Uri(url).Host;      // for addresses that come back as *
        }

        public XElement Call(string method, string body)
        {
            string envelope = "<?xml version=\"1.0\" encoding=\"UTF-8\"?><soapenv:Envelope xmlns:soapenv=\"http://schemas.xmlsoap.org/soap/envelope/\" "
                + "xmlns:xsi=\"" + Soap.Xsi.NamespaceName + "\" xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\"><soapenv:Body><"
                + method + " xmlns=\"urn:vim25\">" + body + "</" + method + "></soapenv:Body></soapenv:Envelope>";
            byte[] data = new UTF8Encoding(false).GetBytes(envelope);
            string refused = null;
            HttpWebRequest request = Http.Create(url, thumbprint, f => refused = f);
            request.Method = "POST";
            request.ContentType = "text/xml; charset=utf-8";
            request.Headers.Add("SOAPAction", "urn:vim25/7.0");
            request.CookieContainer = cookies;
            request.Timeout = 120000;
            request.ServicePoint.Expect100Continue = false;
            HttpWebResponse response;
            try
            {
                using (Stream stream = request.GetRequestStream()) stream.Write(data, 0, data.Length);
                response = (HttpWebResponse)request.GetResponse();
            }
            catch (WebException error)
            {
                if (refused != null) throw new UntrustedCertificateException(refused);
                response = error.Response as HttpWebResponse;
                if (response == null) throw new VSphereException("Cannot reach " + Server + ": " + error.Message);
            }
            XDocument document;
            try { using (response) using (Stream stream = response.GetResponseStream()) document = XDocument.Load(stream); }
            catch (System.Xml.XmlException) { throw new VSphereException(Server + " did not answer as a vCenter server (" + method + ")."); }
            XElement fault = document.Descendants().FirstOrDefault(e => e.Name.LocalName == "Fault");
            if (fault != null)
            {
                XElement text = fault.Element("faultstring");
                throw new VSphereException(method + ": " + (text == null ? "failed" : text.Value));
            }
            XElement answer = document.Descendants(Soap.Vim + (method + "Response")).FirstOrDefault();
            if (answer == null) throw new VSphereException(method + ": unexpected answer.");
            return answer;
        }

        XElement Result(string method, string body)
        {
            return Call(method, body).Element(Soap.Vim + "returnval");
        }

        public static string This(MoRef reference)
        {
            return reference.Xml("_this");
        }

        public void Login(string user, string password)
        {
            XElement content = Result("RetrieveServiceContent", new MoRef("ServiceInstance", "ServiceInstance").Xml("_this"));
            Root = MoRef.From(Soap.Child(content, "rootFolder"));
            Properties = MoRef.From(Soap.Child(content, "propertyCollector"));
            Sessions = MoRef.From(Soap.Child(content, "sessionManager"));
            Ovf = MoRef.From(Soap.Child(content, "ovfManager"));
            Views = MoRef.From(Soap.Child(content, "viewManager"));
            GuestOperations = MoRef.From(Soap.Child(content, "guestOperationsManager"));
            Call("Login", This(Sessions) + Soap.Tag("userName", user) + Soap.Tag("password", password));
            loggedIn = true;
        }

        public void Dispose()
        {
            if (!loggedIn) return;
            loggedIn = false;
            try { Call("Logout", This(Sessions)); }
            catch (Exception) { }      // the session expires by itself
        }

        static VimObject Parse(XElement element)
        {
            var result = new VimObject { Ref = MoRef.From(element.Element(Soap.Vim + "obj")) };
            foreach (XElement set in element.Elements(Soap.Vim + "propSet"))
                result.Properties[set.Element(Soap.Vim + "name").Value] = set.Element(Soap.Vim + "val");
            return result;
        }

        List<VimObject> Retrieve(string specification)
        {
            var result = new List<VimObject>();
            XElement page = Result("RetrievePropertiesEx", This(Properties) + "<specSet>" + specification + "</specSet><options/>");
            while (page != null)
            {
                result.AddRange(page.Elements(Soap.Vim + "objects").Select(Parse));
                string token = Soap.Text(page, "token");
                page = token.Length == 0 ? null : Result("ContinueRetrievePropertiesEx", This(Properties) + Soap.Tag("token", token));
            }
            return result;
        }

        /// <summary>Properties of one object.</summary>
        public VimObject Get(MoRef reference, params string[] paths)
        {
            string specification = "<propSet>" + Soap.Tag("type", reference.Type)
                + string.Concat(paths.Select(p => Soap.Tag("pathSet", p)).ToArray()) + "</propSet><objectSet>" + reference.Xml("obj") + "</objectSet>";
            VimObject found = Retrieve(specification).FirstOrDefault();
            if (found == null) throw new VSphereException("The object " + reference.Value + " no longer exists.");
            return found;
        }

        /// <summary>All objects of one type in the inventory.</summary>
        public List<VimObject> All(string type, params string[] paths)
        {
            MoRef view = MoRef.From(Result("CreateContainerView", This(Views) + Root.Xml("container") + Soap.Tag("type", type) + "<recursive>true</recursive>"));
            try
            {
                string specification = "<propSet>" + Soap.Tag("type", type)
                    + string.Concat(paths.Select(p => Soap.Tag("pathSet", p)).ToArray()) + "</propSet><objectSet>" + view.Xml("obj")
                    + "<skip>true</skip><selectSet xsi:type=\"TraversalSpec\"><type>ContainerView</type><path>view</path><skip>false</skip></selectSet></objectSet>";
                return Retrieve(specification);
            }
            finally { Call("DestroyView", This(view)); }
        }

        public static void Pause(int milliseconds, CancellationToken cancel)
        {
            cancel.WaitHandle.WaitOne(milliseconds);
            cancel.ThrowIfCancellationRequested();
        }

        /// <summary>Starts a method that returns a task and waits for it.</summary>
        public void RunTask(string method, string body, CancellationToken cancel)
        {
            MoRef task = MoRef.From(Result(method, body));
            while (true)
            {
                XElement info = Get(task, "info").Value("info");
                string state = Soap.Text(info, "state");
                if (state == "success") return;
                if (state == "error") throw new VSphereException(method + ": " + Soap.Text(info, "error", "localizedMessage"));
                Pause(1500, cancel);
            }
        }

        public XElement Invoke(string method, string body)
        {
            return Result(method, body);
        }

        public XElement Response(string method, string body)
        {
            return Call(method, body);
        }
    }
}
