"""One version number for the application and the plug-ins. Raise it with every release:
vCenter only updates a plug-in when the number is higher."""
VERSION = "1.44.0"

# Shown on the About pages of the web interface and the management page.
# Keep it below VERSION: the update check only reads the start of this file.
ABOUT = {
    "license": "MIT",
    "languages": [
        ["Python", "Web interface, management page and services on the appliance (standard library only)"],
        ["JavaScript, HTML and CSS", "The pages in your browser, without frameworks"],
        ["Shell", "Installation of the appliance"],
        ["C#", "Backup Depot Setup, the Windows deployment program"],
        ["PowerShell", "Deployment and release scripts"],
    ],
    # Software the appliance relies on: name, license, use.
    "software": [
        ["Photon OS and the Linux kernel", "GPL-2.0 and other open-source licenses", "Operating system"],
        ["Python", "PSF License", "Runs the appliance services"],
        ["OpenSSH", "BSD-style licenses", "SFTP and SSH"],
        ["OpenSSL", "Apache-2.0", "TLS, certificates, password hashes and encrypted exports"],
        ["systemd", "LGPL-2.1-or-later", "Services, networking and time synchronization"],
        ["iptables", "GPL-2.0", "Firewall"],
        ["nfs-utils", "GPL-2.0", "NFS, installed only when you switch it on"],
    ],
}
