# Backup Depot

**Backup target for VMware Cloud Foundation** (SFTP, on Photon OS).

Deploys a Photon OS 5.0 GA VM on vCenter with a second disk as an SFTP target for backups.

## Requirements

- PowerShell 7 and VMware PowerCLI (`VCF.PowerCLI`)
- A vCenter account allowed to import OVAs and configure VMs
- Internet access to packages.vmware.com, or an already downloaded OVA
- A free IP address and a DNS record for the appliance

## Setup app

A small Windows program that deploys and updates the appliance. It talks to vCenter itself: no PowerShell or
PowerCLI needed. Build it once with the compiler that is part of Windows (.NET Framework 4.8):

```powershell
.\app\build.cmd
```

Then start `BackupDepotSetup.exe`. After the network page it checks the DNS record and reverse record of the new
appliance and warns when they are missing or different. It asks your DNS server and skips the Windows cache. **New appliance:** connect to vCenter, fill in network, accounts and machine, tick the products you back up (each gets its own folder),
and choose **Deploy**. **Update appliance:** installs the web interface built into the program on a running
appliance. It asks for the VM name and root password, shows the installed and new version, and keeps the settings and
passwords of the appliance (the `admin` web password changes only if you tick the reset box). Your computer must reach vCenter and the ESXi host on port 443. Without your own OVA the official
Photon OS OVA is downloaded next to the program and checked. `settings.json` and `logs\` are kept next to the
program; passwords are never saved. Rebuild after downloading a new version.

**Restore a configuration:** on the **Restore** step choose the file downloaded from the management page (**Backup**) and, if
it is encrypted, enter its passphrase. Network, time servers, folders, machine size and vCenter placement are filled in
(check them), and the export is restored after the web interface is installed. With an encrypted export only the root
password has to be entered; SFTP and web passwords may stay empty. Backup files are not part of an export. Exports made
before version 1.44 only fill in folders and time servers: update the appliance, then make a new export.

The app is new: the PowerShell scripts below remain available until it has proven itself.

## PowerShell scripts

```powershell
.\Deploy-BackupAppliance.ps1
```

With a local OVA (its checksum is not verified):

```powershell
.\Deploy-BackupAppliance.ps1 -OvaPath D:\iso\photon-hw15-5.0-dde71ec57.x86_64.ova
```

The script asks for the network configuration, the root password, the SFTP user and its password,
folders and sizes, and the vCenter details. Cluster, datastore, port group and VM folder are picked
from a list. Nothing is created before you confirm.

## Web interface and retention

During a deployment the script copies the web interface to the appliance with VMware Tools after the
first boot. Your computer must be able to reach the ESXi host on port 443 for that. If this fails, the
appliance (with working SFTP) is kept and you install the web interface later with `Install-WebInterface.ps1`.

Address: `https://<appliance>/`, user `admin` with the web password from the wizard. The certificate is
self-signed; compare the fingerprint with the one in the deployment output.

Install or update on an already deployed appliance:

```powershell
.\Install-WebInterface.ps1
```

The installation first runs a self-test of the deletion rules and stops if it fails.

**Retention** is off by default and is set per folder:

- **Backup level** defines what a backup is: 1 = items directly in the folder, 2 = one level deeper.
  Check on the Backups page that the list is right before you switch retention on.
- A backup is deleted when it is older than the number of days and is not one of the newest N of its
  parent folder. Anything changed in the last 24 hours is always kept.
- The age comes from the file date. Use **Preview** to see what would be removed.
- The run is daily at 02:00 (time zone of the appliance, UTC by default). Deletion is permanent.
- Products that keep their own catalog of backups may not cope with arbitrary deletion.
  Check what the vendor advises for each source (NSX in particular).

## Plug-in for VCF

The page is prepared as a remote plug-in of the vSphere Client:

```powershell
.\Register-VCenterPlugin.ps1 -VCenter vc.example.local -Appliance backup01.example.local
```

Remove it with `-Unregister`. vCenter must reach the appliance on port 443, and the name given with
`-Appliance` must match the certificate. For other integrations: `?embed=1` hides the top bar,
`?theme=dark` selects the dark theme, the API is described in `/openapi.json`, and `frameAncestors`
in `/etc/backupweb/config.json` controls who may frame the page.

## vCenter plug-in from the web interface

As administrator: gear > **Settings** > *vCenter plug-in*. Enter the vCenter address and an account
allowed to register plug-ins (extensions), check the certificate fingerprint and choose
**Install in vCenter**. Then sign in to the vSphere Client again. **Remove from vCenter** undoes it.
The password is not stored. vCenter must reach the given appliance address on port 443.

### Security limits

- FTP, FTPS and WebDAV: after 10 failed logins from an address it is refused for 5 minutes, with at most
  10 simultaneous connections per address and protocol.
- NFS shares top-level folders only, no subfolders.
- A VCF SSO sign-in lasts 1 hour; through the vSphere Client the rights are checked again every 15 minutes.
- Both web pages send HSTS. `/api/v1/health` no longer reports a version.

### Help

The web interface has a **Help** page (left menu and under the gear) with first steps, an explanation per
topic and troubleshooting. The management page (port 5480) has its own **Help** at the bottom of the menu.

### Automatic sign-in inside the vSphere Client

After **Install in vCenter** (again), the page in the vSphere Client signs in by itself with your vSphere
session. vCenter administrators get the administrator role; others get read-only access only if their name
(for example `VSPHERE.LOCAL\jane`) is listed under *Read-only users*, and no access otherwise. You can
switch it off on the same Settings page. It does not work in VCF Operations or when opening the page
directly; local accounts and VCF SSO keep working there. The appliance exchanges the plug-in session at
vCenter for a copy, reads the name and rights and signs that copy out immediately. If the vCenter
certificate changes, register the plug-in again.

If it fails, the reason is shown under the sign-in screen and in the `backupweb` log
(lines with `vsphere-signin`).

## Showing it in VCF Operations

As far as found, VCF Operations has no plug-in mechanism for custom menu items. The page is therefore
installed as a dashboard with a **Text Display** widget (HTML mode).

As administrator: gear > **Settings** > *VCF Operations plug-in*. Enter the address and an Operations
account allowed to import content, check the certificate fingerprint and install. The password is not
stored. The dashboard "Backup Depot" is shared with everyone and overwritten on reinstall. Then choose
**Add to Product Home** in Operations. Remove it in Operations itself.

After installing, Operations can take up to 10 minutes to finish the dashboard; until then it stays empty
with an hourglass ("Dashboard import is in progress") and cannot be exported. Do not install again in the
meantime, that restarts the wait.

Operations 9 may show only the link, not the frame. With VCF SSO switched on at the time of installation, that
link starts the SSO sign-in directly (`https://<appliance>/sso/login`); local accounts use
`https://<appliance>/`. Install the dashboard again after switching VCF SSO on or off.

Requirements: the appliance reaches Operations on port 443; browsers trust the appliance certificate.

Sign-in and content import are documented APIs. The layout of the import files comes from the project
sentania-labs/vcf-content-factory and is not specified by Broadcom. If it fails, check the message in
the widget.

VCF Operations 9 no longer allows a **URL** in the Text Display widget. The installation therefore uses
HTML mode with a frame and a link. If Operations removes the frame, only the link remains.

## Missed backups and notifications

Under gear > **Settings** > *Notifications* set per folder how old the newest backup may be (hours, 0 = off;
26 suits a daily backup). An overdue folder is marked on **Overview**. Messages go by e-mail and/or webhook
(JSON with a `text` field), also for a full backup disk, a folder blocked by its limit and retention errors.
Checked every 15 minutes; a problem is sent once, repeated daily and reported when resolved. The mail password
or client secret is stored on the appliance.

**Microsoft 365 (Graph API):** register an application in Entra ID, create a client secret and enter tenant ID,
application ID, secret value and sender mailbox. To limit the application to the sender mailbox, assign the role
`Application Mail.Send` with a management scope in Exchange Online and do not grant `Mail.Send` in Entra ID. The
commands are under **Settings > Notifications** and on the **Help** page. The
appliance needs port 443 to `login.microsoftonline.com` and `graph.microsoft.com`. Renew the secret before it
expires, otherwise the messages stop. A switched-off or unreachable appliance cannot warn: monitor that elsewhere.

## SSH keys, folders, certificate, host name and audit log

- **SSH keys:** on the **Users** page, per backup user, one public key per line without options. SFTP only;
  the password keeps working.
- **Folders:** rename (last part of the path) or delete on the **Users** page. Only a folder without files can
  be deleted. Remove its NFS share or folder limit first. Change the path in the products after renaming.
- **TLS certificate:** management page > **Administration**. Generate a CSR, have your certificate authority
  sign it as a server certificate and install the Base-64 result with chain (no key needed: it stays on the
  appliance). You can also upload your own certificate and key without passphrase, or create a new self-signed
  one. Install the vCenter plug-in again afterwards.
- **Host name:** management page > **Networking**. Also change DNS, backup jobs, plug-ins and the VCF SSO
  redirect URI. The new name survives `Install-WebInterface.ps1`.
- **Audit log:** web actions on the **Activity** page (administrators); web and management actions under
  **Monitor > Logs > audit** on the management page. File operations over SFTP and other protocols are not
  recorded.

## Checks, forecast and report

- **Incomplete backups:** marked on Overview and Backups, and reported: empty archive or unfinished file, missing
  vCenter `backup-metadata.json`, or less than half the size of earlier backups. These are signs only, no proof
  that a backup can be restored.
- **Disk forecast:** days until the disk is full, from the last 30 days (needs three days of measurements).
- **Weekly report:** by e-mail and/or webhook, under **Settings > Notifications**.

## Sign-in and SFTP protection

- **SSH compatibility** (Backup setup): the host keys VCF asks for, read from the SSH server. With OpenSSH 9.8 or
  later an administrator can exempt SDDC Manager and NSX Manager from per-address blocking.
- **Allowed addresses per backup user** (Users page): SFTP/SSH only; use the firewall for other protocols.
- **Management page:** 10 failed logins from one address within 15 minutes lock that address out.
- **Two-step verification on port 5480** (Administration): TOTP for the root login of the management page, not for
  SSH or the console. Lost everything: `rm /var/lib/backupmgmt/totp.json` on the VM console.
- **Two-step verification** (My account): TOTP for local web accounts, with recovery codes. Lost everything:
  `python3 /opt/backupweb/backupweb.py --reset-totp admin` on the VM console. The configuration export contains
  the TOTP keys, so keep it safe.

- **Time** (management page): **Test time servers** asks each server for the time without changing the clock;
  **Synchronize now** sets the clock from them. The **Services** page describes each service.

## First-use tour

The web interface and the management page show a short tour at the first sign-in, with **Skip tour**. It is
remembered per browser; **Take the tour** in the account menu (management page: **root** menu) starts it again.
Inside vCenter or VCF Operations it does not start by itself.

## Session timeout

Web interface: **Settings > Sessions** (default 480 minutes idle and total). Management page:
**Administration > Session timeout** (default 15 minutes idle, 480 total). Idle is 5-1440 minutes, total 15-1440.

## Services

Management page > **Services**: **Start**, **Stop** and **Restart** per service. Stop and restart ask first.
A stopped service starts again after a reboot. Stopping **iptables** switches the firewall off.

## Microsoft 365 e-mail, automatic setup

**Settings > Notifications > Microsoft 365 > Set up automatically**: fill in sender and recipients (tenant optional), enter
the shown code at microsoft.com/devicelogin and sign in. The appliance creates the app registration and a client
secret (12 months, warning 30 days before) and saves them; the sign-in is not stored. By default no permission is
granted in Entra ID: run the Exchange Online commands (step B in the guide) to allow only the sender. Tenants that
block the device code flow with Conditional Access need the manual steps.

## Setup wizard, certificate warning, scheduled export, recovery document

- **Setup wizard:** opens at an administrator's first sign-in, followed by the tour; **Skip the wizard** closes it. Also under the gear menu.
- **TLS certificate:** warning 30 days before expiry on the Overview, the management Summary and in notifications.
- **Scheduled export** (management page > Backup): daily or weekly, kept in `/backup/.config-exports` (root only).
  With encryption, keys derived from the passphrase are stored, not the passphrase. These copies are on the same
  appliance: download them regularly.
- **Recovery document** (same page): settings, SSH fingerprints and rebuild steps, without secrets.

## About

The web interface (gear icon > **About**) and the management page (**About** at the bottom of the menu) show the
version, the programming languages and the open-source software used, with their licenses. That list is in
`guest/web/appversion.py`; update it when the appliance starts using other software.

## New versions

The web interface (**Overview** and **About**) and the management page (**Summary** and **Update**) show when
https://github.com/baukeplugge/BackupDepot has a newer version. The appliance reads one file from
raw.githubusercontent.com once a day (or with **Check now**) and sends nothing about itself; without internet
access it only says that the check failed. Nothing is installed by itself.

**Update now** (web interface, administrators): the appliance downloads `appliance.zip` from the newest GitHub
release, checks its signature and that it is newer, runs the self-tests and installs it; settings and backups are
kept, and the previous programs are put back if the installation fails. It needs internet access to github.com.
The log is in `journalctl -u backupupdate`. Take a VM snapshot first. An appliance without this button needs one
update with **Update appliance** in Backup Depot Setup (or `Install-WebInterface.ps1`) first.

When publishing a change, raise `VERSION` in `guest/web/appversion.py` and `AssemblyVersion` in `app/Program.cs`.

### Updating the setup app itself

A setup app built with `app\update.pub.xml` looks at the latest GitHub release when it starts. If that is newer, the
sidebar shows **Version x available**; after your confirmation it downloads the program, replaces itself and restarts.
Then use **Update appliance**. Only releases signed with your private key are accepted, and never an older version.

Once, create the signing key (PowerShell 7), then commit `app\update.pub.xml`:

```powershell
pwsh app\release.ps1 -NewKey
```

The private key is saved as `BackupDepot-signing-key.pem` in your user folder, encrypted with your passphrase. Keep it
out of the repository and back it up: without it, installed programs accept no further updates.

For each release:

```powershell
pwsh app\release.ps1
```

Then publish a GitHub release tagged `v<version>` with the three files from `release\` attached.

## Configuration backup

Management page > **Backup**. Contains folders, users and their public SSH keys, retention, folder limits,
protocols, firewall, VCF SSO, vSphere sign-in, notifications, NTP, syslog, session timeouts, host name, network,
SSH and console access, scheduled export, machine size and vCenter placement. Encrypted exports also hold the TLS
certificate and key, SSH host keys, the first SFTP user's password hash and two-step verification of root. Never
included: backups and the root password.

Restoring on the management page does not change host name or network; the setup app uses those when deploying.
SSH host keys and certificate are only restored on an appliance with the same host name.

- **Without a passphrase** (default) the file has no password hashes, two-step keys, SSO client secret, mail
  password, Microsoft 365 secret or webhook address. Restoring keeps these for users and servers the appliance
  already has; new users cannot log in with a password until you set one.
- **Encrypt with a passphrase** (at least 12 characters) includes everything and encrypts the whole file
  (AES-256, PBKDF2, integrity check). The passphrase is not stored: without it the file cannot be restored.

## Users

The gear at the top right (administrators only) holds **Users** and **Settings**; the person icon next to
it holds **My account** and log out. On the **Users** page an administrator can create and delete
accounts, change roles and reset passwords. A `viewer` can only look; an `admin` also manages retention,
users and integration. Everyone changes their own password under **My account**. Running
`Install-WebInterface.ps1` again resets the `admin` account to the password given then. SFTP accounts are
not covered by this.

## Extra protocols and quota

On the management page (port 5480):

- **Protocols:** FTPS and FTP (port 21, passive 30000-30100), HTTPS (8443) and HTTP (80) as WebDAV, and NFS.
  Everything is off by default. FTP and HTTP are unencrypted. NFS has no passwords: only the listed
  addresses. NFS installs `nfs-utils` with `tdnf` if needed. SMB is not supported.
- **Quota:** a monitored limit per folder, not a hard quota (the Photon OS kernel does not support that).
  Usage is measured every 60 seconds; a full folder accepts no new files or folders. A running backup can
  exceed the limit. Retention can still delete, after which the folder is released again.

## Sessions and log files

On the management page (port 5480), **Sessions** shows the open connections and the processes using the
backup disk. You can disconnect an SSH, SFTP, FTP or HTTP backup session there. Under **Monitor > Logs**
you download the selected log file (at most the last 50,000 lines; "system" contains everything).

## Expanding the backup disk

Enlarge the second hard disk in vCenter (not possible while the VM has a snapshot). Then choose
**Expand backup disk** on the management page (port 5480) under **Summary > Storage**. No reboot is needed.

## What counts as a backup

A vCenter backup (`.../sn_<vcenter>/<backupfolder>/`) always counts as one backup, whatever the
"Backup level" setting. Retention keeps the newest backups per vCenter and only deletes whole backup
folders. For other backups, "Backup level" determines at which level they are counted.

## Signing in with VCF Single Sign-On

1. In the web interface open **Settings > VCF Single Sign-On** and copy the redirect URI.
2. In VCF Operations add an OIDC client (**Fleet Management > Identity & Access > VCF SSO Overview**)
   with that redirect URI.
3. On the appliance enter the issuer URL, client ID and client secret, and the users or groups for
   administrator and read-only. Confirm the certificate of the identity broker.
4. Sign in with **Sign in with VCF SSO**. Refused? "Last sign-in attempt" shows which values the broker
   sent; copy one of them into the list.

Only the listed users and groups get in. Local accounts keep working. Open the appliance by its host name.
SSO is not available inside the vSphere Client and VCF Operations.

## Backup setup in the web interface

The **Backup setup** page gives, per product (vCenter, SDDC Manager and NSX, standalone NSX Manager,
VCF Operations, VCF Automation), the steps and the values to enter, with copy buttons, and the SSH
fingerprints of the appliance.

## Setting up a vCenter backup

The **vCenter setup** page in the web interface shows the steps, a link to `https://<vcenter>:5480` and the
value for each field with a copy button. The appliance does not store passwords.

## Backup users and folders

Under gear > **Users** an admin also manages the SFTP users and backup folders.

- Every user can be edited. The user from the installation can be limited to certain folders (backup jobs
  to other folders then fail); ticking everything restores full access. It cannot be deleted.
- Extra users see only the ticked folders, with the same paths (e.g. `/vcf/nsx`). Several users may share
  a folder. Whoever gets `vcf` also sees everything below it.
- Folders can be added, renamed and, when they contain no files, deleted.
- Deleting a user keeps the backups. An SFTP session that is already open is not disconnected.

How it works: the `backupadmin` service (root) makes the changes. Extra users share the UID of the first
SFTP user and are confined to their own chroot in `/srv/sftp/<name>` with bind mounts.
Logs: `journalctl -u backupadmin`.

## Management page (port 5480)

`https://<appliance>:5480/`, log in as **root**. Summary, Monitor (graphs and logs), Access (SSH for
root), Networking, Firewall, Time, Services, Update (`tdnf`), Administration (root password), Syslog and
Backup (download and restore the configuration); restart and shut down via **Actions**.

- Firewall: allowed networks per port. If you lock yourself out anyway, delete
  `/var/lib/backupmgmt/firewall.json` in the VM console and restart `backupmgmt`.
- An encrypted configuration backup contains password hashes and secrets: keep the file and passphrase safe.
- A network change must be confirmed on the new address within 3 minutes, otherwise the old setting
  returns. A restart before confirmation also reverts it.
- After changing the IP address: update DNS. The certificate still contains the old IP address. Renew it by
  deleting `/etc/backupweb/tls.crt` and `tls.key` and running `Install-WebInterface.ps1`.
- The host name can be changed under Networking.
- The service runs as root. Restrict port 5480 in your network to administrator workstations.
- Logs: `journalctl -u backupmgmt`. The network setting is in `/etc/systemd/network/05-backupmgmt.network`.

## Graphical interface

```powershell
.\Deploy-BackupApplianceGUI.ps1
```

Fill in the tabs, click **Connect** on the vCenter tab, choose the placement and click **Deploy**.
Progress appears at the bottom. **Cancel** aborts the deployment and cleans up the VM, unless "Keep the VM"
is ticked; a running vCenter task may be finished first. The GUI uses the same deploy script, the same log
file and `settings.json`.

## Saved settings

Your answers and choices are saved in `settings.json` next to the script. On the next start the script
asks whether to load them. Passwords and password hashes are not saved and are always asked again. To
change something, edit `settings.json`, remove that line (the script then asks it again) or choose `n` and
enter everything again.

## Result

- Second disk (ext4, label `BACKUPDATA`) mounted on `/backup`
- Folders, by default `vcf/sddc-manager`, `vcf/nsx` and `vcf/vcenter`
- An SFTP user that can only do SFTP and is locked into `/backup` (chroot).
  The path in the backup configuration is therefore e.g. `/vcf/nsx`, without `/backup`
- Firewall: only SSH (22) and ping

At the end the script shows the SSH fingerprints that SDDC Manager, NSX or vCenter may ask for.

## Troubleshooting

Every run writes a log file to `logs\deploy-<date-time>.log` with input, steps, warnings and errors
including line numbers. It contains no passwords or hashes; it does contain host names, IP addresses and
the vCenter user name.

The signing certificate of the GA OVA expired on 3 January 2026. If the OVA matches the published SHA-512
exactly, the script imports it without that signature. Any other OVA is imported unchanged, including the
signature check.

Logs in the VM: `/var/log/appliance-setup.log` and `/var/log/cloud-init.log`.
If the deployment fails or you interrupt it after the import has started, the script removes the VM created
by this run (permanently, including disks). Before removing it, the script copies the logs from the VM to
`logs\deploy-<date-time>-vm\`. This uses VMware Tools with the root password and requires that your
computer can reach the ESXi host. To keep the VM and look at `/var/log` in it, start with `-KeepFailedVM`.
If you close the window or lose the connection to vCenter, the VM may be left behind.

## Please note

- The GA OVA is not up to date. Run `tdnf update` after installation (requires access to the Photon repository).
- Old backups are only cleaned up if you switch retention on; otherwise set retention in the source product
  and watch the free space.
- The appliance itself is not a copy: protect the data disk or replicate it elsewhere.

## License

[MIT](LICENSE). This is a personal project and not a VMware or Broadcom product.
