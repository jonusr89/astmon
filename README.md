Asterisk Monitor (astmon): what it does and how to install it
Prepared for the Logicalis SA support team · December 2026 · Agent version 1.4 · Central server version 1.0
1. Overview
Asterisk Monitor, called astmon in this document, is a monitoring tool for Linux servers that run Asterisk or FreePBX. It has two programs:
• The agent (astmon.py) runs on each client PBX. It shows that one server's health in a web page, can run a health check that exports to Excel, and can send its status to the central server.
• The central server (astmon_central.py) runs on one server on your network. It receives the status from every agent and shows all clients' PBXs on one colour-coded screen, the single pane of glass, with problems shown first.
Both programs are single Python files that use only Python's built-in modules. Nothing has to be downloaded from the internet to install them.
2. What the agent does
Open the agent in a browser and you see:

• Server resources: CPU, memory, swap, load average, disk space for every mount, and the Asterisk process.
• Trunks: SIP registrations and trunk endpoints, with their status and latency.
• Extensions: a colour-coded grid showing which extensions are online, in use, ringing or offline.
• Active channels: caller ID, dialled number, state, application, bridged channel and call duration.
• Log errors: the latest errors and warnings from the Asterisk log (and any other log files you add), with the most repeated messages grouped together.
• Software versions: the operating system, PHP, MariaDB or MySQL and Asterisk. It warns when a very old PHP or database is found, and when a service was updated on disk but has not been restarted yet.
• Health check: one click runs a standard Linux and Asterisk health check. The result can be downloaded as an Excel file, or run by cron and e-mailed every month.
• Settings: the page where you point the agent at the central server.
The health check covers:
• Linux: uptime, load, CPU, memory, swap, disk space and inodes, zombie processes, failed systemd services, time synchronisation.
• Services: Asterisk, the database and the web server running.
• Security: fail2ban, firewall, and whether the Asterisk manager port (5038) or the database port (3306) is open to all network interfaces.
• Asterisk: CLI connection, version, recent restarts, open file limit, active and very long calls, every trunk, extension counts, SIP port.
• Logs: error counts, log file sizes, log rotation.
• Software: versions of the OS, PHP, database and Asterisk.
4. What the central server does
• Site cards, problems first. Every PBX has a card showing CPU, memory, disk, active calls, trunks up, extensions online and its top problems. Colours show the state: green is healthy, amber is a warning, red is critical, and a hatched navy card is a site that has stopped reporting.
• Active problems list across all clients, with how long each problem has been open.
• Search and filters: search by client or site, show problems only, or group the cards by client.
• Site detail: click a card to see its trunks, offline extensions, server and software details, recent log errors, the latest health check result, and graphs of CPU, memory, calls and log errors for 6 hours up to 30 days.
• Outage log: every problem, recovery and offline event, searchable, with a CSV download that opens in Excel.
• Wall mode: a full-screen view with larger cards for a monitoring screen. Press Esc to leave it.
• Maintenance mode: greys a site out and keeps it out of the problem counts during planned work.
• Remove site: deletes a decommissioned PBX and its history.
• History: 30 days by default (1 to 365 days is possible), kept in one SQLite database file.
• Offline detection: a site that sends nothing for about 75 seconds is shown as offline.
The central server shows problems on screen only. It does not send e-mail or play a sound.
5. How the pieces fit together
Each agent sends a small status report (a few kilobytes) to the central server every 15 seconds over HTTP, using a shared key. The agents call out to the central server, so the central server never has to reach into a client network. The only network requirement is that each PBX can reach the central server, normally over a VPN or private network.
Ports
• 8765 (TCP): the agent's dashboard, on each PBX. Your team's browsers connect to it. This port was chosen because FreePBX already uses 8088 for its own web server.
• 8780 (TCP): the central server. The PBXs send their reports to it, and your team's browsers open it.
Security
• Both dashboards ask for a login (user admin). The agent has its own password, and the central server has a team password.
• Each PBX proves who it is to the central server with one shared key.
• The traffic is plain HTTP, so it should only travel over a VPN or private network.
• Both programs refuse to start on a network address without a password (and without a key, for the central server).
• Passwords and keys are saved in files that only root can read.
6. Before you start
Requirements
• A Linux server with systemd (CentOS, Rocky, Sangoma, Debian or Ubuntu) and root access.
• Python 3.6 or newer. Check with python3 --version. If it is missing, run yum install python3 or apt install python3.
• A network route from every PBX to the central server on TCP port 8780.
• Correct server time (NTP). The central server uses its own clock for the outage log.
Information to prepare
• The central server's IP address on the VPN.
• A shared key and a team password for the central server.
• A dashboard password for each PBX.
• The client name and site name for each PBX. Keep the spelling consistent, because a changed name creates a second card on the central screen.
• The network range your team uses, for the firewall rule (for example 10.20.0.0/24).
The files
• astmon.py: the agent.
• astmon_central.py: the central server.
• install-astmon-agent.sh and install-astmon-central.sh: install scripts (section 9).
7. Installing the central server manually
Do this once, on the server that will host the single pane of glass. Run everything as root.
Step 1. Create a user for the service. It does not need root.
useradd --system --no-create-home --shell /sbin/nologin astmon
Step 2. Copy the program.
mkdir -p /opt/astmon-central
cp astmon_central.py /opt/astmon-central/
chmod 755 /opt/astmon-central/astmon_central.py
Step 3. Create the folder for the history database.
mkdir -p /var/lib/astmon-central
chown astmon:astmon /var/lib/astmon-central
chmod 750 /var/lib/astmon-central
Step 4. Create the keys file. Generate a random key and password first, and write them down.
python3 -c "import secrets; print(secrets.token_hex(24))"      # the shared key
python3 -c "import secrets; print(secrets.token_urlsafe(14))"  # the team password

cat > /etc/astmon-central.env <<'EOF'
ASTMON_CENTRAL_KEY=paste-the-shared-key-here
ASTMON_PASSWORD=paste-the-team-password-here
EOF
chmod 600 /etc/astmon-central.env
Do not use spaces or the characters " ' \ $ # % in either value.
Step 5. Create the service. Write this to /etc/systemd/system/astmon-central.service:
[Unit]
Description=Asterisk monitor central (single pane of glass)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=astmon
Group=astmon
EnvironmentFile=/etc/astmon-central.env
Environment=PYTHONUNBUFFERED=1
ExecStart=/usr/bin/python3 /opt/astmon-central/astmon_central.py --bind 0.0.0.0 --port 8780 --db /var/lib/astmon-central/central.db --retention-days 30
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=full
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
Run which python3 and change /usr/bin/python3 if it shows a different path.
Step 6. Start it and make it start on boot.
systemctl daemon-reload
systemctl enable --now astmon-central
systemctl status astmon-central
journalctl -u astmon-central -n 20
The status should say active (running), and the log should show astmon central listening on ....
Step 7. Open the firewall for your network only.
# firewalld (CentOS, Rocky, Sangoma)
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="10.20.0.0/16" port port="8780" protocol="tcp" accept'
firewall-cmd --reload

# ufw (Ubuntu, Debian)
ufw allow from 10.20.0.0/16 to any port 8780 proto tcp
Use your own VPN range instead of 10.20.0.0/16.
Step 8. Open it in a browser. Go to http://<central-server-ip>:8780 and log in as admin with the team password. It shows "No sites yet" until the first PBX reports in.
7. Installing the agent manually on a client PBX
Repeat this on every PBX. Run everything as root.
Step 1. Copy the program.
mkdir -p /opt/astmon
cp astmon.py /opt/astmon/
chmod 755 /opt/astmon/astmon.py
Step 2. Create the password file.
python3 -c "import secrets; print(secrets.token_urlsafe(14))"

cat > /etc/astmon.env <<'EOF'
ASTMON_PASSWORD=paste-the-password-here
EOF
chmod 600 /etc/astmon.env
Step 3. Create the folder for the saved settings.
mkdir -p /var/lib/astmon
chmod 700 /var/lib/astmon
Step 4. Create the service. Write this to /etc/systemd/system/astmon.service:
[Unit]
Description=Asterisk monitor agent (astmon)
After=network-online.target asterisk.service mariadb.service
Wants=network-online.target

[Service]
Type=simple
User=root
EnvironmentFile=/etc/astmon.env
Environment=PYTHONUNBUFFERED=1
ExecStart=/usr/bin/python3 /opt/astmon/astmon.py --bind 0.0.0.0 --port 8765
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
The agent runs as root because it needs to read the Asterisk CLI, all the logs, and the database and PHP process details. To use your own title or logo, add --title "Your title" or --logo /opt/astmon/logo.png to the ExecStart line. To reach the dashboard only through an SSH tunnel, replace --bind 0.0.0.0 with --bind 127.0.0.1.
Step 5. Start it and make it start on boot.
systemctl daemon-reload
systemctl enable --now astmon
systemctl status astmon
journalctl -u astmon -n 20
Step 6. Open the firewall for your network only.
# firewalld
firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="10.20.0.0/24" port port="8765" protocol="tcp" accept'
firewall-cmd --reload

# ufw
ufw allow from 10.20.0.0/24 to any port 8765 proto tcp
On FreePBX, check that the FreePBX Firewall module does not remove this rule.
Step 7. Open it in a browser. Go to http://<pbx-ip>:8765 and log in as admin with the password from step 2.
8. Connecting a PBX to the central server
1.  On the PBX's dashboard, click Settings in the top right.
2.  Tick Send this server's status to the central monitoring server.
3.  Enter the central server's IP address and the port (8780).
4.  Enter the shared key.
5.  Enter the client name and the site or PBX name.
6.  Leave Send every at 15 seconds unless you have a reason to change it.
7.  Click Test connection. It should say it connected. If it says the key was rejected, the key is wrong.
8.  Click Save.
The header now shows "Reporting to ...", and the PBX appears on the central screen within a few seconds. The settings are saved in /var/lib/astmon/settings.json, so they survive a restart or reboot.
9. Installing with the scripts (quick method)
The two scripts do everything in sections 6 and 7, including the checks, the keys, the service and the firewall rule. Put the program and its script in the same folder.
Central server (once):
sudo ./install-astmon-central.sh --allow-from 10.20.0.0/16
It prints the shared key and team password once, so write them down. They are also saved in /etc/astmon-central.env.
Each client PBX:
sudo ./install-astmon-agent.sh --allow-from 10.20.0.0/24
It prints the dashboard address and the password once. Then follow section 8.
Useful options (--help shows them all):
• --password, --key: choose your own instead of a random one.
• --port: change the port.
• --title and --logo: change the header title and logo.
• --retention-days (central server): how long to keep history.
• --bind 127.0.0.1 (agent): listen only on the server itself, for SSH-tunnel access.
• --uninstall: remove the service and program but keep the settings and history. Add --purge to delete those too.
Running a script again later upgrades the program and keeps your passwords, keys, settings and history. The scripts need root, Python 3.6 or newer and systemd. If the firewall is neither firewalld nor ufw, the script tells you so and you must open the port yourself.
10. Monthly health report by e-mail (optional)
The agent can run the health check once a month and e-mail the Excel report.
Step 1. Add the mail settings to /etc/astmon.env:
ASTMON_EMAIL_TO=you@yourcompany.com,colleague@yourcompany.com
ASTMON_EMAIL_FROM=astmon@yourcompany.com
ASTMON_SMTP_HOST=smtp.yourprovider.com
ASTMON_SMTP_PORT=587
ASTMON_SMTP_USER=astmon@yourcompany.com
ASTMON_SMTP_PASSWORD=your-app-password
If the server has a local mail relay such as postfix, only ASTMON_EMAIL_TO is needed.
Step 2. Test the mail settings:
set -a; . /etc/astmon.env; set +a
python3 /opt/astmon/astmon.py --smtp-tls --email-test
It prints sent, or the reason it failed. Use --smtp-tls for port 587 and --smtp-ssl for port 465.
Step 3. Create /opt/astmon/monthly-health.sh, make it executable, and run it once by hand:
#!/bin/bash
set -a; . /etc/astmon.env; set +a
mkdir -p /var/log/astmon
/usr/bin/python3 /opt/astmon/astmon.py --smtp-tls \
  --health-report /var/log/astmon/health-$(date +%F).xlsx
find /var/log/astmon -name 'health-*.xlsx' -mtime +400 -delete
Step 4. Schedule it for 07:00 on the 1st of every month in /etc/cron.d/astmon-health:
0 7 1 * * root /opt/astmon/monthly-health.sh
The e-mail subject shows the result, for example [hostname] Health check FAIL (2 failed, 5 warnings) - 2026-12-01, and the Excel file is attached. Having these mail settings in /etc/astmon.env does not make the dashboard service run a health check.
11. Checking that everything works
1.  systemctl is-enabled astmon (or astmon-central) prints enabled.
2.  Reboot the server, then run systemctl status astmon. It should be active (running) again.
3.  The agent dashboard opens and shows the resources, trunks and extensions.
4.  In the agent's Settings, Test connection succeeds.
5.  The PBX appears on the central screen, and its card updates every few seconds.
6.  Stop the agent with systemctl stop astmon. Within about 75 seconds the card turns to hatched navy and says Offline, and the outage log records it. Start it again and the card recovers.
7.  Click Run health check in the agent and download the Excel report.
12. Day-to-day use
What counts as a problem on the central screen
• Critical (red): a trunk is down, Asterisk is not reachable or not running, the database is not running, CPU or memory is at 90% or more, a disk is at 90% or more, or there are 100 or more log errors in the last hour.
• Warning (amber): CPU or memory at 75% or more, a disk at 80% or more, a degraded trunk, any log error in the last hour, or a failed item in the latest health check.
• Offline: no report for about 75 seconds (or four times the send interval).
A reading that hovers around a limit is not logged again and again. It stays open until it falls 5 points below the limit.
Habits that help
• Put a site into maintenance mode before planned work, and turn it off afterwards.
• Keep the client and site names spelled the same way everywhere.
• Run the health check on a PBX when you take it on, and keep the Excel file as a baseline.
• Show the central screen in wall mode on a monitor for the team.
13. Updating, backups and removal
Updating. Copy the new program over the old one and restart the service. With the scripts, just run the script again. Your settings and history are kept because they live outside the program file.
systemctl restart astmon            # or astmon-central
What to back up
• Central server: /var/lib/astmon-central/central.db (history) and /etc/astmon-central.env (keys).
• Each PBX: /var/lib/astmon/settings.json and /etc/astmon.env.
Removing a PBX. Turn off reporting in its Settings (or stop the agent), then use Remove this site on the central screen. If the agent is still sending, the site will come back.
Uninstalling by hand
systemctl disable --now astmon
rm /etc/systemd/system/astmon.service
systemctl daemon-reload
rm -rf /opt/astmon
Use the astmon-central names for the central server. Delete the .env files and the /var/lib folders too if you also want to remove the settings and history.
14. Troubleshooting
Start with systemctl status astmon and journalctl -u astmon -n 30 (or astmon-central).
• "Refusing to listen ... without a password": the env file is missing or has no password. Check the EnvironmentFile= path and the variable names.
• "Address already in use": another program uses that port. Change --port, or find the program with ss -ltnp | grep 8765.
• The page does not open from a browser: the firewall is blocking the port. Check the rule, and on FreePBX check the Firewall module.
• "Asterisk binary not found": add --asterisk /usr/sbin/asterisk to the ExecStart line.
• Test connection says the key was rejected: the key in the PBX's Settings does not match the key in /etc/astmon-central.env.
• Test connection cannot connect: check the VPN route, the central server's address and port, and the central server's firewall.
• A PBX does not appear on the central screen: confirm reporting is ticked and saved, and read the message under the Save button in Settings.
• Two cards for the same PBX: the client or site name was spelled differently. Remove the old card.
• Health check items say "could not be determined": the agent is not running as root.
• SELinux errors: run getenforce. If it says Enforcing, check ausearch -m avc -ts recent for what was blocked.
• A trunk shows "Unmonitored": enable qualify on that trunk so its status and latency can be measured.
15. Known limitations
• All sites share one key. A key cannot be withdrawn from one site without changing it everywhere.
• Traffic is plain HTTP, so use it over a VPN or private network only.
• The central screen does not send e-mail or sound an alarm.
• The warning and critical limits are fixed in the program.
• History is sampled about once a minute, and the central server's clock is used for all times.
• Some health checks need root. The agent service runs as root for this reason.
Appendix A. File locations
• Agent program: /opt/astmon/astmon.py
• Agent service: /etc/systemd/system/astmon.service
• Agent password and mail settings: /etc/astmon.env
• Agent saved settings: /var/lib/astmon/settings.json
• Central program: /opt/astmon-central/astmon_central.py
• Central service: /etc/systemd/system/astmon-central.service
• Central keys: /etc/astmon-central.env
• Central history: /var/lib/astmon-central/central.db
Appendix B. Command-line options
Agent (astmon.py)
• --bind, --port: where the dashboard listens (default 127.0.0.1 and 8765).
• --user, --password: dashboard login (user admin). Prefer the ASTMON_PASSWORD variable.
• --asterisk: path to the asterisk program.
• --logs: comma-separated log files to scan.
• --ext-regex: which endpoint names count as extensions (default 2 to 6 digits).
• --config: where Settings are saved.
• --title, --logo: header title and logo (--logo none removes the logo).
• --cpu-alert, --mem-alert, --disk-alert: limits for the health check.
• --health-report FILE.xlsx: run one health check, write the Excel report and exit. The exit code is 0 for pass, 1 for warnings, 2 for failures and 3 if the e-mail failed.
• --email-to, --email-from, --smtp-host, --smtp-port, --smtp-user, --smtp-password, --smtp-tls, --smtp-ssl, --email-test: e-mail options.
Central server (astmon_central.py)
• --bind, --port: where it listens (default 127.0.0.1 and 8780).
• --db: the history database file.
• --key, --password, --user: the shared key and team login. Prefer the ASTMON_CENTRAL_KEY and ASTMON_PASSWORD variables.
• --retention-days: how long to keep history, 1 to 365 (default 30).
• --stale: seconds without a report before a site is offline (default 75).
• --title, --logo: header title and logo.
