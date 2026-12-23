# CTI desk

[العربية](README.ar.md)

> **Version 0.001: first release, in early development.** Expect bugs and changes. Check important results yourself, and do not rely on it as your only security tool yet.

CTI desk is a self-hosted cyber threat intelligence platform for a small security team. It collects open intelligence, works out what affects **your** products and domains, and gives analysts one place to investigate, run cases and feed firewalls and SIEMs.

It is defensive and passive: it reads public sources and never scans, exploits or signs in to anything.

![The Files page sorting a made-up infostealer log](docs/files.png)

**For a national CERT:** see [Working as a CERT](#working-as-a-cert).

**Contents:** [What you can do](#what-you-can-do) · [Requirements](#requirements) · [Install on Windows](#install-on-windows) · [Install on Linux](#install-on-linux) · [Install on macOS](#install-on-macos) · [First setup](#first-setup) · [Optional keys](#optional-keys) · [Everyday commands](#everyday-commands) · [Problems](#problems) · [How it works](#how-it-works) · [Analysing files](#analysing-files) · [Limits](#limits)

## What you can do

- **Know what to patch first.** Every CVE gets an explained priority and is matched to the products you use.
- **Watch your domains.** Lookalike domains, new certificates and leaked company accounts raise alerts.
- **Investigate.** Paste a log or email: IPs, domains, links and hashes are pulled out, checked and scored.
- **Sort files.** Drop a leak, log or table and it is identified, checked and sorted, without storing any password.
- **Study attackers.** Search and graph MITRE ATT&CK groups, malware and techniques, and find the Sigma rules that detect them.
- **Work as a team.** Alerts, cases, notes, roles and an audit log.
- **Feed other tools.** Blocklists for firewalls, TAXII 2.1 for SIEMs, and STIX, MISP and CSV exports.
- **Ask questions.** An optional AI analyst answers from your own data, with citations.

| Page | Purpose |
|---|---|
| Overview, Brief | What changed and what to patch first. The brief can go to Slack, Discord or email every day |
| Vulnerabilities | Every CVE with an explained priority, matched to your product versions |
| Ransomware | Victims claimed on leak sites, with alerts by keyword, country or sector (needs a key) |
| Exposure | Your websites as Shodan and LeakIX see them, lookalike domains, new certificates, breached accounts |
| Intelligence, Graph, Timeline | Search and explore groups, malware, techniques, CVEs, IOCs and news |
| Investigate | Extract and score IOCs, with outside lookups on request |
| Files | Identify, check and sort data files |
| ATT&CK, Detection rules | What chosen groups do, and which of 3,000+ Sigma rules detect it |
| Ask | Optional AI analyst |
| Alerts, Cases | Triage, assign, note, link evidence, print |
| Sources | How each feed is collected, whether business use is allowed, and its status |

![A threat group and what it is linked to](docs/graph.png)

## Requirements

| | Needed |
|---|---|
| System | 64-bit Windows 10 (22H2) or 11 (23H2 or newer), a current Linux, or a recent macOS |
| Memory | 16 GB recommended. The app uses about 0.6 GB and is capped at 2.3 GB; Docker itself needs more. 8 GB may work but is untested |
| Disk | About 10 GB free |
| Processor | Virtualization turned on in the BIOS/UEFI (Windows) |
| Software | Docker with Compose v2, and Python 3 for creating the passwords file. Git is optional |
| Network | Internet access to download images and feeds. Port 8088 free on your own machine |

No paid service and no key is needed to start.

Docker Desktop (Windows and macOS) is free for personal use, education and small businesses. Larger companies and government bodies need a paid Docker subscription. Docker Engine on Linux has no such limit.

**What has been tested:** an earlier build ran on Windows 11 with Docker Desktop, and the automated tests run on Linux. The other systems below use the same containers but have not been tried yet. Reports are welcome under Issues.

## Install on Windows

1. Install [Docker Desktop](https://docs.docker.com/desktop/setup/install/windows-install/) and keep the WSL 2 option on. Restart, open Docker Desktop once and wait until it says it is running.
2. Install [Python 3](https://www.python.org/downloads/windows/) and tick **Add python.exe to PATH**.
3. On this page choose **Code > Download ZIP**, then right-click the file and choose **Extract All**. Do not run it from inside the ZIP.
4. Double-click **`start-windows.bat`**. The first start downloads and builds everything, so give it several minutes. If SmartScreen appears, it is because the file is unsigned: open it in Notepad to read it first, then choose **More info > Run anyway**.
5. Double-click **`copy-password.bat`**. It puts the password on the clipboard.
6. Open http://localhost:8088 and sign in as **`analyst`** with that password.

| File | Does |
|---|---|
| `start-windows.bat` | Starts or updates everything |
| `stop-windows.bat` | Stops it. Data stays |
| `copy-password.bat` | Copies the first password |
| `analyse-file.bat` | Drag a data file onto it to sort it |
| `backup-windows.bat` | Saves the database to `backups` |
| `share-with-team.bat` | Opens it to your network over HTTPS |
| `limit-ram.bat` | Caps the memory of Docker and WSL at 3 GB |

## Install on Linux

**1. Install Docker, Git and Python**

Ubuntu, Debian, Fedora, CentOS, RHEL:

```bash
curl -fsSL https://get.docker.com -o get-docker.sh
less get-docker.sh            # read it before running it
sudo sh get-docker.sh
```

Then `sudo apt install -y git python3` on Ubuntu and Debian, or `sudo dnf install -y git python3` on the others. Docker recommends its script for testing; for a production server use the [step by step instructions](https://docs.docker.com/engine/install/).

Kali:

```bash
sudo apt update
sudo apt install -y docker.io docker-compose docker-buildx git python3
```

Arch, Manjaro:

```bash
sudo pacman -S --needed docker docker-compose docker-buildx git python
```

Any other distribution: install Docker Engine and Compose v2 from its packages or from [docs.docker.com](https://docs.docker.com/engine/install/), and check that `docker compose version` prints 2 or higher.

**2. Let your user run Docker**

```bash
sudo systemctl enable --now docker
sudo usermod -aG docker $USER
```

Log out and back in. Members of the `docker` group have root-level control of the machine, so add only people you trust.

**3. Get CTI desk and start it**

```bash
git clone https://github.com/moadabukhtwa-maker/cti-stack.git
cd cti-stack
./lite up
./lite password
```

Open http://localhost:8088 and sign in as `analyst`. If you see "permission denied" for `./lite`, run `chmod +x lite` first.

**On a server without a screen**, the page only listens on the server itself. Reach it from your computer through SSH, then open the same address:

```bash
ssh -L 8088:localhost:8088 user@server
```

**WSL:** install Docker Desktop on Windows, turn on **Settings > Resources > WSL integration** for your distribution, then follow step 3.

## Install on macOS

1. Install [Docker Desktop](https://docs.docker.com/desktop/setup/install/mac-install/) for your chip (Apple silicon or Intel) and start it.
2. Run `xcode-select --install` for Git and Python 3.
3. Follow step 3 of the Linux instructions.

## First setup

1. **Settings > Our products:** paste `vendor, product, version` lines. This matters most: alerts, priorities and the brief are built around it.
2. **Settings > Our domains:** add only domains you own or are authorised to monitor.
3. **Settings > Team:** give every person their own account. Viewers read, analysts work, admins manage.
4. **Sources:** check that the feeds are filling. The first run takes a while.

## Optional keys

Everything starts without keys. To add one, open `.env.lite` in a text editor, fill in the line and run the start command again.

| Setting | Adds |
|---|---|
| `NVD_API_KEY` | Free. Makes the first product import much faster |
| `RANSOMWARE_LIVE_KEY` | Free. Fills the Ransomware page |
| `HIBP_API_KEY` | Breached accounts on domains you have verified with Have I Been Pwned. Paid for larger domains |
| `SHODAN_API_KEY` | More subdomains and the software behind each port. Open ports and possible CVEs work without it |
| `LEAKIX_API_KEY` | Free. Exposed files and databases found on your domains |
| `ABUSECH_AUTH_KEY` | ThreatFox IOCs. abuse.ch may ask companies for a paid plan |
| `GITHUB_TOKEN` | Searches public GitHub code for secrets that mention your domains |
| `CIRCL_PDNS_USER`, `CIRCL_PDNS_PASSWORD` | Passive DNS. Needs a CIRCL partner account |
| `ABUSEIPDB_API_KEY`, `GREYNOISE_API_KEY`, `OTX_API_KEY`, `VT_API_KEY` | Lookups an analyst starts on the Investigate page |
| `SLACK_WEBHOOK_URL`, `DISCORD_WEBHOOK_URL`, `ALERT_SMTP_*` | Alerts and the daily brief |
| `AI_PROVIDER`, `AI_MODEL` | The Ask page, see [AI analyst](#ai-analyst) |

ThreatFox, GitHub, HIBP and CIRCL also have to be switched on in `config/config.yml`.

`.env.lite` holds your passwords. Never share it or put it on GitHub.

## Everyday commands

| Task | Windows | Linux, macOS |
|---|---|---|
| Start, or apply a change | `start-windows.bat` | `./lite up` |
| Stop, keep data | `stop-windows.bat` | `./lite down` |
| Show the first password | `copy-password.bat` | `./lite password` |
| Status and logs | Docker Desktop | `./lite ps`, `./lite logs` |
| Sort a file | drag it onto `analyse-file.bat` | `./lite analyse /full/path/FILE` |
| Back up | `backup-windows.bat` | `./lite backup` |
| Restore | through WSL | `./lite restore FILE` |
| Share with the team | `share-with-team.bat` | set `CTI_HOST` in `.env.lite`, then `./lite team` |

- **Update:** download the new version over the old folder (or `git pull`), keep `.env.lite`, and start again. Data stays and the database upgrades itself.
- **Backups:** keep a copy on another machine, together with `.env.lite`.
- **Remove everything:** `docker compose --env-file .env.lite -f compose.lite.yml --profile "*" down -v`. This deletes all data for good.

## Problems

| You see | Do this |
|---|---|
| `Docker was not found` | Install Docker, then open a new window |
| Docker does not start on Windows | Turn on virtualization in the BIOS/UEFI and run `wsl --update` |
| `Could not create .env.lite` | Install Python and tick **Add python.exe to PATH** |
| `Your user may not use Docker yet` | Run the two commands in Linux step 2, then log out and back in |
| `port is already allocated` | Change `CONSOLE_PORT` in `.env.lite`, start again and use the new number in the address |
| The page does not open | Wait a minute, then read `start.log` and `run.log`, or `./lite logs console` |
| The password is refused | Copy it again without spaces. To set a new one, change `CONSOLE_PASSWORD` in `.env.lite` and start again |
| `Too many wrong passwords` | Wait the minutes shown. It allows 8 wrong passwords for one account and 30 from one address in five minutes. A browser that signed in to the account before is counted on its own, so others cannot lock you out |
| Docker takes too much memory on Windows | Run `limit-ram.bat`. Windows lets Docker use half of the memory unless told otherwise. For another size, run `limit-ram.bat 4` in a terminal |
| Pages are empty | Look at **Sources**. Feeds need time and internet access on the first run |
| `Permission denied` for `/config` on Fedora or RHEL | SELinux: `sudo chcon -Rt container_file_t config sql` |

Still stuck? Open an issue with the message and your system. Remove passwords and company names first.

## How it works

```
Public feeds ──> collector ──> RabbitMQ ──> ingester ──> PostgreSQL
                                                             │
     your team, firewalls, SIEM <── web console and API ─────┘
```

The containers run read-only, without extra privileges, and the page is reachable only from your own machine until you share it.

**Priority** is a plain sum: 45 if exploited (CISA KEV), 10 if used in ransomware, 15 if a public exploit exists, up to 20 for EPSS, up to 10 for CVSS. 65 and up is "act now", 45 is "this week".

**IOC score** is the reported confidence plus 10 for each extra source, halved every 14 days for IPs and links (30 for domains, 365 for hashes) without a new report.

## Analysing files

Open the **Files** page and drop a file, or use the command above. It takes leaked data, logs, CSV, JSON, SQL and text, also as .gz or .zip, and reads them as a stream: the file itself is never stored.

| It | How |
|---|---|
| Works out what it is | Combo list, infostealer log, one organisation's accounts, table, or log |
| Sorts it | By type, mail domain, website, hash type, and IOCs by danger. Sorted lists download as CSV |
| Checks if a leak looks real | Age, repeats, generated addresses, padding, overlap with earlier leaks, and how many accounts are current staff |
| Finds your accounts | Addresses on your domains, and every account on your websites, including numbers and outside addresses. They go to the Exposure page and raise one alert |
| Tells you what to act on | Administrator accounts, guessable passwords, shared passwords, organisations to notify. One click opens a case |
| Reads search results | Lines such as `results.txt:12: Collection 7.txt:3456: https://site/login:user:password` are unwrapped, and the same login found in many files is counted once |
| Finds known IOCs | IPs, domains, links, hashes and CVEs compared with the platform's intelligence |

The verdict lists signs, not proof. The tool never tries a password on any service: that is unauthorised access, even to check a leak.

- Other people's accounts are only counted per domain, never listed or stored.
- Passwords are never stored or shown, only the type.
- Holding leaked data can be illegal or against company policy: get approval, keep it encrypted, and delete it when done.

Other sources:

    ./lite breach hibp
    echo example.com | leaker domain -j --no-write-db | ./lite breach import --format leaker -

Always use `--no-write-db`: without it `leaker` saves plaintext passwords to disk.

## Working as a CERT

For a team that protects many organisations it does not run.

1. **Organisations:** add each one with its domains, contact and importance, or paste the list from Excel. Fill in your own team's details, which sign the notices. Register only organisations your mandate covers.
2. **Files:** drop a leak. It is split by organisation: the owner of the website gets the accounts on it, and the owner of a mail domain gets its addresses. Domains that nobody registered are listed too.
3. **Notices:** review the draft in Arabic or English, copy it and send it yourself. The account list is a separate download without passwords. Nothing is sent from the app.
4. **Follow-up:** mark it sent, confirmed and fixed. Late answers raise an alert: by default after 3, 7 or 14 days, by importance.
5. **Monthly report:** sectors, response times and who is late. Print it or save it as PDF.

A new leak only reports accounts the organisation has not been told about, and ones that came back after a fix. **Who does it concern?** finds the organisation behind a domain, an address or a CVE.

Turn on **Settings > Two-step sign-in** for every person before using real data, and run it on a server your organisation controls with an encrypted disk. Never put organisation lists, leaks or `.env.lite` on GitHub.

## Checking a hacked server

1. On **Hacked server**, download the script for Linux or Windows and send it to the organisation. They run it as administrator. It only reads, and makes one file.
2. Drop that file on the same page. Web logs (nginx, Apache, IIS), sign-in logs or a zip of a website work too, up to 2 GB (150 MB for a zip).
3. The desk looks for web shells, back doors, password guessing, hidden accounts, bad scheduled tasks, stolen backups and cleared logs. It links them by address and time and shows **what most likely happened**, in order.
4. Read the report in Arabic or English, correct it, and send it yourself.

If the same attacker shows up on two servers, the desk tells you. The page also says what was **not** checked: no findings does not mean that the server is clean. Web shell rules were measured on 15,826 clean files of WordPress, Joomla and Drupal (no false alarms) and 821 files from a public web shell collection (77% found), so a new or well hidden one can be missed.

To warn organisations about a CVE, type it under **Organisations > Who does it concern?** and press **Write a warning**.

The idea of rebuilding the attack path comes from [GScan](https://github.com/grayddq/GScan). No code was copied from it.

## Checking a phishing email

On **Phishing email**, drop the reported message as an .eml or .msg file (up to 40 MB), or paste its source. The desk shows who really sent it, where the links go, what the attachments are, whether it imitates an organisation you protect, and what to block. It writes a warning in Arabic and English for you to send. No link is opened, no attachment is run and the email is not stored.

Measured on public collections: 79% of 2,500 real phishing emails were flagged for a look (38% as suspicious or worse), and 94% of 2,500 normal emails were left alone. The normal ones are from 2002, so expect different numbers on your own mail. "No clear signs" does not mean safe. QR codes in pictures are not read.

Uploaded evidence and emails are read in a separate process with limits on time and memory and no access to keys, so a file made to block the desk only stops itself.

## Sharing with the team

`share-with-team.bat` or `./lite team` serves HTTPS on port 8443. Browsers warn once because the certificate is your own. Use it only on a trusted network or over your VPN, never open to the internet.

For daily team use, move it to an always-on Linux server: copy the folder, `.env.lite` and a backup, then `./lite up` and `./lite restore FILE`.

## Firewalls and SIEM

Create a token under **Settings > Feeds**. Send it as `Authorization: Bearer TOKEN`, or as the password with any username.

- Blocklists: `/feeds/ips.txt`, `domains.txt`, `urls.txt`, `hashes.txt`, with `?min=60` for the lowest score. `.json` works too.
- TAXII 2.1: `/taxii2/`

Test in alert-only mode before blocking. Public DNS resolvers, major providers, your own domains and anything marked false positive are left out.

## AI analyst

Set `AI_PROVIDER=ollama` to use a model on the same machine (nothing leaves it), or `AI_PROVIDER=anthropic` with `ANTHROPIC_API_KEY` (the question and matching records go to Anthropic). `AI_MODEL` picks the model. It has no tools and cannot change anything. Check the cited records before acting.

## Compared with paid platforms

| Paid platforms offer | Here |
|---|---|
| Vulnerability prioritisation, threat actor library, ATT&CK mapping, IOC scoring, enrichment, cases, STIX/TAXII, blocklists, alerts, briefs | Yes, built on open data |
| Brand monitoring | Lookalike domains and certificates. No social media, app stores or takedowns |
| Ransomware and leak site tracking | Through ransomware.live, with your key |
| Closed forum, Telegram and marketplace collection by human analysts | **No.** Only onion pages you list yourself |
| Stolen credential and infostealer data | Only through services you subscribe to, or files you bring |
| Original research, malware sandbox, 24/7 support | **No** |

## Limits

- A version match is only as good as NVD's data. "Check version" means NVD or CISA does not say clearly.
- News is linked to groups by exact name. Treat those links as leads.
- Listing on a blocklist, or a gang's claim about a victim, is not proof.
- One server, no high availability. Two-step sign-in is available; there is no SSO yet.

## Data and licences

The Sources page shows the terms and status of each feed. The ones on by default allow business use, except ransomware.live, which stays idle until you add a key: read its business terms first. OpenPhish and VirusTotal's free API do **not** allow normal business use. Credits: CISA, NVD, FIRST EPSS, MITRE ATT&CK, SigmaHQ (Detection Rule License 1.1), Metasploit, Nuclei, IPsum, Phishing.Database, ransomware.live.

CTI desk is free to download and try. A formal licence for the code has not been chosen yet.

Use it only for domains, accounts and data you are authorised to handle.

## For developers

- **Tests:** `cd app && pip install -r requirements.txt pytest stix2 && python -m pytest`. Set `DATABASE_URL` and `AMQP_URL` to throwaway services to include the integration tests; they erase that database.
- **Larger variant:** [BLUEPRINT.md](BLUEPRINT.md) describes a build on OpenCTI and Elasticsearch, which needs 32 GB RAM or more.
