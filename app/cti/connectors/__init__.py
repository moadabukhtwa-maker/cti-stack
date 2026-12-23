"""A connector is a module with one of:

  async def collect(conf, ctx)   yields common.Item (STIX objects and alerts, de-duplicated by key)
  async def sync(conf, ctx)      refreshes a reference table itself and returns the number of rows

ctx has: domains (authorised assets), store, last_ok (start of the last good run, or None).
SOURCES describes each one for the Sources page: what it is, how it is collected, licence, key.
use: ok = business use allowed, check = read the terms first, no = not for business use without a paid plan or consent.
"""
SOURCES = {
    "kev": ("CISA known exploited vulnerabilities", "JSON file from cisa.gov", "ok", "US government, public domain", ""),
    "nvd": ("NVD vulnerabilities", "NVD API 2.0, changes since the last good run", "ok", "US government, public domain", "NVD_API_KEY"),
    "stack_cves": ("CVE history for your products", "NVD API 2.0, one query per product in your stack", "ok", "US government, public domain", "NVD_API_KEY"),
    "epss": ("EPSS exploit prediction", "Daily CSV published for FIRST", "ok", "Free, credit FIRST EPSS", ""),
    "exploits": ("Public exploits", "Module lists of Metasploit and Nuclei on GitHub", "ok", "BSD-3 and MIT", ""),
    "sigma": ("Sigma detection rules", "Latest SigmaHQ release on GitHub", "ok", "Detection Rule License 1.1, keep the author", ""),
    "mitre": ("MITRE ATT&CK", "Official STIX file on GitHub", "ok", "Free, credit MITRE", ""),
    "rss": ("Security news", "RSS feeds listed in config.yml; title, link and summary only", "ok", "Headlines link to the publisher", ""),
    "ipsum": ("Malicious IPs (IPsum)", "Daily list on GitHub that combines 30+ blocklists", "ok", "Public domain", ""),
    "phishing_db": ("Phishing domains", "Phishing.Database list on GitHub", "ok", "MIT", ""),
    "threatfox": ("Malware IOCs (ThreatFox)", "abuse.ch API, last 3 days", "check", "Companies may need a paid plan", "ABUSECH_AUTH_KEY"),
    "ransomware": ("Ransomware victims", "ransomware.live PRO API, which watches gang leak sites", "check", "Free key; read the business terms", "RANSOMWARE_LIVE_KEY"),
    "openphish": ("Phishing URLs (OpenPhish)", "Public feed on GitHub", "no", "Business use needs written consent", ""),
    "crtsh": ("New certificates for your domains", "crt.sh certificate transparency search", "ok", "Public logs", ""),
    "lookalikes": ("Lookalike domains", "Generates typos of your domains and checks DNS", "ok", "Built in", ""),
    "surface": ("Your websites as seen by Shodan", "Shodan InternetDB per address; the Shodan API adds subdomains and products when a key is set", "ok", "InternetDB: internal use at an organisation is allowed, not in a product you sell", "SHODAN_API_KEY"),
    "leakix": ("Leaks found on your websites (LeakIX)", "LeakIX API, one lookup per domain", "check", "Free account; free results come 15 days late", "LEAKIX_API_KEY"),
    "github_code": ("Leaked secrets on GitHub", "GitHub code search for your domains", "ok", "GitHub terms", "GITHUB_TOKEN"),
    "hibp": ("Breached accounts", "Have I Been Pwned domain search, verified domains only", "check", "Paid key for larger domains", "HIBP_API_KEY"),
    "circl_pdns": ("Passive DNS (CIRCL)", "CIRCL API for your domains", "check", "Partner account needed", "CIRCL_PDNS_USER"),
}
