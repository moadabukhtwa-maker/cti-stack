import base64, os, secrets, sys, uuid
src, dst = sys.argv[1:3]
EXTRA = ("SHODAN_API_KEY", "LEAKIX_API_KEY", "RANSOMWARE_LIVE_KEY", "OTX_API_KEY", "ABUSEIPDB_API_KEY", "GREYNOISE_API_KEY", "VT_API_KEY", "AI_PROVIDER", "AI_MODEL", "ANTHROPIC_API_KEY", "CTI_HOST")
if len(sys.argv) > 3:              # --upgrade: add settings that newer versions introduced, touch nothing else
    have = {l.split("=", 1)[0] for l in open(dst).read().splitlines() if "=" in l}
    new = [f"{k}=" for k in ("ABUSECH_AUTH_KEY", *EXTRA) if k not in have]
    if new:
        with open(dst, "a", newline="\n") as f:
            f.write("\n# ---- added by an update ----\n" + "\n".join(new) + "\n")
    sys.exit()
rand = lambda: secrets.token_urlsafe(24).replace("-", "x").replace("_", "y")
fixed = {"OPENCTI_ADMIN_TOKEN": str(uuid.uuid4()), "OPENCTI_HEALTHCHECK_ACCESS_KEY": str(uuid.uuid4()),
         "OPENCTI_ENCRYPTION_KEY": base64.b64encode(secrets.token_bytes(32)).decode()}
out = []
for line in open(src).read().splitlines():
    k, sep, v = line.partition("=")
    if sep and not k.startswith("#"):
        if k in fixed:
            line = f"{k}={fixed[k]}"
        elif v.split(" #")[0].strip().lower().startswith("changeme"):
            line = f"{k}={rand()}"
    out.append(line)
if src in ("/dev/null", "NUL"):        # lite mode has no OpenCTI .env.sample to start from
    out += ["RABBITMQ_DEFAULT_USER=cti", f"RABBITMQ_DEFAULT_PASS={rand()}"]
out += ["", "# ---- CTI stack ----", "OPENCTI_VERSION=7.261215.0", "OPENCTI_NODE_MEMORY_MB=8096", "OPENCTI_WORKERS=3",
        f"CTI_DB_PASSWORD={rand()}", "CONSOLE_USER=analyst", f"CONSOLE_PASSWORD={rand()}", "CONSOLE_PORT=8088",
        "# Service account token for the ingester. Empty = admin token (fine for first boot only).", "CTI_OPENCTI_TOKEN=",
        *(f"{k}=" for k in ("NVD_API_KEY", "ABUSECH_AUTH_KEY", "GITHUB_TOKEN", "CIRCL_PDNS_USER", "CIRCL_PDNS_PASSWORD", "HIBP_API_KEY", "SLACK_WEBHOOK_URL",
          "DISCORD_WEBHOOK_URL", "ALERT_SMTP_HOST", "ALERT_SMTP_PORT", "ALERT_SMTP_USER", "ALERT_SMTP_PASSWORD", "ALERT_SMTP_FROM", "ALERT_SMTP_TO", *EXTRA)), ""]
with open(os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", newline="\n") as f:
    f.write("\n".join(out))
