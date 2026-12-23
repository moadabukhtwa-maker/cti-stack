"""Domain names: who owns one, and which names imitate it. No other module of ours is needed here."""

SWAP = {"a": "4e", "b": "d", "c": "e", "d": "b", "e": "3a", "g": "q9", "i": "1l", "l": "1i", "m": "n", "n": "m", "o": "0", "q": "g", "s": "5z", "t": "7", "u": "v", "v": "u", "w": "v", "z": "s"}
TLDS = ("com", "net", "org", "co", "info", "online", "site", "shop", "app", "io", "xyz", "top")
WORDS = ("login", "secure", "support", "mail", "portal", "account", "verify", "vpn")


def variants(domain):
    """{lookalike: technique}. Works on the registered name, so example.com.ly keeps its .com.ly ending."""
    parts = domain.lower().split(".")
    cut = -3 if len(parts) > 2 and len(parts[-2]) <= 3 and len(parts[-1]) == 2 else -2
    name, tld = parts[cut], ".".join(parts[cut + 1:])
    out = {}
    put = lambda n, t, how: out.setdefault(f"{n}.{t}", how) if n and not n.startswith("-") and not n.endswith("-") else None
    for i in range(len(name)):
        put(name[:i] + name[i + 1:], tld, "missing letter") if len(name) > 3 else None
        put(name[:i] + name[i] * 2 + name[i + 1:], tld, "doubled letter")
        for c in SWAP.get(name[i], ""):
            put(name[:i] + c + name[i + 1:], tld, "similar letter")
        if i:
            put(name[:i - 1] + name[i] + name[i - 1] + name[i + 1:], tld, "swapped letters")
            put(name[:i] + "-" + name[i:], tld, "added hyphen")
    put(name.replace("m", "rn"), tld, "similar letter")
    put(name.replace("w", "vv"), tld, "similar letter")
    for t in TLDS:
        put(name, t, "other ending")
    for w in WORDS:
        put(f"{name}-{w}", tld, "added word"); put(f"{w}-{name}", tld, "added word"); put(name + w, tld, "added word")
    out.pop(f"{name}.{tld}", None)
    return out


def owner_of(host, owners):
    """The organisation with the most specific registered domain that holds this host. owners = {domain: org id}"""
    host = (host or "").lower().strip(".")
    while "." in host:
        if host in owners:
            return owners[host]
        host = host.partition(".")[2]
    return None
