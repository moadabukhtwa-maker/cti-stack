"""Caps the memory of WSL 2, and so of Docker Desktop. Windows gives it half of the computer's memory otherwise.
Usage: python limit_ram.py [GB]. Changes only the lines it needs in .wslconfig and keeps a copy of the old file."""
import re, shutil, sys
from pathlib import Path


def put(text, section, key, value):
    """Set key=value inside [section], leaving everything else as it is."""
    lines, start = text.splitlines(), None
    for i, l in enumerate(lines):
        if re.fullmatch(rf"\s*\[{section}\]\s*", l, re.I):
            start = i
    if start is None:
        return "\n".join(lines + [""] * bool(lines) + [f"[{section}]", f"{key}={value}"])
    end = next((i for i in range(start + 1, len(lines)) if re.match(r"\s*\[", lines[i])), len(lines))
    for i in range(start + 1, end):
        if re.match(rf"\s*{key}\s*=", lines[i], re.I):
            lines[i] = f"{key}={value}"
            break
    else:
        lines.insert(start + 1, f"{key}={value}")
    return "\n".join(lines)


def main():
    gb = int(sys.argv[1]) if len(sys.argv) > 1 else 3
    if not 2 <= gb <= 64:
        raise SystemExit("Choose between 2 and 64 GB.")
    f = Path.home() / ".wslconfig"
    old = f.read_text("utf-8-sig") if f.exists() else ""
    new = put(put(put(old, "wsl2", "swap", "2GB"), "wsl2", "memory", f"{gb}GB"), "experimental", "autoMemoryReclaim", "dropCache")
    copy = f.with_name(".wslconfig.before-cti-desk")
    if f.exists() and not copy.exists():
        shutil.copy(f, copy)
    with open(f, "w", encoding="utf-8", newline="\r\n") as out:
        out.write(new.rstrip() + "\n")
    print(f"Docker and WSL may now use {gb} GB at most. The setting is in {f}")


if __name__ == "__main__":
    main()
