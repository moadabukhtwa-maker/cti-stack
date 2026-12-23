#!/bin/sh
# CTI desk server check for Linux. Read only: it changes no setting and stops nothing.
# Run as root:  sh server-check-linux.sh
# It writes one file, server-check-NAME-DATE.tar.gz, in the current folder. Send that file to your CERT.
# Not collected: password hashes, private keys, website configuration files, databases, users' documents.
# Commands from the shell history are included only if they look like an attacker's, with passwords masked.
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin:$PATH
umask 077
DAYS=${1:-30}
case $DAYS in *[!0-9]*|'') DAYS=30;; esac
H=$(hostname 2>/dev/null | tr -cd 'A-Za-z0-9.-'); N=server-check-${H:-server}-$(date +%Y%m%d-%H%M)
W=$(pwd)/$N; mkdir "$W" "$W/files" "$W/logs" || exit 1
R=$W/report.txt
renice -n 19 $$ >/dev/null 2>&1
s() { echo "### $1" >> "$R"; echo "  $1"; }
NL='
'
# File names on a hacked server can be traps. Names never become part of a command, and a link that leads out of its own folder is not followed.
pre() { P="$(stat -c %Z -- "$1")|$(printf %s "$1" | tr '\n|' '??')|" awk '{print ENVIRON["P"] $0}'; }
ok() { [ -f "$1" ] || return 1; top=$(readlink -f -- "$(printf %s "$1" | cut -d/ -f1-3)"); case $(readlink -f -- "$1") in "$top"|"$top"/*) return 0;; esac; return 1; }
mask() { sed -E "s/((pass(word|wd)?|pwd|token|secret|api_?key|authorization)[\"']?[=: ]+)(\"[^\"]*\"|'[^']*'|[^ &;-][^ &;]*)/\1***/Ig; s/( -(p|a) ?)(\"[^\"]*\"|'[^']*'|[^ -][^ ]*)/\1***/g; s/( (-u|--user)[ =]?[^ :]+:)[^ ]+/\1***/g; s#(://[^:/ ]+:)[^@ ]+@#\1***@#g"; }
BAD='/dev/tcp/|base64 +(-d|--decode)|(curl|wget)[^|;]*\|[^|]*(sh|python|perl)|nc(at)? .*-(e|c) |mkfifo|xmrig|minerd|stratum|/dev/shm/|/tmp/[^ ]+|chattr +[+]i|ld\.so\.preload|import +socket|pty\.spawn|authorized_keys|useradd|usermod|history +-c|rm +.*(/var/log|bash_history)|nohup|masscan|frpc|ngrok|chisel|iox '
echo "#CTI-CHECK 1 linux" > "$R"
echo "Collecting from $H, last $DAYS days of logs. This can take a few minutes."
s meta; { echo "host=$H"; echo "os=$(. /etc/os-release 2>/dev/null; echo "$PRETTY_NAME")"; echo "kernel=$(uname -r)"; echo "now=$(date +%s)"; echo "tz=$(date +%z)"; echo "uid=$(id -u)"; echo "days=$DAYS"; } >> "$R"
s users; cat /etc/passwd >> "$R" 2>/dev/null
s emptypw; awk -F: '$2==""{print $1}' /etc/shadow >> "$R" 2>/dev/null
s sudo; grep -hvE '^[[:space:]]*(#|$|Defaults)' /etc/sudoers /etc/sudoers.d/* >> "$R" 2>/dev/null
s admins; grep -E '^(sudo|wheel|admin):' /etc/group >> "$R" 2>/dev/null
s keys; cut -d: -f6 /etc/passwd | sort -u | while read -r d; do for f in "$d/.ssh/authorized_keys" "$d/.ssh/authorized_keys2"; do
  ok "$f" && grep -aE '^[^#]*(ssh-|ecdsa-|sk-)' "$f" | sed -E 's/(ssh-[a-z0-9]+|ecdsa-[^ ]+|sk-[^ ]+) +[^ ]{12,}([^ ]{12})/\1 ...\2/' | pre "$f"; done; done >> "$R" 2>/dev/null
s cron; for f in /etc/crontab /etc/cron.d/* /var/spool/cron/* /var/spool/cron/crontabs/* /etc/cron.hourly/* /etc/cron.daily/*; do ok "$f" || continue
  case $f in */cron.hourly/*|*/cron.daily/*) grep -hE "$BAD" "$f";; *) grep -hvE '^[[:space:]]*(#|$|[A-Z_]+=)' "$f";; esac | mask | pre "$f"; done >> "$R" 2>/dev/null
s units; find /etc/systemd/system /usr/lib/systemd/system /lib/systemd/system -name '*.service' -type f 2>/dev/null | while read -r f; do grep -hE '^ExecStart' "$f" | mask | pre "$f"; done | sort -u >> "$R"
s startup; for f in /etc/rc.local /etc/rc.d/rc.local /etc/profile /etc/profile.d/* /etc/bash.bashrc /etc/bashrc /etc/environment /root/.bashrc /root/.profile /root/.bash_profile /home/*/.bashrc /home/*/.profile /etc/inittab /etc/xinetd.d/*; do
  ok "$f" && grep -hE "$BAD|LD_PRELOAD|PROMPT_COMMAND|alias +(ls|ps|ss|netstat|sudo|ssh|find|top)=.*(;|/tmp|/dev|strace)" "$f" | mask | pre "$f"; done >> "$R" 2>/dev/null
s preload; cat /etc/ld.so.preload >> "$R" 2>/dev/null
s ps; ps -eo pid,ppid,user:32,pcpu,etimes,args 2>/dev/null | mask | cut -c1-600 >> "$R"
s exe; ls -l /proc/[0-9]*/exe 2>/dev/null | sed -nE 's#.*/proc/([0-9]+)/exe -> (.*)#\1|\2#p' | grep -E '\(deleted\)|\|/(tmp|var/tmp|dev/shm|run/user)/|/\.' >> "$R"
s net; (ss -tunap || netstat -tunap) 2>/dev/null >> "$R"
s tmp; find /tmp /var/tmp /dev/shm /run/user -xdev -type f -perm -100 -size +0 ! -path "$W/*" ! -path '*/.git/*' ! -path "*$NL*" -printf '%C@|%s|%u|%p\n' 2>/dev/null | head -500 >> "$R"
s suid; find / -xdev \( -path /proc -o -path /sys -o -path /var/lib/docker -o -path /snap \) -prune -o -type f -perm -4000 ! -path "*$NL*" -printf '%C@|%p\n' 2>/dev/null >> "$R"
s hosts; grep -vE '^[[:space:]]*(#|$)' /etc/hosts >> "$R" 2>/dev/null
s logins; (last -Fwi -n 400 || last -i -n 400) 2>/dev/null >> "$R"
s history; for f in /root/.*history /home/*/.*history; do ok "$f" && grep -ahE "$BAD" "$f" | tail -200 | mask | pre "$f"; done >> "$R" 2>/dev/null
s verify; { if command -v dpkg >/dev/null; then dpkg -V coreutils procps openssh-server iproute2 net-tools login passwd sudo; elif command -v rpm >/dev/null; then rpm -V coreutils procps-ng openssh-server iproute net-tools util-linux passwd sudo; fi; } 2>/dev/null | grep -E '^..5' | grep -v ' c ' >> "$R"
s logfiles; for f in /var/log/auth.log /var/log/secure /var/log/wtmp /var/log/btmp /var/log/syslog /var/log/messages /root/.bash_history; do [ -e "$f" ] || [ -L "$f" ] && echo "$(stat -c '%s|%Z' "$f")|$f|$(readlink "$f")"; done >> "$R" 2>/dev/null

ROOTS=$({ grep -rhoE '^[[:space:]]*(root|DocumentRoot)[[:space:]]+[^;]+' /etc/nginx /etc/apache2 /etc/httpd /usr/local/nginx/conf /www/server/panel/vhost 2>/dev/null | awk '{print $2}' | tr -d '"'; ls -d /var/www /usr/share/nginx/html /srv/www /www/wwwroot /home/*/public_html /home/*/www /opt/*/webapps /usr/local/*/webapps /var/lib/tomcat*/webapps 2>/dev/null; } | grep -E '^/.' | while read -r d; do r=$(readlink -f -- "$d")
  case $d in /home/*) h=$(readlink -f -- "$(printf %s "$d" | cut -d/ -f1-3)"); case $r in "$h"/*) ;; *) continue;; esac;; esac
  case $r in /|/etc|/etc/*|/root|/proc*|/sys*|'') ;; *) echo "$r";; esac; done | sort -u)
s roots; echo "$ROOTS" >> "$R"
s oddnames; { echo "$ROOTS"; echo /tmp; echo /dev/shm; } | while read -r d; do [ -d "$d" ] && find "$d" -xdev -path "*$NL*" -type f -print0 2>/dev/null; done | tr '\n\0|' '?\n?' | head -50 >> "$R"
s web; T=$W/.list; : > "$T"
echo "$ROOTS" | while read -r d; do [ -d "$d" ] && find "$d" -xdev -type f \( -iname '*.php*' -o -iname '*.phtml' -o -iname '*.phar' -o -iname '*.jsp*' -o -iname '*.asp*' -o -iname '*.ashx' -o -iname '*.cgi' -o -name .htaccess -o -name .user.ini \) -size -1024k -size +0 ! -path "*$NL*" -printf '%C@|%T@|%s|%u|%p\n' 2>/dev/null; done | sort -u > "$T"
sort -rn "$T" | head -5000 >> "$R"
# Copies of scripts that are recent or use risky functions. Configuration files stay on the server: they hold passwords.
# Newest first, so that a limit never drops the newest. What stays behind is listed.
LIM=$(( $(date +%s) - DAYS * 86400 ))
CONF='/(wp-)?(config|conf|conn|connect|connection|settings?|database|db|local|env|secrets?|credentials?|parameters)[^/]*\.(php|phtml|inc|asp|aspx|jsp)[^/]*$'
sort -rn "$T" | awk -F'|' -v l="$LIM" '$1+0>l+0' | sed -E 's/^([^|]*[|]){4}//' > "$W/.pick"
sort -rn "$T" | sed -E 's/^([^|]*[|]){4}//' | tr '\n' '\0' | xargs -0 -r grep -lE 'eval|assert|base64_decode|gzinflate|shell_exec|passthru|proc_open|popen|system *\(|exec *\(|ProcessBuilder|defineClass|auto_prepend|x-httpd' 2>/dev/null >> "$W/.pick"
awk '!x[$0]++' "$W/.pick" > "$W/.all"
s notcopied; grep -iE "$CONF" "$W/.all" | head -200 >> "$R"
s truncated; [ "$(grep -viEc "$CONF" "$W/.all")" -gt 4000 ] && echo "more than 4000 scripts" >> "$R"
grep -viE "$CONF" "$W/.all" | head -4000 | while read -r f; do ok "$f" && cp -P -p --parents -- "$f" "$W/files/" 2>/dev/null; done
rm -f "$W/.all"
rm -f "$T" "$W/.pick"

echo "  logs"
for f in /var/log/auth.log* /var/log/secure* /var/log/nginx/*access* /var/log/apache2/*access* /var/log/httpd/*access* /www/wwwlogs/*.log* /usr/local/nginx/logs/*access* /opt/*/logs/*access* /var/log/tomcat*/*access* /home/*/logs/*access* /home/*/access-logs/*; do
  case $f in *"$NL"*) continue;; esac
  ok "$f" && [ -n "$(find -L "$f" -mtime -"$DAYS")" ] || continue
  mkdir -p "$W/logs$(dirname "$f")"; case $f in *.gz) cp -p "$f" "$W/logs$f";; *) tail -c 300000000 "$f" > "$W/logs$f"; touch -r "$f" "$W/logs$f";; esac; done
if [ -z "$(ls "$W"/logs/var/log/auth.log* "$W"/logs/var/log/secure* 2>/dev/null)" ] && command -v journalctl >/dev/null; then mkdir -p "$W/logs"; journalctl -t sshd -t sshd-session -t useradd --since "$DAYS days ago" -o short-iso --no-pager > "$W/logs/journal-auth.log" 2>/dev/null; fi
# report.txt goes first, so that the reader knows the server's clock before it reads the logs.
tar -czf "$W.tar.gz" -C "$W" report.txt files logs && rm -rf "$W"
[ "$(id -u)" = 0 ] || echo "Warning: not run as root, so much is missing. Run it again with sudo."
echo; echo "Done: $W.tar.gz"; echo "SHA-256: $(sha256sum "$W.tar.gz" | cut -d' ' -f1)"
echo "Send this file protected. Do not delete anything on the server until your CERT answers."
