# Immunity Core's probe: what is installed on this server. It only reads and changes nothing.
# Environment variables of containers are printed only for names that end in VERSION.
# Containers are listed with docker, or with `sudo -n docker`, which never asks for a password.
# Each section starts with a `##<name>` line; `##end` marks a complete read.
# `##results` has one `<name>\t<status>` line per command: its exit status, or `absent` without the tool.
S=""; res() { S="$S$1\t$2\n"; }
echo "##taken_at"; date -u +%s
# os-release is shell syntax, but it is read as text and never run. One `<field>\t<value>` line
# per field the file gives: its last assignment, unquoted as the shell would unquote it.
F=/etc/os-release; [ -r "$F" ] || F=/usr/lib/os-release
osr() { [ -r "$F" ] && awk -v keys="$*" '
function unq(s,  q, o, i, c) {
  q = substr(s, 1, 1)
  if (length(s) < 2 || (q != "\"" && q != "\047") || substr(s, length(s)) != q) return s
  s = substr(s, 2, length(s) - 2)
  if (q == "\047") return s
  o = ""
  for (i = 1; i <= length(s); i++) {
    c = substr(s, i, 1)
    if (c == "\\" && i < length(s) && index("$`\"\\", substr(s, i + 1, 1))) { i++; c = substr(s, i, 1) }
    o = o c
  }
  return o
}
BEGIN { n = split(keys, k, " ") }
{ for (i = 1; i <= n; i++) if (index($0, k[i] "=") == 1) val[k[i]] = substr($0, length(k[i]) + 2) }
END { for (i = 1; i <= n; i++) if (k[i] in val) print k[i] "\t" unq(val[k[i]]) }' "$F"; }
echo "##os"; V=$(osr PRETTY_NAME); s=$?; [ -n "$V" ] && printf '%s\n' "$V" | cut -f2-
echo "##os_release"; osr ID VERSION_ID VERSION_CODENAME
r=$?; [ "$s" = 0 ] || r=$s; [ -r "$F" ] || r=absent; res os_release "$r"
echo "##kernel"; uname -r; res uname_r "$?"
# The package that owns the running kernel's image, or else its modules folder, as dpkg
# names it. Nothing when no package owns them.
echo "##kernel_package"; R=$(uname -r); r=absent
command -v dpkg-query >/dev/null 2>&1 && { { dpkg-query -S "/boot/vmlinuz-$R" || dpkg-query -S "/lib/modules/$R" || dpkg-query -S "/usr/lib/modules/$R"; } 2>/dev/null; r=$?; }
res kernel_package "$r"
# Which of the package managers the program knows of are here, so one it cannot read is named.
echo "##package_managers"; for m in dpkg rpm apk pacman; do command -v "$m" >/dev/null 2>&1 && echo "$m"; done
# The server's own names, one per line, and addresses, one `<interface>\t<address>` per
# line, with `ip` or else `ifconfig`. They tie this file to the machine this Mac knows.
echo "##names"; uname -n; res uname_n "$?"
r=absent; command -v hostname >/dev/null 2>&1 && { hostname -f 2>/dev/null; r=$?; }
res hostname_f "$r"
# A command's output is kept first and formatted after: a pipeline would hide its status.
echo "##addresses"; A=""; r=absent
command -v ip >/dev/null 2>&1 && { V=$(ip -o addr show 2>/dev/null); r=$?; A=$(printf '%s\n' "$V" | awk 'NF{print $2"\t"$4}'); }
if [ -z "$A" ] && command -v ifconfig >/dev/null 2>&1; then
  V=$(ifconfig -a 2>/dev/null); s=$?
  A=$(printf '%s\n' "$V" | awk '/^[^ \t]/{i=$1; sub(/:$/,"",i)} $1=="inet"||$1=="inet6"{a=$2; if(a=="addr:")a=$3; sub(/^addr:/,"",a); print i"\t"a}')
  # With no rows from either, a failure of `ip` is not covered by an `ifconfig` that succeeds.
  if [ -n "$A" ] || [ "$r" = absent ] || [ "$r" = 0 ]; then r=$s; fi
fi
[ -n "$A" ] && printf '%s\n' "$A"
res addresses "$r"
echo "##reboot_required"; [ -f /var/run/reboot-required ] && echo yes || echo no
# Every package dpkg lists, removed ones included: status, name, version, and the source
# package and version it was built from. Kept first, so a listing cut in the middle of a row
# still ends its line before the next section.
echo "##dpkg_with_source"; r=absent; command -v dpkg-query >/dev/null 2>&1 && { V=$(dpkg-query -W -f='${db:Status-Abbrev}\t${Package}\t${Version}\t${source:Package}\t${source:Version}\n' 2>/dev/null); r=$?; [ -n "$V" ] && printf '%s\n' "$V"; }
res dpkg "$r"
echo "##snap"; r=absent
command -v snap >/dev/null 2>&1 && { V=$(snap list 2>/dev/null); r=$?; printf '%s\n' "$V" | awk 'NR>1{print $1"\t"$2}'; }
res snap "$r"
# One listing gives the access and the rows. Rows prove access, also when the listing then fails.
list() { $D ps --format '{{.ID}}\t{{.Image}}\t{{.Names}}\t{{.Status}}' 2>/dev/null; }
D="docker"; L=$(list); r=$?
if [ "$r" != 0 ] && [ -z "$L" ]; then
  D="sudo -n docker"; L=$(list); s=$?
  if [ "$s" = 0 ] || [ -n "$L" ]; then r=$s; else D=""; fi
fi
# A listing that works shows docker is there, also when only sudo's path has it.
N="no access"; [ -n "$D" ] || command -v docker >/dev/null 2>&1 || { r=absent; N="docker not installed"; }
res docker_ps "$r"
echo "##docker_access"; echo "${D:-$N}"
if [ -n "$D" ]; then
  echo "##docker_ps"; [ -n "$L" ] && printf '%s\n' "$L" | cut -f2-
  echo "##docker_images"; $D images --format '{{.Repository}}:{{.Tag}}' | sort -u
  echo "##container_versions"; r=0
  for c in $(printf '%s\n' "$L" | cut -f1); do
    n=$($D inspect --format '{{.Name}}' "$c"); s=$?; [ "$r" != 0 ] || r=$s
    V=$($D inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$c"); s=$?; [ "$r" != 0 ] || r=$s
    printf '%s\n' "$V" | grep -E '^[A-Z0-9_]*VERSION=' | sed "s|^|$n\t|"
  done
  res docker_inspect "$r"
fi
echo "##results"; printf '%b' "$S"
echo "##end"
