#!/usr/bin/env bash
# Sets up KaraChat on this computer, or manages it: a small terminal interface in plain bash.
#   hosting/home/setup.sh            set up; on a server that's already set up, a menu
#   hosting/home/setup.sh update     rebuild and restart after downloading a newer version
#   hosting/home/setup.sh invite     print a new admin invite link
#   hosting/home/setup.sh restore    set up from a backup file saved on the Admin page
#   hosting/home/setup.sh email      change the email settings
# It offers to install Docker and curl if they are missing. It needs bash (on Alpine: apk add bash).
# Without questions (hosting/aws/karachat.yaml uses this): KC_UNATTENDED=1 with KC_DOMAIN, KC_SMTP_HOST, KC_SMTP_PORT,
# KC_SMTP_USER, KC_SMTP_PASS and KC_MAIL_FROM set. NO_COLOR=1 gives plain text.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
SELF="$PWD/$(basename "${BASH_SOURCE[0]}")"
AUTO=${KC_UNATTENDED:-}
LOG=$(mktemp "${TMPDIR:-/tmp}/karachat-setup.XXXXXX")

# ---- the interface ----
FANCY=1
{ [ -t 1 ] && [ -z "$AUTO" ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ]; } || FANCY=""
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in *[Uu][Tt][Ff]*8*) UTF=1 ;; *) UTF="" ;; esac
B="" D="" R="" PINK="" GREEN="" CYAN="" RED=""
if [ -n "$FANCY" ]; then
  B=$'\e[1m' D=$'\e[2m' R=$'\e[0m' PINK=$'\e[95m' GREEN=$'\e[92m' CYAN=$'\e[96m' RED=$'\e[91m'
fi
if [ -n "$UTF" ]; then OK="✓" NO="✗" DOT="●" RING="○" ARROW="❯" FULL="█" EMPTY="░" LINE="─" SPIN=(⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏)
else OK="+" NO="x" DOT="*" RING="o" ARROW=">" FULL="#" EMPTY="." LINE="-" SPIN=('|' / - "\\"); fi
STEPS=(Check Domain Build Email Start)
STEP=-1 # which of STEPS is on; -1 hides them

restore() { [ -z "$FANCY" ] || printf '\e[?25h%s' "$R"; stty echo 2>/dev/null </dev/tty || true; }
BG=""
trap 'restore; [ -z "$BG" ] || kill "$BG" 2>/dev/null || true' EXIT
trap 'echo; exit 130' INT TERM

say() { printf '  %s\n' "$*"; }
good() { printf '  %s%s%s %s\n' "$GREEN" "$OK" "$R" "$*"; }
die() { restore; printf '\n  %s%s %s%s\n' "$RED$B" "$NO" "$1" "$R" >&2; shift; [ $# -eq 0 ] || printf '\n  %s\n' "$@" >&2; echo >&2; exit 1; }
rule() { local i s=""; for ((i = 0; i < 58; i++)); do s+="$LINE"; done; printf '  %s%s%s\n' "$D" "$s" "$R"; }

# The top of every screen: the name and where we are.
screen() { # <title>
  [ -z "$FANCY" ] || printf '\e[H\e[2J'
  printf '\n  %sKara%s%sChat%s  %sprivate chat on your own server%s\n\n' "$B$GREEN" "$R" "$B$PINK" "$R" "$D" "$R"
  if [ "$STEP" -ge 0 ]; then
    local i; printf '  '
    for i in "${!STEPS[@]}"; do
      if [ "$i" -lt "$STEP" ]; then printf '%s%s %s%s   ' "$GREEN" "$OK" "${STEPS[i]}" "$R"
      elif [ "$i" -eq "$STEP" ]; then printf '%s%s %s%s   ' "$B$PINK" "$DOT" "${STEPS[i]}" "$R"
      else printf '%s%s %s%s   ' "$D" "$RING" "${STEPS[i]}" "$R"; fi
    done
    echo
  fi
  rule
  printf '\n  %s%s%s\n\n' "$B" "$1" "$R"
}

# Arrow keys (or a number) and Enter. The choice's index ends up in PICK.
menu() { # <option>...
  local n=$# i key rest; PICK=0
  if [ -z "$FANCY" ]; then
    i=1; for key in "$@"; do say "$i) $key"; i=$((i + 1)); done
    while :; do
      read -r -p "  Choose 1-$n [1]: " key </dev/tty || exit 1
      key=${key:-1}
      if [[ "$key" =~ ^[0-9]+$ ]] && [ "$key" -ge 1 ] && [ "$key" -le "$n" ]; then PICK=$((key - 1)); return; fi
    done
  fi
  printf '\e[?25l'
  while :; do
    i=0
    for key in "$@"; do
      if [ "$i" -eq "$PICK" ]; then printf '\e[2K  %s%s %s%s\n' "$B$CYAN" "$ARROW" "$key" "$R"; else printf '\e[2K    %s\n' "$key"; fi
      i=$((i + 1))
    done
    printf '\e[2K\n\e[2K  %sUp and down to move, Enter to choose%s' "$D" "$R"
    IFS= read -rsn1 key </dev/tty || exit 1
    case "$key" in
      $'\e') rest=""; IFS= read -rsn2 -t 0.1 rest </dev/tty || true
        case "$rest" in '[A' | OA) PICK=$(((PICK + n - 1) % n)) ;; '[B' | OB) PICK=$(((PICK + 1) % n)) ;; esac ;;
      k) PICK=$(((PICK + n - 1) % n)) ;;
      j) PICK=$(((PICK + 1) % n)) ;;
      [1-9]) [ "$key" -gt "$n" ] || PICK=$((key - 1)) ;;
      '') printf '\r\e[2K\e[?25h\n'; return ;;
    esac
    printf '\r\e[%dA' "$((n + 1))"
  done
}

# One line of text, checked before it is taken. The answer ends up in ANSWER.
field() { # <label> <default> <check function> <what to say when it's wrong> [secret]
  local label=$1 def=$2 check=$3 wrong=$4 secret=${5:-} v
  while :; do
    printf '  %s%s%s%s\n' "$B" "$label" "$R" "${def:+ $D(Enter for $def)$R}"
    if [ -n "$secret" ]; then
      printf '  %s%s%s ' "$CYAN" "$ARROW" "$R"; IFS= read -rs v </dev/tty || exit 1; printf '%s(hidden)%s\n' "$D" "$R"
    else IFS= read -re -p "  $ARROW " v </dev/tty || exit 1; fi
    [ -n "$secret" ] || { v=${v#"${v%%[![:space:]]*}"}; v=${v%"${v##*[![:space:]]}"}; }
    v=${v:-$def}
    if "$check" "$v"; then ANSWER=$v; echo; return; fi
    printf '  %s%s %s%s\n\n' "$RED" "$NO" "$wrong" "$R"
  done
}
filled() { [ -n "$1" ]; }
is_port() { [[ "$1" =~ ^[0-9]{1,5}$ ]] && [ "$((10#$1))" -ge 1 ] && [ "$((10#$1))" -le 65535 ]; }
is_mail() { [[ "$1" =~ ^[^[:space:]@]+@[^[:space:]@]+\.[^[:space:]@]+$ ]]; }

# How far a `docker build --progress plain` log is, 0 to 99: finished steps out of the steps seen in every stage.
build_percent() {
  awk '
    match($0, /^#[0-9]+ \[([a-z0-9-]+ )?(stage-)?[a-z0-9-]* ?[0-9]+\/[0-9]+\]/) {
      id = $1; s = substr($0, RSTART, RLENGTH); sub(/^#[0-9]+ \[/, "", s); sub(/\]$/, "", s)
      k = split(s, w, " "); split(w[k], f, "/"); stage = (k > 1 ? w[1] " " w[k-1] : "-")
      total[stage] = f[2]; step[id] = 1
    }
    /^#[0-9]+ (DONE|CACHED)/ { if (step[$1] == 1) { step[$1] = 2; done++ } }
    END { for (s in total) all += total[s]; p = all ? int(done * 100 / all) : 0; print (p > 99 ? 99 : p) }' "$LOG" 2>/dev/null || echo 0
}
bar() { # <percent>
  local w=28 i s="" f; f=$(($1 * w / 100))
  for ((i = 0; i < w; i++)); do if [ "$i" -lt "$f" ]; then s+="$FULL"; else s+="$EMPTY"; fi; done
  printf '%s%s%s %3d%%' "$PINK" "$s" "$R" "$1"
}

# Runs a command with a spinner, or a progress bar for builds; its output goes to the log. Returns its status.
work() { # <label> <percent function or -> <command>...
  local label=$1 pct=$2 t0=$SECONDS i=0 p=0 q s rc=0; shift 2
  : >"$LOG"
  if [ -z "$FANCY" ]; then say "$label ..."; "$@" >"$LOG" 2>&1 </dev/null || rc=$?
  else
    printf '\e[?25l'
    "$@" >"$LOG" 2>&1 </dev/null & BG=$!
    while kill -0 "$BG" 2>/dev/null; do
      s=$((SECONDS - t0))
      printf '\r\e[2K  %s%s%s %s  ' "$PINK" "${SPIN[i % ${#SPIN[@]}]}" "$R" "$label"
      if [ "$pct" != - ]; then
        if [ $((i % 10)) -eq 0 ]; then q=$("$pct"); [ "$q" -le "$p" ] || p=$q; fi # never backwards
        bar "$p"
      fi
      printf '  %s%d:%02d%s' "$D" $((s / 60)) $((s % 60)) "$R"
      i=$((i + 1)); sleep 0.1
    done
    wait "$BG" || rc=$?; BG=""
    printf '\r\e[2K\e[?25h'
  fi
  if [ "$rc" = 0 ]; then good "$label"; else printf '  %s%s %s%s\n' "$RED" "$NO" "$label" "$R"; fi
  return "$rc"
}
must() { # work, or stop and show the end of its log
  work "$@" && return
  printf '\n%s' "$D"; tail -n 12 "$LOG" | cut -c1-160 | sed 's/^/    /'; printf '%s' "$R"
  cp "$LOG" setup.log 2>/dev/null || true
  die "That didn't work." "The full log is in hosting/home/setup.log." "Fix the problem above, then run this again."
}

# ---- what it does ----
by_hand() { die "$1 Install Docker with Compose (https://docs.docker.com/engine/install/) and curl, then run this again."; }

root() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo env DEBIAN_FRONTEND=noninteractive "$@"; fi; }

# Installs curl and Docker with Compose. Debian, Ubuntu, Fedora and Red Hat families use Docker's own signed packages;
# Arch, Alpine and openSUSE use the ones in the distribution.
install_needed() {
  local ID="" ID_LIKE="" VERSION_CODENAME="" UBUNTU_CODENAME="" DEBIAN_CODENAME="" pm="" p base codename url
  [ -r /etc/os-release ] && . /etc/os-release
  for p in apt-get dnf yum pacman zypper apk; do if command -v "$p" >/dev/null; then pm=$p; break; fi; done
  [ -n "$pm" ] || by_hand "Missing: $1. This script doesn't know how to install programs on this Linux."
  if [ "$(id -u)" != 0 ] && ! command -v sudo >/dev/null; then
    die "Missing: $1. To let this script install it, log in as root (su -) and run it again."
  fi
  if ! command -v curl >/dev/null; then
    case "$pm" in
      apt-get) root apt-get update; root apt-get install -y ca-certificates curl ;;
      dnf | yum) root "$pm" install -y curl ;;
      pacman) root pacman -Syu --noconfirm --needed curl ;;
      zypper) root zypper --non-interactive install curl ;;
      apk) root apk add curl ;;
    esac
  fi
  command -v docker >/dev/null && return

  case "$pm" in
    apt-get)
      case " $ID $ID_LIKE " in
        *" raspbian "*) base=raspbian codename=$VERSION_CODENAME ;;
        *" ubuntu "*) base=ubuntu codename=${UBUNTU_CODENAME:-$VERSION_CODENAME} ;;
        *) base=debian codename=${DEBIAN_CODENAME:-$VERSION_CODENAME} ;;
      esac
      url=https://download.docker.com/linux/$base
      if [ -n "$codename" ] && curl -fsSL -o /dev/null "$url/dists/$codename/Release"; then
        root install -m 0755 -d /etc/apt/keyrings
        root curl -fsSL "$url/gpg" -o /etc/apt/keyrings/docker.asc
        root chmod a+r /etc/apt/keyrings/docker.asc
        echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] $url $codename stable" \
          | root tee /etc/apt/sources.list.d/docker.list >/dev/null
        root apt-get update
        root apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
      else
        by_hand "Docker has no packages for this version of Linux (${codename:-unknown})."
      fi ;;
    dnf | yum)
      case "$ID" in
        fedora | rhel) base=$ID ;;
        amzn) by_hand "Docker has no packages for Amazon Linux." ;;
        *) case " $ID_LIKE " in *" rhel "* | *" centos "*) base=centos ;; *" fedora "*) base=fedora ;; *) base=centos ;; esac ;;
      esac
      root curl -fsSL "https://download.docker.com/linux/$base/docker-ce.repo" -o /etc/yum.repos.d/docker-ce.repo
      root "$pm" install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin ;;
    pacman) root pacman -Syu --noconfirm --needed docker docker-buildx docker-compose ;;
    zypper) root zypper --non-interactive install docker docker-buildx docker-compose ;;
    apk) root apk add docker docker-cli-buildx docker-cli-compose ;;
  esac

  # Start Docker now and after every restart.
  if [ -d /run/systemd/system ]; then root systemctl enable --now docker
  elif command -v rc-update >/dev/null; then root rc-update add docker default; root rc-service docker start
  fi
  for _ in $(seq 1 15); do if root docker info >/dev/null 2>&1; then break; fi; sleep 1; done
}

domain_ok() { [[ ${#1} -le 253 && "$1" =~ ^([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$ ]]; }
json() { # one JSON string from stdin; the value never appears in a process list
  local s; IFS= read -r s || true
  s=${s//\\/\\\\}; s=${s//\"/\\\"}; s=${s//$'\t'/\\t}; printf '"%s"' "$s"
}

# Everything this computer needs, before any question about KaraChat itself.
check_tools() {
  local missing=""
  command -v curl >/dev/null || missing="curl"
  command -v docker >/dev/null || missing="${missing:+$missing and }Docker"
  if [ -n "$missing" ]; then
    if [ -z "$AUTO" ]; then
      say "This computer still needs $missing."
      echo; menu "Install $missing for me" "Stop here"
      [ "$PICK" = 0 ] || die "Stopped. Nothing was changed."
    fi
    if [ "$(id -u)" != 0 ]; then
      command -v sudo >/dev/null || die "Missing: $missing." "To let this script install it, log in as root (su -) and run it again."
      say "Your password is needed to install programs:"; sudo -v </dev/tty || die "Couldn't become administrator."
    fi
    export DEBIAN_FRONTEND=noninteractive
    must "Installing $missing" - install_needed "$missing"
    hash -r
  fi
  docker compose version >/dev/null 2>&1 || die "Docker Compose is missing." "It comes with current Docker versions: update Docker and run this again."
  if ! docker info >/dev/null 2>&1; then
    # Usually this user just isn't allowed to use Docker, so carry on as root.
    if [ "$(id -u)" != 0 ] && command -v sudo >/dev/null; then
      say "Docker needs administrator rights here."; rm -f "$LOG"; exec sudo --preserve-env=LANG,LC_ALL,LC_CTYPE,TERM,NO_COLOR bash "$SELF" "$@"
    fi
    die "Docker isn't running." "Start it and run this again."
  fi
}

mail_try() { printf '%s' "$MAIL_JSON" | docker compose run --rm -T --no-deps app node server.mjs configure && docker compose run --rm -T --no-deps app node server.mjs test-mail "$MAIL_FROM" </dev/null; }
mail_json() { # <host> <port> <user> <password> <from>
  MAIL_FROM=$5
  MAIL_JSON=$(printf '{"smtpHost":%s,"smtpPort":%d,"smtpUser":%s,"smtpPass":%s,"mailFrom":%s}' "$(json <<<"$1")" "$((10#$2))" "$(json <<<"$3")" "$(json <<<"$4")" "$(json <<<"$5")")
}
email_settings() {
  local host port user pass
  if [ -n "$AUTO" ]; then
    mail_json "$KC_SMTP_HOST" "$KC_SMTP_PORT" "$KC_SMTP_USER" "$KC_SMTP_PASS" "$KC_MAIL_FROM"
    must "Sending a test email" - mail_try; return
  fi
  while :; do
    screen "Email"
    say "KaraChat emails a 6-digit code when someone signs up or recovers"
    say "an account, so it needs a mailbox to send from."
    echo; menu "Gmail" "Another mailbox"
    if [ "$PICK" = 0 ]; then
      host=smtp.gmail.com port=587
      say "Gmail needs an app password, not your normal one. Create it at:"
      say "${CYAN}https://myaccount.google.com/apppasswords${R}"; echo
      field "Your Gmail address" "" is_mail "That isn't an email address."; user=$ANSWER MAIL_FROM=$ANSWER
      field "App password" "" filled "The password can't be empty." secret; pass=${ANSWER// /}
    else
      field "Mail server (for example smtp.example.org)" "" filled "The server can't be empty."; host=$ANSWER
      field "Port" 587 is_port "The port is a number from 1 to 65535."; port=$ANSWER
      field "Username (usually the full address)" "" filled "The username can't be empty."; user=$ANSWER
      if is_mail "$user"; then MAIL_FROM=$user; else MAIL_FROM=""; fi
      field "Send from address" "$MAIL_FROM" is_mail "That isn't an email address."; MAIL_FROM=$ANSWER
      field "Password" "" filled "The password can't be empty." secret; pass=$ANSWER
    fi
    mail_json "$host" "$port" "$user" "$pass" "$MAIL_FROM"
    if work "Sending a test email to $MAIL_FROM" - mail_try; then return; fi
    echo; say "The mail server said no. Check the address and password."; echo
    menu "Try again" "Stop here"
    [ "$PICK" = 0 ] || die "Stopped before email was set up." "Run this again to continue."
  done
}

ask_domain() {
  screen "Your domain"
  say "Your friends will open KaraChat at this address. Before you go on:"
  echo
  say "${B}1.${R} The domain must point to this network's public address."
  say "   A free one from ${CYAN}https://www.duckdns.org${R} works. A bare IP doesn't."
  say "${B}2.${R} Your router must send these ports to this computer:"
  say "   ${B}TCP 80 and 443${R}               the app"
  say "   ${B}TCP+UDP 3478, UDP 49160-49199${R}   calls on mobile data"
  echo
  while :; do
    field "Domain (for example chat.example.org)" "" domain_typed "That isn't a domain name."
    KC_DOMAIN=$(clean_domain "$ANSWER")
    say "${B}$KC_DOMAIN${R} can't be changed later: everyone's login belongs to it."; echo
    menu "Use $KC_DOMAIN" "Type it again" "Stop here"
    case "$PICK" in 0) return ;; 2) die "Stopped. Nothing was changed." ;; esac
  done
}
clean_domain() { local d; d=$(tr 'A-Z' 'a-z' <<<"$1"); d=${d#https://}; printf '%s' "${d%%/*}"; }
domain_typed() { domain_ok "$(clean_domain "$1")"; }

save_env() {
  KC_TURN_SECRET=${KC_TURN_SECRET:-$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')}
  export KC_DOMAIN KC_TURN_SECRET
  [ "${1:-}" = keep ] || (umask 077; printf 'KC_DOMAIN=%s\nKC_TURN_SECRET=%s\n' "$KC_DOMAIN" "$KC_TURN_SECRET" >.env)
}
load_env() {
  KC_DOMAIN=$(sed -n 's/^KC_DOMAIN=//p' .env); KC_TURN_SECRET=$(sed -n 's/^KC_TURN_SECRET=//p' .env)
  domain_ok "$KC_DOMAIN" || die "hosting/home/.env doesn't hold a valid domain."
}

# --pull and pull: an update also brings the current web server, Node and call relay, with their security fixes.
build() {
  must "Building KaraChat" build_percent docker compose --progress plain build --pull
  must "Downloading the web server" - docker compose pull caddy
}

# Caddy only gets a certificate if the internet reached this computer at this domain, so a valid one proves the setup.
reachable() {
  local _
  for _ in $(seq 1 "${KC_TRIES:-36}"); do
    if curl -fsS -m 5 --resolve "$KC_DOMAIN:443:127.0.0.1" -X POST "https://$KC_DOMAIN/api/hello" >/dev/null 2>&1; then return 0; fi
    sleep 5
  done
  return 1
}
start_all() {
  must "Starting" - docker compose up -d --remove-orphans
  work "Getting the HTTPS certificate" - reachable || die "KaraChat is running, but the internet can't reach it at $KC_DOMAIN yet." \
    "Check that:" \
    "- the domain points to your public address (https://ifconfig.me shows it)" \
    "- your router sends ports 80 and 443 to this computer" \
    "- this computer's firewall allows both" \
    "- your provider gives you a public address. It doesn't if your router's own" \
    "  internet address starts with 10., 192.168., 172.16 to 172.31 or" \
    "  100.64 to 100.127: then ask your provider for one" \
    "Then run this again. For details: cd hosting/home && docker compose logs caddy"
}

show_invite() {
  local link
  link=$(docker compose exec -T app node server.mjs invite)
  rm -f .no-admin-link-yet
  if [ -n "$AUTO" ]; then printf '%s\n' "$link"; return; fi
  echo; printf '  %sYour admin link%s\n\n  %s%s%s\n\n' "$B" "$R" "$B$CYAN" "$link" "$R"
  say "Open it yourself, now, on your phone or any computer. Whoever signs up"
  say "with it becomes the admin. It works once, for 24 hours."; echo
}

# Sets up a new server from a backup: the domain, email settings and accounts all come out of the file.
is_file() { [[ "$1" = /* ]] && [ -f "$1" ] && [ -r "$1" ]; }
restore_try() { { printf '%s\n' "$CODE"; cat "$FILE"; } | docker compose run --rm -T --no-deps app node server.mjs restore; }
restore_backup() {
  [ ! -f .env ] || die "KaraChat is already set up here." "A backup can only be restored on a server without KaraChat data."
  STEPS=(Check Backup Build Start); STEP=0
  screen "Checking this computer"
  check_tools restore; good "Docker is ready"
  STEP=1; screen "Your backup"
  say "Copy the .kcbackup file to this computer first."; echo
  field "Where is it? (full path, for example /home/me/karachat.kcbackup)" "" is_file "There's no file there. Type the full path, starting with /."; FILE=$ANSWER
  KC_DOMAIN=restore.invalid; save_env keep # only so Docker can build; the real one is in the backup
  STEP=2; screen "Building"
  say "The first time often takes 10 to 30 minutes. You can leave it running."; echo
  build
  while :; do
    screen "Your backup"
    field "Backup code" "" filled "The code can't be empty."; CODE=$ANSWER
    if work "Restoring the backup" - restore_try; then break; fi
    if grep -q has_data "$LOG"; then die "This server already has KaraChat data." "To replace it, remove it first: the README says how, under Remove KaraChat."; fi
    echo; say "That didn't open. Check the code and that the whole file was copied."; echo
    menu "Try again" "Stop here"; [ "$PICK" = 0 ] || die "Stopped. Nothing was restored."
  done
  KC_DOMAIN=$(sed -n 's/^domain=//p' "$LOG" | tr -d '\r'); domain_ok "$KC_DOMAIN" || die "The backup doesn't hold a valid domain."
  save_env
  STEP=3; screen "Starting"
  say "Point ${B}$KC_DOMAIN${R} at this server, if you haven't yet."; echo
  start_all
  STEP=4; screen "KaraChat is back at https://$KC_DOMAIN"
  say "Everyone can open the app as before. Accounts you disabled and devices"
  say "you removed after this backup was saved are active again: check the"
  say "Admin page."; echo
}

first_setup() {
  STEP=0
  if [ -z "$AUTO" ]; then
    screen "Welcome"
    say "This sets up your own KaraChat in five steps. You need a domain"
    say "and a mailbox to send sign-up codes from. It asks before it"
    say "installs anything."; echo
    menu "Start" "Restore from a backup" "Stop here"
    case "$PICK" in 1) restore_backup; return ;; 2) die "Stopped. Nothing was changed." ;; esac
  fi
  screen "Checking this computer"
  check_tools "$@"; good "Docker is ready"
  STEP=1
  if [ -n "$AUTO" ]; then KC_DOMAIN=$(clean_domain "${KC_DOMAIN:?}"); domain_ok "$KC_DOMAIN" || die "KC_DOMAIN isn't a domain name."; else ask_domain; fi
  save_env keep
  STEP=2; screen "Building"
  say "The first time often takes 10 to 30 minutes. You can leave it running."; echo
  build
  STEP=3; email_settings
  save_env
  touch .no-admin-link-yet # so a run that stops before the link still prints it next time
  STEP=4; screen "Starting"
  start_all
  STEP=5; screen "KaraChat is live at https://$KC_DOMAIN"
  show_invite
}
update() {
  check_tools update; load_env; save_env
  screen "Updating https://$KC_DOMAIN"
  build; start_all
  if [ -f .no-admin-link-yet ]; then show_invite; else echo; good "KaraChat is up to date"; echo; fi
}
manage() {
  check_tools; load_env; save_env
  while :; do
    screen "https://$KC_DOMAIN"
    if [ -f .no-admin-link-yet ]; then say "The last setup didn't finish."; echo; menu "Finish the setup" "Email settings" "Quit"; [ "$PICK" = 0 ] || PICK=$((PICK + 1))
    else menu "Update KaraChat" "New admin link" "Email settings" "Is it running?" "Quit"; [ "$PICK" != 4 ] || PICK=9; fi
    if [ "$PICK" = 3 ] && [ -f .no-admin-link-yet ]; then PICK=9; fi
    case "$PICK" in
      0) update; return ;;
      1) show_invite; return ;;
      2) email_settings ;;
      3) screen "Is it running?"; docker compose ps --format 'table {{.Service}}\t{{.Status}}' | sed 's/^/  /'
        if KC_TRIES=1 reachable; then good "Working at https://$KC_DOMAIN"; else printf '  %s%s Not reachable at https://%s%s\n' "$RED" "$NO" "$KC_DOMAIN" "$R"; fi ;;
      9) return ;;
    esac
    echo; menu "Back to the menu" "Quit"; [ "$PICK" = 0 ] || return
  done
}

case "${1:-}" in
  invite) check_tools "$@"; load_env; save_env; show_invite ;;
  email) check_tools "$@"; load_env; save_env; email_settings ;;
  restore) restore_backup ;;
  update) [ -f .env ] || die "KaraChat isn't set up here yet." "Run hosting/home/setup.sh first."; update ;;
  "") if [ ! -f .env ]; then first_setup "$@"; elif [ -n "$AUTO" ]; then update; else manage; fi ;;
  *) die "Usage: setup.sh [update|restore|invite|email]" ;;
esac
rm -f "$LOG"
