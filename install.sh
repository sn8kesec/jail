#!/bin/sh
# Jail's bootstrap: from a fresh Mac or Linux box to `jail claude -i`, before Python exists. See usage below.
#
# Everything runs inside main(), called on the very last line, so a download cut short runs nothing at all.
set -eu

TOOL_PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin
PRIVILEGED_PATH=/usr/sbin:/usr/bin:/sbin:/bin
PODMAN_PATH=/opt/podman/bin
PYTHON_CANDIDATES='/opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3 /usr/local/bin/python3.12 /usr/local/bin/python3 /usr/bin/python3 /usr/bin/python3.15 /usr/bin/python3.14 /usr/bin/python3.13 /usr/bin/python3.12'
ROOT_PYTHON_CANDIDATES='/usr/bin/python3 /usr/bin/python3.15 /usr/bin/python3.14 /usr/bin/python3.13 /usr/bin/python3.12'

usage() {
  cat <<'EOF'
install.sh: install Jail and what it needs.

  git clone https://github.com/sn8kesec/jail.git ~/jail && ~/jail/install.sh
  curl -fsSL https://raw.githubusercontent.com/sn8kesec/jail/main/install.sh | sh    (public repository)

It checks what's missing (Homebrew on macOS, Python 3.12+, git, Podman and its rootless setup), shows each
step and asks before running it, clones Jail if it isn't run from a checkout, then runs `jail setup` and
`jail doctor`. Questions are read from the terminal (/dev/tty), so they work when the script is piped in.
With no terminal it only lists the steps and exits 1, unless --yes is given.

Supported: Ubuntu 24.04 (the tested path); macOS (secondary), Debian 12 and Fedora 41; WSL2 is best effort.

Options:
  --yes             run steps without asking; AppArmor changes still need their own flag
  --lift-apparmor-userns
                    Ubuntu: also lift the restriction on unprivileged user namespaces, for the whole machine,
                    permanently (Codex's sandbox in Jail needs it); without this flag it's left alone
  --undo-apparmor-userns
                    Undo the AppArmor change made by this installer, then exit
  --dry-run         only list the steps (nothing is installed, downloaded or run)
  --dir DIR         checkout path (default: this checkout, ~/jail, or ~/jail-COMMIT for an archive)
  --repo URL        what to clone (default: https://github.com/sn8kesec/jail.git)
  --prereqs-only    stop after the prerequisites and the clone (no jail setup)
EOF
}

say() { printf '%s\n' "jail install: $*" >&2; }

privileged_tool() {
  resolved="$(PATH=$PRIVILEGED_PATH command -v "$1")" || {
    say "system command $1 is missing from $PRIVILEGED_PATH"; return 1;
  }
  case "$resolved" in
    /*) printf '%s\n' "$resolved" ;;
    *) say "system command $1 did not resolve to an absolute path"; return 1 ;;
  esac
}

system_inputs() {
  SYSTEM="$(uname -s)"
  MACHINE="$(uname -m)"
  OS_RELEASE=/etc/os-release
  SUBIDS=/etc
  USERNS=/proc/sys/kernel/apparmor_restrict_unprivileged_userns
  SYSCTL_D=/etc/sysctl.d
  IN_CONTAINER=0
  if [ -e /run/.containerenv ] || [ -e /.dockerenv ]; then IN_CONTAINER=1; fi
}

system_root_home() {
  awk -F: '$1 == "root" && $3 == "0" && $6 ~ /^\/.+/ { print $6; exit }' /etc/passwd
}

# step "what it does" command...: shows the step and asks, then runs it. In a dry run, or with no terminal and
# no --yes, it only lists the step and counts it; nothing after that is run (see the checks in main).
step() {
  what="$1"; shift
  shown="$*"
  if [ "$1" = as_root ]; then
    shown="${shown#as_root }"
    [ "$("$(privileged_tool id)" -u)" = 0 ] || shown="sudo $shown"
  fi
  printf '\n  %s\n    $ %s\n' "$what" "$shown" >&2
  if [ "$DRY" = 1 ] || { [ "$YES" = 0 ] && [ -z "$TTY" ]; }; then PLANNED=$((PLANNED + 1)); return 0; fi
  if [ "$YES" = 0 ]; then
    printf '    Run it? [y/N] ' >/dev/tty
    read -r answer </dev/tty || answer=
    case "$answer" in
      y|Y|yes|YES) ;;
      *) say "stopped before: $what (nothing else was changed)"; exit 1 ;;
    esac
  fi
  "$@"
}

as_root() {
  program="$(privileged_tool "$1")" || return 1
  clean_env="$(privileged_tool env)" || return 1
  system_id="$(privileged_tool id)" || return 1
  shift
  set -- "$clean_env" -i PATH="$PRIVILEGED_PATH" DEBIAN_FRONTEND=noninteractive "$program" "$@"
  if [ "$("$system_id" -u)" = 0 ]; then
    "$@"
  else
    system_sudo="$(privileged_tool sudo)" || return 1
    "$clean_env" -i PATH="$PRIVILEGED_PATH" "$system_sudo" "$@"
  fi
}

# Download a URL to a file, then run it: a failed or cut-off download never reaches a shell.
run_download() { # run_download URL program [args...]
  url="$1"; shift
  file="$(mktemp /tmp/jail-install.XXXXXXXXXX)"
  if curl -fsSL "$url" -o "$file"; then "$@" "$file" && status=0 || status=$?; else status=$?; fi
  rm -f "$file"
  return "$status"
}

# uv, pinned: its release archive and the SHA-256 published with it (github.com/astral-sh/uv/releases).
UV_VERSION=0.13.8
uv_archive() { # uv_archive MACHINE -> "SHA-256 target"
  case "$1" in
    x86_64|amd64) echo "5acfd9177cfecf0bf87578f059728215ccc884388988f55f7a65041b57387d91 x86_64-unknown-linux-gnu" ;;
    aarch64|arm64) echo "74f2f5c6024d397481db228db8fc25eed420db192243f88438c118e7e013e585 aarch64-unknown-linux-gnu" ;;
    *) return 1 ;;
  esac
}

# Download uv's archive, check it, and only then unpack it into ~/.local/bin.
install_uv() { # install_uv URL SHA-256
  folder="$(mktemp -d /tmp/jail-install.XXXXXXXXXX)" || return 1
  if curl -fsSL "$1" -o "$folder/uv.tar.gz" &&
     { printf '%s  %s\n' "$2" "$folder/uv.tar.gz" | sha256sum -c - >/dev/null 2>&1 ||
       { say "uv's archive doesn't match its pinned SHA-256; nothing was installed"; false; }; } &&
     tar -xzf "$folder/uv.tar.gz" -C "$folder" --strip-components=1 &&
     mkdir -p "$HOME/.local/bin" && mv -f "$folder/uv" "$folder/uvx" "$HOME/.local/bin/"
  then status=0; else status=1; fi
  rm -rf "$folder"
  return "$status"
}

wsl_native_python() {
  case "$1" in /*) ;; *) return 1 ;; esac
  wsl_python_target="$(/usr/bin/readlink -f -- "$1" 2>/dev/null)" || return 1
  wsl_root_mount="$(/usr/bin/findmnt -krno ID,FSTYPE -T / 2>/dev/null)" || return 1
  case "$wsl_root_mount" in *' ext4') ;; *) return 1 ;; esac
  wsl_python_mount="$(/usr/bin/findmnt -krno ID,FSTYPE -T "$wsl_python_target" 2>/dev/null)" || return 1
  [ "$wsl_python_mount" = "$wsl_root_mount" ]
}

# Which Python 3.12+ is available. Direct-root runs search only system and root-owned locations.
find_python() {
  for where in ${JAIL_PYTHON:+"$JAIL_PYTHON"} $PYTHON_CANDIDATES "$HOME/.local/bin/python3.12"; do
    # Never one in the active virtual or conda environment, or a relative one (as bin/jail).
    case "$where" in /*) ;; *) continue ;; esac
    venv="${VIRTUAL_ENV:-/-}" conda="${CONDA_PREFIX:-/-}"
    case "$where" in "${venv%/}"/*|"${conda%/}"/*) continue ;; esac
    if [ "${WSL:-0}" = 1 ]; then
      wsl_native_python "$where" || continue
      where="$wsl_python_target"
    fi
    if [ -f "$where" ] && [ -x "$where" ] && "$where" -I -c 'import sys;sys.exit(sys.version_info<(3,12))' 2>/dev/null; then
      echo "$where"; return 0
    fi
  done
  return 1
}

clone_archive() {
  python="$(find_python)" || { say "the pinned archive needs Python 3.12 or newer"; return 1; }
  "$python" -I -c 'import sys; sys.path.insert(0, sys.argv[1]); from install import clone_archive; clone_archive(*sys.argv[2:])' "$HERE/containers" "$@"
}

# A field of an os-release file, read as data (never sourced).
os_field() (
  PATH="$PRIVILEGED_PATH"
  command sed -n "s/^$1=//p" "$OS_RELEASE" 2>/dev/null | command head -n 1 | command tr -d '"'"'"
)

# The first 65536-ID block (from 100000 up) after every entry in a subuid/subgid file. A missing file has no
# entries; an unreadable one, or one whose entries leave no block below 2^32 - 1, fails. IDs pass 2^31, so
# they're printed as floats: %d stops at 2^31 - 1 in some awks.
free_ids() { # free_ids FILE -> "START-END"
  [ -e "$1" ] || { echo 100000-165535; return 0; }
  PATH="$PRIVILEGED_PATH" command awk -F: 'NF >= 3 { s = $2 + 0; e = s + $3 - 1; if (e > top) top = e }
           END { start = 100000; if (top >= start) start = (int(top / 65536) + 1) * 65536;
                 if (start + 65535 >= 4294967295) exit 3
                 printf "%.0f-%.0f\n", start, start + 65535 }' "$1"
}

change_apparmor() {
  if [ "$SYSTEM" != Linux ] || [ "$IN_CONTAINER" = 1 ] || [ ! -f "$USERNS" ]; then
    say "the AppArmor user namespace setting can only be changed on the Linux host"
    return 1
  fi
  if [ -L "$SYSCTL_D" ] || [ ! -d "$SYSCTL_D" ]; then
    say "$SYSCTL_D must be a real system directory before Jail can change AppArmor settings"
    return 1
  fi
  root_shell="$(privileged_tool sh)" || return 1
  # Lock the system directory so a second lift or undo cannot interleave with the two writes.
  step "$1" as_root flock -x "$SYSCTL_D" "$root_shell" -c '
    set -eu
    file="$1/60-jail-userns.conf" setting="$2" action="$3"
    marker="# Managed by Jail bootstrap"
    config="kernel.apparmor_restrict_unprivileged_userns=0"
    fail() { printf "jail install: %s\n" "$*" >&2; exit 1; }
    before="$(cat "$setting")"
    pending="$file.pending"
    ours() { [ -f "$1" ] && [ ! -L "$1" ] && printf "%s\n%s\n" "$marker" "$config" | cmp -s - "$1"; }
    if [ -e "$pending" ] || [ -L "$pending" ]; then
      ours "$pending" || fail "$pending is not an unchanged Jail bootstrap setting; resolve it by hand"
    fi
    if [ "$action" = lift ]; then
      if [ -e "$file" ] || [ -L "$file" ]; then
        ours "$file" || fail "$file already exists; resolve it before lifting the restriction"
        case "$before" in 0|1) ;; *) fail "unexpected runtime restriction" ;; esac
        printf "0\n" > "$setting" || fail "could not finish the managed AppArmor change"
        if [ -e "$pending" ]; then rm -- "$pending"; fi
        exit 0
      fi
      if [ ! -e "$pending" ]; then
        [ "$before" = 1 ] || fail "the runtime restriction changed; check it before lifting it"
        staged="$(mktemp "$1/.jail-userns.XXXXXXXXXX")" || fail "could not stage $file"
        trap "rm -f -- \"\$staged\"" 0
        trap "exit 1" HUP INT TERM
        printf "%s\n%s\n" "$marker" "$config" > "$staged" || fail "could not write $file"
        chmod 0644 "$staged" || fail "could not set permissions for $file"
        ln -T -- "$staged" "$pending" || fail "could not stage $file without replacing an existing entry"
      fi
      # sysctl ignores the pending name. Only a change already applied live can take effect on reboot.
      if ! printf "0\n" > "$setting"; then
        rm -- "$pending"
        fail "could not lift the runtime restriction"
      fi
      if ! ln -T -- "$pending" "$file"; then
        printf "1\n" > "$setting" || fail "could not restore the runtime restriction"
        fail "could not publish $file without replacing an existing entry"
      fi
      rm -- "$pending"
    else
      if [ ! -e "$file" ] && [ ! -L "$file" ] && [ -e "$pending" ]; then
        printf "1\n" > "$setting" || fail "could not restore the runtime restriction"
        rm -- "$pending"
        exit 0
      fi
      ours "$file" || fail "$file is not an unchanged Jail bootstrap setting; resolve it by hand"
      if [ -e "$pending" ]; then rm -- "$pending"; fi
      case "$before" in 0|1) ;; *) fail "unexpected runtime AppArmor setting" ;; esac
      printf "1\n" > "$setting" || fail "could not restore the runtime restriction"
      if ! rm -- "$file"; then
        printf "%s\n" "$before" > "$setting" || fail "could not remove $file or restore the previous runtime value"
        fail "could not remove $file"
      fi
    fi
  ' sh "$SYSCTL_D" "$USERNS" "$2"
}

installed_command() {
  controller="$HOME"
  for component in .local share jail controller; do
    controller="$controller/$component"
    if [ -L "$controller" ] || [ ! -d "$controller" ]; then return 1; fi
  done
  [ -L "$controller/current" ] || return 1
  # Keep trailing newlines in the link value so malformed snapshot names cannot pass.
  name="$(readlink "$controller/current" && printf .)" || return 1
  newline='
'
  name="${name%.}"
  name="${name%"$newline"}"
  case "$name" in *[!0-9a-fdirty-]*) return 1 ;; esac
  printf '%s\n' "$name" | LC_ALL=C grep -Eq '^[0-9a-f]{12}(-dirty-[0-9a-f]{8})?$' || return 1
  snapshot="$controller/$name"
  for directory in "$snapshot" "$snapshot/bin"; do
    if [ -L "$directory" ] || [ ! -d "$directory" ]; then return 1; fi
  done
  entry="$snapshot/bin/jail"
  [ ! -L "$entry" ] && [ -f "$entry" ] && [ -x "$entry" ] || return 1
  printf '%s\n' "$entry"
}

main() {
  incoming_path="${PATH-}"
  PATH="$PRIVILEGED_PATH"
  export PATH
  host_uid="$("$(privileged_tool id)" -u)" || return 1
  if [ "$host_uid" = 0 ]; then
    root_home="$(system_root_home)" || return 1
    if [ -z "$root_home" ] || [ ! -d "$root_home" ]; then say "can't locate the system root home"; return 1; fi
    if [ "${HOME-}" != "$root_home" ]; then say "using the system root home: $root_home"; fi
    if [ -n "${JAIL_PYTHON:-}" ]; then say "ignoring JAIL_PYTHON for the root installer"; fi
    HOME="$root_home"
    export HOME
    unset JAIL_PYTHON VIRTUAL_ENV CONDA_PREFIX
    PYTHON_CANDIDATES="$ROOT_PYTHON_CANDIDATES"
  fi
  local_bin_on_path=0
  case ":$incoming_path:" in *":${HOME%/}/.local/bin:"*) local_bin_on_path=1 ;; esac
  YES=0 DRY=0 PREREQS_ONLY=0 LIFT_USERNS=0 UNDO_USERNS=0 USERNS_BLOCKED=0
  DIR="${HOME}/jail"
  EXPLICIT_REPO=0 EXPLICIT_DIR=0
  REPO=https://github.com/sn8kesec/jail.git
  while [ $# -gt 0 ]; do
    case "$1" in
      --yes) YES=1 ;;
      --lift-apparmor-userns) LIFT_USERNS=1 ;;
      --undo-apparmor-userns) UNDO_USERNS=1 ;;
      --dry-run) DRY=1 ;;
      --prereqs-only) PREREQS_ONLY=1 ;;
      --dir) shift; EXPLICIT_DIR=1; DIR="${1:?--dir needs a folder}" ;;
      --repo) shift; EXPLICIT_REPO=1; REPO="${1:?--repo needs a URL}" ;;
      -h|--help) usage; exit 0 ;;
      *) echo "install.sh: unknown option $1 (see --help)" >&2; exit 2 ;;
    esac
    shift
  done
  if [ "$host_uid:$PREREQS_ONLY:$UNDO_USERNS" = 0:0:0 ]; then
    say "run Jail setup as an ordinary user; root may use --prereqs-only or --undo-apparmor-userns"
    return 1
  fi

  # Answers come from the terminal even when this script arrives on stdin (curl | sh). The probe runs in a
  # subshell: a failed redirection on a special builtin would end this whole (non-interactive) shell.
  TTY=
  if [ "$YES" = 0 ] && [ "$DRY" = 0 ] && ( : </dev/tty ) 2>/dev/null; then TTY=/dev/tty; fi
  PLANNED=0

  # ---- Where we are ----------------------------------------------------------------------------------------
  system_inputs
  if [ "$host_uid" != 0 ]; then PATH="$TOOL_PATH:$PODMAN_PATH"; fi
  if [ "$UNDO_USERNS" = 1 ]; then
    if [ "$LIFT_USERNS" = 1 ]; then say "choose one AppArmor action"; return 1; fi
    change_apparmor "Restore the AppArmor user namespace restriction and remove Jail's persistent setting (with sudo)" undo
    if [ "$YES" = 0 ] && [ "$DRY" = 0 ] && [ "$PLANNED" -gt 0 ]; then
      say "no terminal to ask on: run in a terminal or with --yes"
      return 1
    fi
    return 0
  fi
  ID=unknown VERSION_ID=
  if [ "$SYSTEM" = Linux ]; then ID="$(os_field ID)"; VERSION_ID="$(os_field VERSION_ID)"; ID="${ID:-unknown}"; fi
  WSL=0
  if [ "$SYSTEM" = Linux ] && [ -r /proc/sys/kernel/osrelease ] && IFS= read -r jail_kernel < /proc/sys/kernel/osrelease; then
    case "$jail_kernel" in
      *[Mm]icrosoft*[Ww][Ss][Ll]2*) WSL=1 ;;
      *[Mm]icrosoft*) say "Jail needs WSL 2. Check wsl --list --verbose in Windows."; return 1 ;;
    esac
  fi
  if [ "$WSL" = 1 ]; then
    if [ "$ID:$VERSION_ID:$MACHINE" != ubuntu:24.04:x86_64 ]; then
      say "Jail on Windows needs Ubuntu 24.04 on x64 WSL 2"
      return 1
    fi
    if ! IFS= read -r jail_init < /proc/1/comm || [ "$jail_init" != systemd ]; then
      say "WSL needs systemd as PID 1. Set [boot] systemd=true in /etc/wsl.conf and restart the distribution."
      return 1
    fi
    if [ -n "${JAIL_PYTHON:-}" ] && ! wsl_native_python "$JAIL_PYTHON"; then
      say "WSL needs a Linux Python on the distribution filesystem. Unset JAIL_PYTHON or choose a native interpreter."
      return 1
    fi
  fi
  case "$SYSTEM:$ID" in
    Darwin:*) say "macOS $(sw_vers -productVersion 2>/dev/null || echo)" ;;
    Linux:ubuntu|Linux:debian|Linux:fedora) say "$ID $VERSION_ID$( [ "$WSL" = 1 ] && echo ' (WSL2: best effort)')" ;;
    Linux:*) say "Linux ($ID $VERSION_ID): not one Jail checks (Ubuntu 24.04, Debian 12, Fedora 41); continuing, best effort" ;;
    *) say "$SYSTEM is not supported; Jail runs on macOS and Linux"; exit 1 ;;
  esac

  # ---- Prerequisites ---------------------------------------------------------------------------------------
  if [ "$SYSTEM" = Darwin ]; then
    if ! command -v brew >/dev/null 2>&1; then
      # Homebrew's installer asks for your password: it gets the terminal (not this script's pipe), or with
      # --yes runs unattended, as Homebrew documents.
      if [ "$YES" = 1 ]; then
        step "Install Homebrew (macOS's package manager), unattended, from its official installer" \
          run_download https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh env NONINTERACTIVE=1 /bin/bash
      else
        step "Install Homebrew (macOS's package manager), from its official installer" \
          run_download https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh sh -c '/bin/bash "$1" </dev/tty' sh
      fi
    fi
    BREW="$(command -v brew || true)"
    if [ -z "$BREW" ]; then
      if [ "$PLANNED" = 0 ]; then say "Homebrew is unavailable in the standard installation folders"; return 1; fi
      case "$MACHINE" in arm64|aarch64) BREW=/opt/homebrew/bin/brew ;; *) BREW=/usr/local/bin/brew ;; esac
    fi
    # Apple silicon's Homebrew lives outside the default PATH; new terminals need its shellenv line.
    if [ "$BREW" = /opt/homebrew/bin/brew ] && ! grep -qs 'brew shellenv' "$HOME/.zprofile"; then
      step "Put Homebrew on PATH in new terminals (adds its shellenv line to ~/.zprofile)" \
        sh -c 'echo "eval \"\$(/opt/homebrew/bin/brew shellenv)\"" >> "$HOME/.zprofile"'
    fi
    MISSING=
    find_python >/dev/null || MISSING="$MISSING python@3.12"
    command -v git >/dev/null 2>&1 || MISSING="$MISSING git"
    command -v podman >/dev/null 2>&1 || MISSING="$MISSING podman"
    if [ -n "$MISSING" ]; then
      # shellcheck disable=SC2086
      step "Install what Jail needs:$MISSING" "$BREW" install $MISSING
    fi
  else
    case "$ID" in
      ubuntu|debian) MANAGER=apt-get ;;
      fedora) MANAGER=dnf ;;
      *) MANAGER= ;;
    esac
    # Debian 12 packages Python 3.11; Jail needs 3.12, which uv installs for this user (with curl to get uv).
    NEED_UV=0
    if ! find_python >/dev/null && [ "$ID" != ubuntu ] && [ "$ID" != fedora ]; then NEED_UV=1; fi
    MISSING=
    command -v git >/dev/null 2>&1 || MISSING="$MISSING git"
    command -v podman >/dev/null 2>&1 || MISSING="$MISSING podman"
    if [ "$MANAGER" = apt-get ]; then
      command -v newuidmap >/dev/null 2>&1 || MISSING="$MISSING uidmap"  # rootless Podman's ID mapping
      if [ "$WSL" = 1 ] && { [ ! -x /usr/bin/ssh ] || [ ! -x /usr/bin/ssh-keygen ]; }; then
        MISSING="$MISSING openssh-client"
      fi
      if ! find_python >/dev/null && [ "$ID" = ubuntu ]; then MISSING="$MISSING python3"; fi
      if [ "$NEED_UV" = 1 ] && ! command -v curl >/dev/null 2>&1; then MISSING="$MISSING curl ca-certificates"; fi
    elif [ "$MANAGER" = dnf ]; then
      find_python >/dev/null || MISSING="$MISSING python3"
    fi
    MISSING="$(echo $MISSING)"
    if [ -n "$MISSING" ]; then
      if [ -z "$MANAGER" ]; then
        say "install these with your package manager, then run this again: $MISSING"; exit 1
      elif [ "$MANAGER" = apt-get ]; then
        step "Update the package lists (with sudo)" as_root apt-get update -qq
        # shellcheck disable=SC2086
        step "Install what Jail needs: $MISSING (with sudo)" as_root apt-get install -y -qq $MISSING
      else
        # shellcheck disable=SC2086
        step "Install what Jail needs: $MISSING (with sudo)" as_root dnf install -y -q $MISSING
      fi
    fi
    if [ "$NEED_UV" = 1 ]; then
      # uv and its Python go into ~/.local/bin, whatever uv's own defaults or an existing setup say.
      UV="$(command -v uv || echo "$HOME/.local/bin/uv")"
      if [ -x "$UV" ]; then
        say "using the uv already at $UV (its archive is not checked)"
      else
        archive="$(uv_archive "$MACHINE")" || { say "no pinned uv for this machine; install Python 3.12 or newer yourself, then run this again"; exit 1; }
        step "Install uv $UV_VERSION (to get Python 3.12, which $ID $VERSION_ID doesn't package), checked against its SHA-256, for this user, into ~/.local/bin" \
          install_uv "https://github.com/astral-sh/uv/releases/download/$UV_VERSION/uv-${archive#* }.tar.gz" "${archive%% *}"
      fi
      step "Install Python 3.12 for this user (into ~/.local/bin)" \
        env UV_PYTHON_BIN_DIR="$HOME/.local/bin" "$UV" python install 3.12
    fi
    # Rootless Podman maps container users to ranges of IDs this user owns: one free block in each file, so
    # no two users ever share IDs.
    me="$("$(privileged_tool id)" -un)"
    for kind in subuid subgid; do
      if ! PATH="$PRIVILEGED_PATH" command grep -q "^$me:" "$SUBIDS/$kind" 2>/dev/null; then
        range="$(free_ids "$SUBIDS/$kind")" || { say "no free block of IDs in $SUBIDS/$kind (it can't be read, or its IDs are used up); add one for $me by hand"; exit 1; }
        flag=--add-subuids; [ "$kind" = subgid ] && flag=--add-subgids
        step "Give $me a free block of IDs for rootless Podman ($SUBIDS/$kind: $range; with sudo)" \
          as_root usermod "$flag" "$range" "$me"
      fi
    done
    # Ubuntu 24.04 blocks unprivileged user namespaces through AppArmor; Codex's own sandbox needs them inside
    # Jail's container. Inside a container the setting belongs to the host, so it's left to the host.
    if [ "$IN_CONTAINER" = 0 ] && [ -f "$USERNS" ]; then
      userns=''
      read -r userns < "$USERNS" || true
      case "$userns:$LIFT_USERNS" in
        1:1)
          change_apparmor "Lift Ubuntu's restriction on unprivileged user namespaces for the whole machine, permanently (Codex's sandbox in Jail needs it; with sudo)" lift
          say "to undo that: run install.sh with --undo-apparmor-userns"
          ;;
        1:0) USERNS_BLOCKED=1; say "Ubuntu restricts unprivileged user namespaces, so no Jail container starts here, Claude Code's included, because each one checks Codex's sandbox. To lift that for the whole machine, permanently, run this again with --lift-apparmor-userns" ;;
        0:1)
          if [ -e "$SYSCTL_D/60-jail-userns.conf.pending" ]; then
            change_apparmor "Finish the interrupted AppArmor change (with sudo)" lift
          else
            say "the AppArmor user namespace restriction is already off; leaving the host setting as it is"
          fi
          ;;
      esac
    fi
  fi

  # ---- Jail itself ---------------------------------------------------------------------------------------------
  # Run as a file from a checkout (./install.sh), not piped in (curl | sh, where $0 is just the shell).
  HERE= ARCHIVE_COMMIT=
  case "$0" in
    install.sh|*/install.sh) HERE="$(cd -- "$(dirname -- "$0")" && pwd)" ;;
  esac
  if [ -n "$HERE" ] && [ ! -e "$HERE/.git" ] &&
      { [ -e "$HERE/.archive-commit" ] || [ -e "$HERE/bin/jail" ]; }; then
    if [ ! -f "$HERE/bin/jail" ] || [ ! -x "$HERE/bin/jail" ]; then
      say "source archive needs an executable bin/jail; extract it again with executable permissions"
      return 1
    fi
    ARCHIVE_COMMIT="$(cat "$HERE/.archive-commit" 2>/dev/null || true)"
    case "$ARCHIVE_COMMIT" in
      *[!0-9a-f]*|'') say "source archive has no commit identity; install a tagged source archive"; return 1 ;;
    esac
    [ "${#ARCHIVE_COMMIT}" = 40 ] || { say "invalid source archive commit"; return 1; }
    if [ "$EXPLICIT_DIR" = 0 ]; then DIR="${HOME}/jail-$ARCHIVE_COMMIT"; fi
  fi
  # .git is a folder in a clone, and a file in a git worktree or submodule.
  if [ "$EXPLICIT_DIR" = 0 ] && [ -n "$HERE" ] && [ -x "$HERE/bin/jail" ] && [ -e "$HERE/.git" ]; then
    CHECKOUT="$HERE"
    say "using this checkout: $CHECKOUT"
  elif [ -x "$DIR/bin/jail" ] && [ -e "$DIR/.git" ]; then
    CHECKOUT="$DIR"
    say "using the existing checkout at $CHECKOUT (pull it yourself to install a newer Jail; jail update updates the installed copy and leaves the checkout as it is)"
  elif [ -e "$DIR" ]; then
    say "$DIR exists but isn't a Jail checkout; choose another folder with --dir"; exit 1
  else
    CHECKOUT="$DIR"
    if [ -n "$ARCHIVE_COMMIT" ]; then
      step "Download Jail for archive commit $ARCHIVE_COMMIT" clone_archive "$REPO" "$DIR" "$ARCHIVE_COMMIT"
    else
      step "Download Jail into $DIR" git clone --quiet --origin origin -- "$REPO" "$DIR"
    fi
  fi
  if [ "$PLANNED" -gt 0 ] && [ "$DRY" = 0 ]; then
    say "no terminal to ask on: $PLANNED step(s) above were not run. Run it in a terminal, or with --yes"
    exit 1
  fi
  if [ "$DRY" = 1 ] && ! command -v git >/dev/null 2>&1; then
    say "the checkout origin and revision will be checked once Git is installed"
  elif [ "$PLANNED" = 0 ] || [ -e "$CHECKOUT/.git" ]; then
    if [ "$EXPLICIT_REPO" = 1 ] && [ "$(git -C "$CHECKOUT" config --local --no-includes --get remote.origin.url)" != "$REPO" ]; then
      say "the checkout origin differs from --repo; choose a fresh --dir"; return 1
    fi
    if [ -n "$ARCHIVE_COMMIT" ] && [ "$(git -C "$CHECKOUT" rev-parse --verify HEAD)" != "$ARCHIVE_COMMIT" ]; then
      say "archive installation needs a clean checkout at the exact archive commit"; return 1
    fi
  fi
  LAUNCHER="$CHECKOUT/bin/jail"
  if [ -n "$ARCHIVE_COMMIT" ]; then LAUNCHER="$HERE/bin/jail"; fi
  # An older checkout cannot migrate a newer installed profile layout.
  if [ -e "$CHECKOUT/.git" ] && installed="$(installed_command)" &&
      [ -f "${installed%/bin/jail}/containers/profile-downgrade-layout" ] &&
      ! grep -qs '"runtimeDirectories"' "$CHECKOUT/containers/build-images.json"; then
    LAUNCHER="$installed"
  fi
  if [ "$PREREQS_ONLY" = 1 ]; then
    if [ "$DRY" = 1 ]; then say "dry run: $PLANNED step(s) above would run; nothing was changed"; exit 0; fi
    if [ -n "$ARCHIVE_COMMIT" ]; then
      say "prerequisites are in place; next: $LAUNCHER setup --from $CHECKOUT --from-commit $ARCHIVE_COMMIT"
    else
      say "prerequisites are in place; next: $LAUNCHER setup --from $CHECKOUT"
    fi
    exit 0
  fi

  set -- env JAIL_BOOTSTRAP_BIN_ON_PATH="$local_bin_on_path" "$LAUNCHER" setup --from "$CHECKOUT"
  if [ -n "$ARCHIVE_COMMIT" ]; then set -- "$@" --from-commit "$ARCHIVE_COMMIT"; fi
  # An existing checkout may hold an older Jail, which never asks and does not know the flag.
  if [ "$YES" = 1 ] && grep -Eqs "(^|\\()[[:space:]]*['\"]--no-prompt['\"]," "${LAUNCHER%/bin/jail}/containers/launcher.py"; then set -- "$@" --no-prompt; fi
  what="Install Jail from $CHECKOUT (builds its image; the first time takes a few minutes)"
  # Setup's own question gets the terminal, not this script's pipe.
  if [ -n "$TTY" ]; then step "$what" "$@" <"$TTY"; else step "$what" "$@"; fi
  if [ "$PLANNED" -gt 0 ]; then  # a dry run, or nothing to ask on: setup didn't run, so neither does doctor
    if [ "$DRY" = 1 ]; then say "dry run: $PLANNED step(s) above would run, then jail doctor; nothing was changed"; exit 0; fi
    say "no terminal to ask on: jail setup was not run. Run it in a terminal, or with --yes"
    exit 1
  fi
  doctor="$(installed_command)" || { say "can't locate the current installed Jail controller; check jail setup"; return 1; }
  if ! "$doctor" doctor; then
    say "jail doctor found something to fix (above); once it's fixed, run: jail doctor"
    exit 1
  fi
  if [ "$USERNS_BLOCKED" = 1 ]; then
    say "done, but no Jail container starts until Ubuntu's AppArmor restriction is lifted: run this again with --lift-apparmor-userns"
  else
    say "done. Open a new terminal, then in a project folder: jail claude -i   (or jail codex -i)"
  fi
}

main "$@"
