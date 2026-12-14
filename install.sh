#!/bin/sh
set -eu
umask 022

# Install Portalis.
#
#   sh install.sh                 install the latest release for this machine
#   sh install.sh 1.2.3         install that release
#   PORTALIS_ALLOW_UNVERIFIED_BINARY=1 \
#   PORTALIS_PORTALISD=./portalisd PORTALIS_PWRAP=./pwrap \
#   sh install.sh ./portalis       install local binaries without a release signature
#
# REPO and PREFIX can be overridden from the environment.

REPO=${REPO:-saves24/portalis}
PREFIX=${PREFIX:-/usr}
LIBDIR="$PREFIX/lib/portalis"
BINDIR="$PREFIX/bin"
UNITDIR=/etc/systemd/system
UNIT=portalis.service
CMD=moirse
# The oldest release accepted when the caller asks for "latest".
MIN_VERSION=${PORTALIS_MIN_VERSION:-0.1.2}

say() { printf '%s\n' "$*"; }
die() { say "install.sh: $*" >&2; exit 1; }

# A staging directory is safe only when its parent cannot be renamed by a
# non-root account: root-owned, and either sticky or not writable by group or
# other. TMPDIR can point anywhere, so it must pass this check before use.
safe_parent() {
    parent=$1
    [ -d "$parent" ] && [ -x "$parent" ] || return 1
    owner=$(stat -c '%u' "$parent" 2>/dev/null) || return 1
    mode=$(stat -c '%a' "$parent" 2>/dev/null) || return 1
    [ "$owner" -eq 0 ] || return 1
    case "$mode" in
        1??? ) return 0 ;;
    esac
    [ $((0$mode & 022)) -eq 0 ]
}

version_text() {
    candidate=$1
    if command -v setpriv >/dev/null 2>&1; then
        setpriv --reuid=65534 --regid=65534 --clear-groups -- "$candidate" --version-probe 2>/dev/null
    elif command -v runuser >/dev/null 2>&1; then
        runuser -u nobody -- "$candidate" --version-probe 2>/dev/null
    else
        return 1
    fi
}

version_runs() {
    candidate=$1
    if command -v setpriv >/dev/null 2>&1; then
        runner=setpriv
    elif command -v runuser >/dev/null 2>&1; then
        runner=runuser
    else
        say "install.sh: refusing to execute the candidate binary as root; install util-linux (setpriv or runuser) so the version probe can drop privileges" >&2
        return 1
    fi

    # The candidate is often inside a root-private mktemp directory. Give the
    # unprivileged probe its own traversable staging directory that contains
    # no keys or other installer state. Prefer TMPDIR when it is usable, but
    # retry /tmp and /var/tmp if the first location cannot execute files.
    for parent in "${TMPDIR:-/tmp}" /tmp /var/tmp; do
        case "$parent" in
            /*) ;;
            *) continue ;;
        esac
        safe_parent "$parent" || continue
        staged=$(mktemp -d "$parent/portalis-version.XXXXXX") || continue
        chmod 0755 "$staged" || { rm -rf "$staged"; continue; }
        if ! install -m755 "$candidate" "$staged/portalis"; then
            rm -rf "$staged"
            continue
        fi
        if [ "$runner" = setpriv ]; then
            if setpriv --reuid=65534 --regid=65534 --clear-groups -- "$staged/portalis" --version-probe >/dev/null 2>&1; then
                status=0
            else
                status=$?
            fi
        else
            if runuser -u nobody -- "$staged/portalis" --version-probe >/dev/null 2>&1; then
                status=0
            else
                status=$?
            fi
        fi
        rm -rf "$staged"
        if [ "$status" -eq 0 ]; then
            return 0
        fi
        # A non-zero status may mean this temporary directory cannot execute
        # the candidate (for example noexec), or that the candidate is invalid.
        # Try the next usable directory; an invalid binary still fails below.
    done
    say "install.sh: cannot execute the candidate binary as an unprivileged user in TMPDIR, /tmp, or /var/tmp" >&2
    return 1
}

version_is_valid() {
    case "$1" in
        ''|.*|*.|*..*|*[!0-9.]*) return 1 ;;
    esac
}

version_at_least() {
    minimum=${1#v}
    actual=${2#v}
    old_ifs=$IFS
    IFS=.
    set -- $minimum
    min_major=${1:-0}
    min_minor=${2:-0}
    min_patch=${3:-0}
    set -- $actual
    got_major=${1:-0}
    got_minor=${2:-0}
    got_patch=${3:-0}
    IFS=$old_ifs
    case "$min_major$min_minor$min_patch$got_major$got_minor$got_patch" in
        *[!0-9]*) return 1 ;;
    esac
    [ "$got_major" -gt "$min_major" ] && return 0
    [ "$got_major" -lt "$min_major" ] && return 1
    [ "$got_minor" -gt "$min_minor" ] && return 0
    [ "$got_minor" -lt "$min_minor" ] && return 1
    [ "$got_patch" -ge "$min_patch" ]
}

[ "$(id -u)" -eq 0 ] || die "run as root (sudo sh install.sh)"

# Public half of the release signing key.
RELEASE_KEY='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAr1yGK4KJ3YlKFV+SVtKKvCeNbd8t2jPODwIgGC7fAQc=
-----END PUBLIC KEY-----'

# Tools the installer itself uses.
for tool in tar sha256sum stat; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is required"
done

# Report unpackers that are not installed.
missing=
for tool in gzip xz zstd bzip2; do
    command -v "$tool" >/dev/null 2>&1 || missing="$missing $tool"
done
if [ -n "$missing" ]; then
    say "note: unpackers missing:$missing"
    say "      an archive that uses one of them fails to import until it is installed"
fi

# A piped script cannot prove its own identity; a caller that knows the
# published digest can make the check meaningful before this script runs as root.
if [ -n "${PORTALIS_INSTALLER_SHA256:-}" ]; then
    [ -f "$0" ] || die "a pinned installer digest needs a script file, not a pipe"
    actual=$(sha256sum "$0" 2>/dev/null | sed -n 's/ .*//p')
    [ "$actual" = "$PORTALIS_INSTALLER_SHA256" ] \
        || die "install.sh checksum mismatch: expected $PORTALIS_INSTALLER_SHA256, got $actual"
fi

argument=${1:-}

tmpdir=
cleanup() {
    if [ -n "$tmpdir" ]; then rm -rf "$tmpdir"; fi
}
trap cleanup EXIT INT TERM

# Select the release binary and verify its version.
binary=
portalisd=
pwrap=
version=
if [ -n "$argument" ] && [ -f "$argument" ]; then
    [ -x "$argument" ] || die "$argument is not executable"
    [ ! -L "$argument" ] || die "$argument must not be a symbolic link"
    [ "${PORTALIS_ALLOW_UNVERIFIED_BINARY:-}" = "1" ] \
        || die "refusing a local binary without verification; set PORTALIS_ALLOW_UNVERIFIED_BINARY=1 to accept it"
    say "warning: installing a local binary without a release signature"
    binary=$argument
    portalisd=${PORTALIS_PORTALISD:-}
    [ -n "$portalisd" ] && [ -f "$portalisd" ] && [ ! -L "$portalisd" ] \
        || die "a local install also needs PORTALIS_PORTALISD=/path/to/portalisd"
    pwrap=${PORTALIS_PWRAP:-}
    [ -n "$pwrap" ] && [ -f "$pwrap" ] && [ ! -L "$pwrap" ] \
        || die "a local install also needs PORTALIS_PWRAP=/path/to/pwrap"
elif [ -n "$argument" ] && [ "$argument" != "latest" ]; then
    case $argument in
        */*|.*) die "$argument does not exist" ;;
    esac
    version=$argument
    version_is_valid "$version" || die "unusable version: $version"
fi

if [ -z "$binary" ]; then
    command -v curl >/dev/null 2>&1 || command -v wget >/dev/null 2>&1 \
        || die "curl or wget is needed to download a release"
    command -v openssl >/dev/null 2>&1 \
        || die "openssl is needed to verify the release signature"

    fetch() {
        if command -v curl >/dev/null 2>&1; then
            curl -fsSL "$1"
        else
            wget -qO- "$1"
        fi
    }

    host_arch=$(uname -m)
    case "$host_arch" in
        x86_64|amd64)  target=x86_64-unknown-linux-musl ;;
        aarch64|arm64) target=aarch64-unknown-linux-musl ;;
        *) die "no release for architecture $host_arch; build it from source" ;;
    esac

    if [ -z "$version" ]; then
        tag=$(fetch "https://api.github.com/repos/$REPO/releases/latest" \
              | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1)
        [ -n "$tag" ] || die "cannot find the latest release; pass a version instead"
        version=${tag#v}
        version_is_valid "$version" || die "the release tag names an unusable version: $tag"
        version_at_least "$MIN_VERSION" "$version" \
            || die "latest release v$version is older than the minimum v$MIN_VERSION; refusing a silent downgrade"
        if [ -x "$LIBDIR/portalis" ]; then
            installed=$(version_text "$LIBDIR/portalis" 2>/dev/null | sed -n '1s/.* //p')
            case "$installed" in
                [0-9]*.[0-9]*.[0-9]*) ;;
                *) installed= ;;
            esac
            if [ -n "$installed" ] && ! version_at_least "$installed" "$version"; then
                die "latest release v$version is older than the installed $installed; refusing a silent downgrade"
            fi
        fi
    fi

    tmpdir=$(mktemp -d)
    base="portalis-$version-$target.tar.gz"
    url="https://github.com/$REPO/releases/download/v$version/$base"

    say "downloading $base"
    fetch "$url" > "$tmpdir/$base" || die "cannot download $url"
    fetch "$url.sha256" > "$tmpdir/$base.sha256" \
        || die "cannot download the checksum for $base"
    fetch "$url.sig" > "$tmpdir/$base.sig" \
        || die "cannot download the signature for $base"

    # Verify the signature over the checksum file, then the checksum.
    printf '%s\n' "$RELEASE_KEY" > "$tmpdir/release.pub"
    if ! openssl pkeyutl -verify -pubin -inkey "$tmpdir/release.pub" -rawin \
        -in "$tmpdir/$base.sha256" -sigfile "$tmpdir/$base.sig" >/dev/null 2>&1; then
        openssl_major=$(openssl version 2>/dev/null | sed -n 's/^OpenSSL \([0-9][0-9]*\).*/\1/p')
        if [ -n "$openssl_major" ] && [ "$openssl_major" -lt 3 ]; then
            die "checking the release signature needs OpenSSL 3 for Ed25519; this system has $openssl_major"
        fi
        die "the release signature for $base does not match the project key"
    fi

    ( cd "$tmpdir" && sha256sum -c "$base.sha256" >/dev/null 2>&1 ) \
        || die "checksum mismatch for $base"

    # Unpack without honouring the archive's owner or modes. The hardened
    # option is required; a fallback would silently weaken extraction.
    tar --no-same-owner --no-same-permissions -xzf "$tmpdir/$base" -C "$tmpdir" \
        || die "cannot unpack $base with --no-same-owner --no-same-permissions; install GNU tar"
    binary="$tmpdir/portalis"
    [ -f "$binary" ] && [ ! -L "$binary" ] \
        || die "the archive does not contain a portalis binary"
    [ -x "$binary" ] || die "the archived portalis is not executable"
    portalisd="$tmpdir/portalisd"
    [ -f "$portalisd" ] && [ ! -L "$portalisd" ] \
        || die "the archive does not contain a portalisd binary"
    [ -x "$portalisd" ] || die "the archived portalisd is not executable"
    pwrap="$tmpdir/pwrap"
    [ -f "$pwrap" ] && [ ! -L "$pwrap" ] \
        || die "the archive does not contain a pwrap binary"
    [ -x "$pwrap" ] || die "the archived pwrap is not executable"
fi

# Create only the program and configuration layout. Persistent data below
# /portalis is created by the binary on the first write command, after it has
# validated the layout and while it can set the required ownership and modes.
install -d "$LIBDIR" "$BINDIR" "$UNITDIR" \
    /etc/portalis/packages /etc/portalis/trusted-keys
chmod 750 /etc/portalis

if [ -d /var/lib/portalis ] || [ -d /var/db/portalis ] || [ -d /var/log/portalis ]; then
    say "note: existing legacy Portalis data will be migrated to /portalis on the first write command"
fi

# Install portalisd beside the CLI. It lives outside /portalis so it can repair
# a deleted data root and cannot be removed with the data directory.
install -m700 "$portalisd" "$LIBDIR/.portalisd.new" \
    || die "cannot stage portalisd"
if ! mv -f "$LIBDIR/.portalisd.new" "$LIBDIR/portalisd"; then
    rm -f "$LIBDIR/.portalisd.new"
    die "cannot install portalisd"
fi

# pwrap is a distribution copy outside /portalis. portalisd copies and verifies
# it into /portalis/runtime so a damaged data root can be repaired.
install -m711 "$pwrap" "$LIBDIR/.pwrap.new" \
    || die "cannot stage pwrap"
if ! version_runs "$LIBDIR/.pwrap.new"; then
    rm -f "$LIBDIR/.pwrap.new"
    die "the new pwrap does not run on this machine"
fi
if ! mv -f "$LIBDIR/.pwrap.new" "$LIBDIR/pwrap"; then
    rm -f "$LIBDIR/.pwrap.new"
    die "cannot install pwrap"
fi

# Install beside the target, verify the candidate, then replace the old binary.
# The previous binary stays available until the new one has been verified.
old="$LIBDIR/.portalis.previous.$$"
had_old=0
restore_old() {
    rm -f "$LIBDIR/portalis" "$LIBDIR/.portalis.new"
    if [ "$had_old" -eq 1 ] && [ -f "$old" ]; then
        mv -f "$old" "$LIBDIR/portalis"
    fi
}
if [ -e "$LIBDIR/portalis" ]; then
    cp -p "$LIBDIR/portalis" "$old" \
        || die "cannot preserve the installed binary; upgrade aborted"
    had_old=1
fi
install -m755 "$binary" "$LIBDIR/.portalis.new" \
    || { restore_old; die "cannot stage the new binary; upgrade aborted"; }
if ! version_runs "$LIBDIR/.portalis.new"; then
    restore_old
    die "the new binary does not run on this machine; the installed binary was kept"
fi
if [ "$had_old" -eq 1 ]; then
    mv -f "$LIBDIR/portalis" "$old.installed" \
        || { restore_old; die "cannot move the old binary aside; upgrade aborted"; }
    if ! rm -f "$old"; then
        if ! mv -f "$old.installed" "$LIBDIR/portalis"; then
            die "cannot remove the previous binary and cannot restore it; the candidate remains staged"
        fi
        die "cannot remove the previous binary; the installed binary was restored"
    fi
    old="$old.installed"
fi
if ! mv -f "$LIBDIR/.portalis.new" "$LIBDIR/portalis"; then
    restore_old
    die "cannot install the new binary; the installed binary was restored"
fi
if ! ln -sf "$LIBDIR/portalis" "$BINDIR/$CMD"; then
    restore_old
    die "cannot create $BINDIR/$CMD; the installed binary was restored"
fi
if ! version_runs "$LIBDIR/portalis"; then
    restore_old
    die "the installed binary does not run on this machine; the previous binary was restored"
fi
rm -f "$old"

# Portalisd owns data-root initialization. The release installer will start it
# here; the CLI must not create data
# directories and this script must not fall back to doing so.

cat > "$UNITDIR/$UNIT" <<EOF
[Unit]
Description=Portalis package activation
DefaultDependencies=no
After=local-fs.target
RequiresMountsFor=/etc/portalis /portalis "$LIBDIR"
Before=shutdown.target reboot.target halt.target kexec.target

[Service]
Type=oneshot
Environment=PORTALIS_APPLY_PENDING=1
ExecStart="$LIBDIR/portalis"
TimeoutStartSec=120
TimeoutStopSec=30
JobTimeoutSec=150
KillMode=mixed
RemainAfterExit=yes

[Install]
WantedBy=shutdown.target
EOF

# Install the resident manager. It owns data-root initialization; the CLI and
# this script must not create /portalis themselves.
cat > "$UNITDIR/portalisd.service" <<EOF
[Unit]
Description=Portalis management daemon
After=local-fs.target
RequiresMountsFor=/etc/portalis

[Service]
Type=simple
ExecStart="$LIBDIR/portalisd"
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
PrivateTmp=yes
RuntimeDirectory=portalis
RuntimeDirectoryMode=0750
ReadWritePaths=-/portalis -/etc/portalis /run/portalis
RestrictAddressFamilies=AF_UNIX

[Install]
WantedBy=multi-user.target
EOF

if ! command -v systemctl >/dev/null 2>&1; then
    die "portalisd requires systemd to start and supervise the resident manager"
fi
systemctl daemon-reload \
    || die "cannot reload systemd after installing portalisd.service"
systemctl enable --now portalisd.service \
    || die "cannot start portalisd.service"
systemctl restart portalisd.service \
    || die "cannot restart portalisd.service with the installed binary"

# Wait for the initializer before showing the version. The version command is
# intentionally read-only and does not create the data root itself.
attempt=0
while [ ! -f /portalis/.initialized ]; do
    attempt=$((attempt + 1))
    [ "$attempt" -lt 30 ] || die "portalisd did not initialize /portalis"
    sleep 1
done
"$LIBDIR/portalis" --version \
    || die "cannot print the installed Portalis version"

# pwrap is the normal runtime. The system bwrap path is only a fallback and is
# never installed automatically.
if ! command -v bwrap >/dev/null 2>&1; then
    echo "note: bubblewrap is not installed; pwrap is the normal container runtime" >&2
fi

if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
    # Enable the unit; a failure is a warning.
    systemctl enable "$UNIT" || say "warning: could not enable $UNIT"
fi

say "installed $LIBDIR/portalis"
installed_version=$(version_text "$LIBDIR/portalis" 2>/dev/null | head -1)
[ -n "$installed_version" ] || die "the installed binary could not prove its version as an unprivileged user"
say "version   $installed_version"
say "command   $BINDIR/$CMD"
say "next      $CMD install <archive>"
