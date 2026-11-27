# Helpers for sftp-probe drivers written in sh; sourced, not run.
#
# A driver sets the P_* variables it knows and calls probe_emit, which prints
# the probe's one-line JSON report. An unset or empty variable is null.
#   P_PROBE P_CLIENT P_VERSION P_ACTION P_HOST P_PORT P_USER
#   P_OK (true|false) P_STAGE (connect|handshake|auth|session|done)
#   P_KEX P_HOST_KEY P_CIPHER P_MAC P_FINGERPRINT
#   P_AUTH (password|publickey) P_KEY_ALG (the algorithm a key signed in with)
#   P_EXIT_STATUS P_STDOUT P_STDERR P_ERROR P_LOG
# Busybox 1.22 (Alpine 3.1) and newer.

# The longest text a report carries in one field.
PROBE_FIELD_MAX=4096
# The control characters a report drops: all but tab and newline. Written
# out, since busybox 1.22's tr takes no octal ranges; a shell value never
# holds NUL.
PROBE_CONTROL=$(printf '\001\002\003\004\005\006\007\010\013\014\015\016\017\020\021\022\023\024\025\026\027\030\031\032\033\034\035\036\037\177')

# $1 as a JSON string, cut to its last PROBE_FIELD_MAX bytes; null when empty.
json_string() {
	if [ -z "$1" ]; then
		printf null
		return
	fi
	# Control characters other than tab and newline go, carriage returns
	# (from a remote terminal) with them.
	# sed escapes backslashes and quotes, since awks differ on backslashes in
	# gsub; awk escapes tabs and joins lines.
	printf '%s' "$1" | tail -c "$PROBE_FIELD_MAX" | tr -d "$PROBE_CONTROL" |
		sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | awk '
		{
			gsub(/\t/, "\\t")
			if (NR > 1) out = out "\\n"
			out = out $0
		}
		END { printf "\"%s\"", out }'
}

# $1 as a JSON number, or null.
json_number() {
	case "$1" in
	'' | *[!0-9]*) printf null ;;
	*) printf '%s' "$1" ;;
	esac
}

probe_emit() {
	case "$P_OK" in true) ;; *) P_OK=false ;; esac
	printf '{"probe":%s,"client":%s,"version":%s,"action":%s,"host":%s,"port":%s,"user":%s,' \
		"$(json_string "$P_PROBE")" "$(json_string "$P_CLIENT")" "$(json_string "$P_VERSION")" \
		"$(json_string "$P_ACTION")" "$(json_string "$P_HOST")" "$(json_number "$P_PORT")" \
		"$(json_string "$P_USER")"
	printf '"ok":%s,"stage":%s,"kex":%s,"host_key":%s,"cipher":%s,"mac":%s,"fingerprint":%s,' \
		"$P_OK" "$(json_string "$P_STAGE")" "$(json_string "$P_KEX")" "$(json_string "$P_HOST_KEY")" \
		"$(json_string "$P_CIPHER")" "$(json_string "$P_MAC")" "$(json_string "$P_FINGERPRINT")"
	printf '"auth":%s,"key_alg":%s,' "$(json_string "$P_AUTH")" "$(json_string "$P_KEY_ALG")"
	printf '"exit_status":%s,"stdout":%s,"stderr":%s,"error":%s,"log":%s}\n' \
		"$(json_number "$P_EXIT_STATUS")" "$(json_string "$P_STDOUT")" "$(json_string "$P_STDERR")" \
		"$(json_string "$P_ERROR")" "$(json_string "$P_LOG")"
}

# Take the driver's arguments, ACTION HOST PORT USER [ARG...], into P_* and
# ARG1/ARG2, and check the password is set. Exits 2 on a malformed call.
probe_args() {
	P_ACTION=$1 P_HOST=$2 P_PORT=$3 P_USER=$4
	ARG1=$5 ARG2=$6
	case "$P_ACTION:$#" in
	put:6 | exec:5 | shell:4) ;;
	*)
		echo "usage: $0 put HOST PORT USER LOCAL REMOTE | exec HOST PORT USER COMMAND | shell HOST PORT USER" >&2
		exit 2
		;;
	esac
	# SFTP_PROBE_KEY names a private key in OpenSSH's format to sign in
	# with, alone; PROBE_KEY_PEM is the same key as PEM ($SFTP_PROBE_KEY.pem)
	# for clients that read only that, empty where there is none (Ed25519).
	PROBE_KEY=${SFTP_PROBE_KEY:-} PROBE_KEY_PEM=
	if [ -n "$PROBE_KEY" ]; then
		if [ ! -r "$PROBE_KEY" ]; then
			echo "$0: cannot read SFTP_PROBE_KEY $PROBE_KEY" >&2
			exit 2
		fi
		[ -r "$PROBE_KEY.pem" ] && PROBE_KEY_PEM=$PROBE_KEY.pem
		P_AUTH=publickey
	elif [ -z "${SFTP_PROBE_PASSWORD+x}" ]; then
		echo "$0: set SFTP_PROBE_PASSWORD or SFTP_PROBE_KEY" >&2
		exit 2
	else
		P_AUTH=password
	fi
	P_STAGE=connect
	PROBE_TMP=$(mktemp -d) || exit 2
	trap 'rm -rf "$PROBE_TMP"' EXIT
}

# Emit the report and exit 0 when it succeeded, 1 otherwise.
probe_finish() {
	probe_emit
	[ "$P_OK" = true ]
}
