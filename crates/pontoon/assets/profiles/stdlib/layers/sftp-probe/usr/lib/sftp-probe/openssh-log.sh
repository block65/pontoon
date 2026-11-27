# Read what OpenSSH's ssh negotiated from its LogLevel=DEBUG2 log, $1, into
# P_KEX P_HOST_KEY P_CIPHER P_MAC P_FINGERPRINT and P_STAGE; sourced by the
# drivers whose transport is OpenSSH's ssh. Busybox 1.22 and newer.
openssh_log() {
	log=$1
	# What the client negotiated, in the words each OpenSSH logs it in:
	#   7.3 on:  kex: algorithm: K / kex: host key algorithm: H /
	#            kex: client->server cipher: C MAC: M compression: none
	#   older:   kex: client->server C M none, and its own KEXINIT lists and
	#            the server's as kex_parse_kexinit lines, kex first, host key
	#            second, ten a side, from which the kex and host key
	#            algorithms are the client's first that the server offers.
	P_KEX=$(sed -n 's/^debug1: kex: algorithm: //p' "$log" | head -n 1)
	P_HOST_KEY=$(sed -n 's/^debug1: kex: host key algorithm: //p' "$log" | head -n 1)
	P_CIPHER=$(sed -n 's/^debug1: kex: client->server cipher: \([^ ]*\) MAC: \([^ ]*\).*/\1/p' "$log" | head -n 1)
	P_MAC=$(sed -n 's/^debug1: kex: client->server cipher: \([^ ]*\) MAC: \([^ ]*\).*/\2/p' "$log" | head -n 1)
	if [ -z "$P_CIPHER" ]; then
		P_CIPHER=$(sed -n 's/^debug1: kex: client->server \([^ ]*\) \([^ ]*\) .*/\1/p' "$log" | head -n 1)
		P_MAC=$(sed -n 's/^debug1: kex: client->server \([^ ]*\) \([^ ]*\) .*/\2/p' "$log" | head -n 1)
	fi
	# The client's first algorithm in list $1 (1 kex, 2 host key) the server offers.
	agreed() {
		sed -n 's/^debug2: kex_parse_kexinit: //p' "$log" | awk -v n="$1" '
			NR == n { split($0, mine, ",") }
			NR == n + 12 { split($0, theirs, ","); for (i in theirs) offered[theirs[i]] = 1 }
			END {
				for (i = 1; i in mine; i++) if (mine[i] in offered) { print mine[i]; exit }
			}'
	}
	[ -z "$P_KEX" ] && P_KEX=$(agreed 1)
	[ -z "$P_HOST_KEY" ] && P_HOST_KEY=$(agreed 2)
	key=$(sed -n 's/^debug1: Server host key: //p' "$log" | head -n 1)
	P_FINGERPRINT=${key#* }
	[ "$P_MAC" = '<implicit>' ] && P_MAC=

	# The signature algorithm a key signed in with, which OpenSSH 8.x on logs
	# at DEBUG3 ("sign_and_send_pubkey: signing using rsa-sha2-512 ...").
	P_KEY_ALG=$(sed -n 's/^debug3: sign_and_send_pubkey: signing using \([^ ]*\) .*/\1/p' "$log" | tail -n 1)
	grep -Eq 'Remote protocol version|Local version string' "$log" && P_STAGE=handshake
	grep -Eq 'SSH2_MSG_SERVICE_ACCEPT received|Authentications that can continue' "$log" && P_STAGE=auth
	grep -Eq 'Authentication succeeded|^Authenticated to ' "$log" && P_STAGE=session
}
