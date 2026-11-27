# The SSH names of the algorithms PuTTY and FileZilla's fzsftp describe in
# words ("ECDH key exchange with curve Curve25519 and hash SHA-256",
# "AES-256 SDCTR", "HMAC-SHA-256"); words with no name here are given back as
# written. Sourced by the psftp and fzsftp drivers.
kex_name() {
	case "$1" in
	*ML-KEM*768*) echo mlkem768x25519-sha256 ;;
	*NTRU*) echo sntrup761x25519-sha512 ;;
	*Curve25519*) echo curve25519-sha256 ;;
	*nistp256* | *NIST\ P-256* | *P-256*) echo ecdh-sha2-nistp256 ;;
	*nistp384* | *P-384*) echo ecdh-sha2-nistp384 ;;
	*nistp521* | *P-521*) echo ecdh-sha2-nistp521 ;;
	*'group exchange'*SHA-1* | *server-supplied*SHA-1*) echo diffie-hellman-group-exchange-sha1 ;;
	*'group exchange'*SHA-256* | *server-supplied*SHA-256*) echo diffie-hellman-group-exchange-sha256 ;;
	*group14*SHA-256* | *2048-bit*SHA-256*) echo diffie-hellman-group14-sha256 ;;
	*group14*SHA-1* | *2048-bit*SHA-1*) echo diffie-hellman-group14-sha1 ;;
	*group1*SHA-1* | *1024-bit*SHA-1*) echo diffie-hellman-group1-sha1 ;;
	*group16* | *4096-bit*) echo diffie-hellman-group16-sha512 ;;
	*group18* | *8192-bit*) echo diffie-hellman-group18-sha512 ;;
	*) echo "$1" ;;
	esac
}
cipher_name() {
	case "$1" in
	*ChaCha20*) echo chacha20-poly1305@openssh.com ;;
	*AES-256*GCM*) echo aes256-gcm@openssh.com ;;
	*AES-128*GCM*) echo aes128-gcm@openssh.com ;;
	*AES-256*SDCTR*) echo aes256-ctr ;;
	*AES-192*SDCTR*) echo aes192-ctr ;;
	*AES-128*SDCTR*) echo aes128-ctr ;;
	*AES-256*CBC*) echo aes256-cbc ;;
	*AES-128*CBC*) echo aes128-cbc ;;
	*'triple-DES'*) echo 3des-cbc ;;
	*) echo "$1" ;;
	esac
}
mac_name() {
	case "$1" in
	*HMAC-SHA-512*ETM* | *HMAC-SHA-512*encrypt-then-MAC*) echo hmac-sha2-512-etm@openssh.com ;;
	*HMAC-SHA-256*ETM* | *HMAC-SHA-256*encrypt-then-MAC*) echo hmac-sha2-256-etm@openssh.com ;;
	*HMAC-SHA-512*) echo hmac-sha2-512 ;;
	*HMAC-SHA-256*) echo hmac-sha2-256 ;;
	*HMAC-SHA1*ETM* | *HMAC-SHA1*encrypt-then-MAC*) echo hmac-sha1-etm@openssh.com ;;
	*HMAC-SHA1-96*) echo hmac-sha1-96 ;;
	*HMAC-SHA1*) echo hmac-sha1 ;;
	*HMAC-MD5*) echo hmac-md5 ;;
	*) echo "$1" ;;
	esac
}
