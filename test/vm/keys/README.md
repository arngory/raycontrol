# Pinned keyrings of the VM bench

bench.sh checks every base image's checksum file with `gpgv` against a
keyring here, and refuses an image whose checksum file has no signature or
one that does not verify.

## debian-cd.gpg

The Debian CD signing key, which signs `SHA512SUMS` of Debian's images on
cdimage.debian.org:

    pub   rsa4096 2011-01-05 [SC]
          DF9B 9C49 EAA9 2984 3258  9D76 DA87 E80D 6294 BE9B
    uid   Debian CD signing key <debian-cd@lists.debian.org>
    sub   rsa4096 2011-01-05 [E]
          47A8 EA16 451B F5C9 B691  5C64 642A 5AC3 11CD 9819

Exported (export-minimal) from `/usr/share/keyrings/debian-role-keys.gpg`
of the Debian package debian-keyring, 2026-11-29. The fingerprint was
checked against two more sources the same day: the list on
https://www.debian.org/CD/verify and the key keyring.debian.org serves
(`pks/lookup?op=get&search=0xDF9B9C49EAA9298432589D76DA87E80D6294BE9B`).
It verified `SHA512SUMS.sign` of the Debian 13.8.0 netinst images
(cdimage.debian.org/debian-cd/current/amd64/iso-cd).

cloud.debian.org publishes no signature for its cloud images (trixie
`latest/` and the dated directories have `SHA512SUMS` only, checked
2026-11-29): bench.sh does not use them until there is one.

To check the file:

    gpg --homedir "$(mktemp -d)" --show-keys --with-fingerprint test/vm/keys/debian-cd.gpg
