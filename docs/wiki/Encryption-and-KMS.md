# Encryption and KMS

This guide covers encrypting `.dinky` databases at rest with XChaCha20-Poly1305 AEAD, managing the 2-slot `KeyEnvelope` file, sealing keys to a Linux TPM 2.0 device, and rotating data encryption keys (DEKs) with `dinky kms`.

## Minimal Working Setup

Check TPM 2.0 availability on the host:

```sh
dinky kms tpm-status
```

Initialize an encrypted database wrapped by a key file and optional recovery passphrase:

```sh
dinky kms init secret.dinky --key-file /etc/dinkydb/master.key --recovery-passphrase-file /etc/dinkydb/recovery.pass
```

Inspect the sidecar DKMS envelope:

```sh
dinky kms status secret.dinky
```

For TPM 2.0 sealing bound to PCRs `0,2,7`:

```sh
dinky kms init secret.dinky --tpm2 --pcr 0,2,7 --recovery-passphrase-file /etc/dinkydb/recovery.pass
```

## How It Works

Each encrypted page and WAL frame uses XChaCha20-Poly1305 AEAD (`AEAD_OVERHEAD` bytes per frame) keyed through HKDF from a per-database 32-byte DEK. Keys are zeroized in memory after use.

Rather than writing the raw DEK to disk, `dinkydb` stores a 2-slot `KeyEnvelope` (`DKMS`) sidecar next to the database file:

| Slot | Purpose | Supported Backends |
| :--- | :--- | :--- |
| Primary slot | Unattended runtime unlock | `tpm2-sealed` (`pcr_mask`), `systemd-cred`, `key-file`, or `external-kek` |
| Recovery slot | Disaster recovery if TPM state or primary key changes | Recovery passphrase file |

In `dinkydb.toml`, configure encryption under `[encryption]` with `enabled`, `tpm2` (`auto`, `required`, or `off`), `tpm2_pcrs`, `systemd_cred_name`, `key_file`, and `recovery_slot`.

To rotate the wrapping key offline:

```sh
dinky kms rekey secret.dinky --old-key-file /etc/dinkydb/old.key --new-key-file /etc/dinkydb/new.key --page-size 16384
```

`dinky kms rekey` rewrites encrypted frames under the new key safely; pass `--page-size` if the database uses a non-default page size.

## Common Pitfalls

Firmware or bootloader updates can change PCR `0` or `2` values and block `tpm2-sealed` unlock. Always configure a recovery slot and test it before relying on TPM sealing in production.

`dinky kms tpm-status` exits with code `1` when the TPM device path is unavailable (for example inside an unprivileged container without `/dev/tpmrm0`). Pass `--device <PATH>` if your system uses a non-default path.

## See Also

- [[Configuration and Auto-Tune|Configuration-and-AutoTune]]
- [[dinky CLI|dinky-CLI]]
- [Sync, Crypto, and KMS Reference](https://github.com/gtfostudios/dinkydb/blob/main/docs/reference/sync-crypto-kms.md)
