# OpenVPN patches for the `azure` image

These are OpenP2S's two OpenVPN patches, copied byte for byte from OpenP2S
`v0.3.0` (commit `98598bd70a75ab9d86e899ef2598307afff5e2e9`), file
`patches/2.7.8/`. OpenP2S measured them against a live Azure point-to-site gateway
and maintains them for each OpenVPN release it supports. Like OpenVPN itself, they
are licensed GPL-2.0-only. They are compiled into the image's OpenVPN only; no
TunnelBoard code includes them.

| File | OpenP2S file | SHA-256 |
| --- | --- | --- |
| `0001-long-credentials.patch` | `long-credentials.patch` | `a0a934656b95c9f5d1b6ee0900a1f0e925cadf005d37064f83d639ddeb5279a4` |
| `0002-experimental-azure-compat.patch` | `experimental-azure-compat.patch` | `8ecbbe3e2e720924b68324cf6ee0e759a19c115c4c67d27ef9d47222d2864c80` |

The Dockerfile checks both checksums before applying the patches with `--fuzz=0`.
These are the values in OpenP2S's `patches/manifest`.

- `0001-long-credentials.patch` raises `USER_PASS_LEN` to 8192 and
  `TLS_CHANNEL_BUF_SIZE` to 16384, so the Entra access token, which is the OpenVPN
  password, is neither truncated nor too large for the key-method-2 message.
- `0002-experimental-azure-compat.patch` adds the `--experimental-azure-compat`
  option, which sends Azure's OCC options string and peer-info. Nothing changes
  unless a configuration names the option. The driver does not set it, and the
  generated configuration accepts no imported directive.

The management interface's single-line form limits a parameter to 256 bytes. The
agent therefore sends the token in OpenVPN 2.7.2's multi-line base64 form
(`version 5`, then `password "Auth"`, then base64 lines and `END`). That is why
the earlier local patches to `OPTION_PARM_SIZE` and the management command buffer
are no longer needed.

To move to a newer OpenVPN, take the patches OpenP2S publishes for that release,
update the checksums here and in the Dockerfile, and repeat the live acceptance.
