# Local client files

Create one directory per VPN client under this directory:

```text
clients/
└── example/
    ├── example.ovpn
    ├── ca.crt
    └── .env
```

The directory name must match the client's `name` in `clients.json`. Set `config`
to the OpenVPN profile path relative to that directory. Referenced certificate and
key files can remain relative in the source profile; the generator verifies them
and rewrites their paths in the generated copy.

Use this shape for `.env` when credentials are required:

```dotenv
OPENVPN_USER=replace-me
OPENVPN_PASSWORD=replace-me
```

All `.ovpn`, `.env`, certificate, key, and generated files are local sensitive
inputs and are excluded by `.gitignore`. Do not force-add them to Git.
