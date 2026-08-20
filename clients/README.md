# Local client files

Create one directory per VPN client under this directory:

```text
clients/
└── example/
    ├── example.ovpn
    ├── ca.crt
    └── client.key
```

The directory name must match the client's `name` in `clients.json`. Set `config`
to the OpenVPN profile path relative to that directory. Referenced certificate and
key files can remain relative in the source profile; the generator verifies them
and rewrites their paths in the generated copy.

Create, replace, or remove durable username/password pairs through the local user
interface. They are stored only in the logged-in user's operating-system credential
vault. This directory has no supported credential file format, and legacy `.env`
files are never read or migrated.

All `.ovpn`, `.env`, certificate, key, and generated files are local sensitive
inputs and are excluded by `.gitignore`. Do not force-add them to Git.
