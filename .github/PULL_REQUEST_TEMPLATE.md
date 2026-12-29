## Summary

<!-- What behaviour changes, and why. Describe the before and the after. -->

Closes #

## Invariants

<!-- Mark the ones your change touches and explain how each is preserved. -->

- [ ] Connection isolation: one container and one isolated network per connection
- [ ] Loopback-only exposure of SOCKS5 endpoints and of the local application
- [ ] Kill switch and healthy-only-after-established driver reporting
- [ ] Credential handling: stdin or protected descriptor, native vault, no plaintext fallback
- [ ] Pinned sing-box: no runtime download, compilation, `PATH` discovery, or host adoption
- [ ] Driver images never pulled as a startup fallback
- [ ] Privileged operations only through the routing service; no administrator credentials in the application
- [ ] Desktop shell imports no HTTP application framework and exposes no API listener
- [ ] None of the above

## Validation

<!-- List what you ran and paste the outcome. State explicitly what you could not run and why. -->

- [ ] `python3 -m unittest discover -s tests -v` or the focused modules: <!-- which -->
- [ ] `python3 -m py_compile tunnelboard.py`
- [ ] `python3 tunnelboard.py gen --skip-host-checks`
- [ ] `npm run check`, `npm test`, `npm run build` in `web/`
- [ ] `python scripts/build-desktop.py --unsigned`
- [ ] Not applicable

Automated validation must not start a VPN container, install system files, restart
services, alter host routes, or create a TUN interface.

## Checklist

- [ ] No real customer, employer, or gateway identifier appears in the diff, the
      commit messages, or the branch name; examples use `customer-a` and
      IANA-reserved example domains
- [ ] No profile, certificate, private key, `.env` file, database, or generated
      artifact is tracked; no ignore rule was bypassed
- [ ] Commits are atomic and written in English in the imperative mood
- [ ] Documentation, templates, tests, and `clients.example.json` were updated together
      if a generated field changed
- [ ] This is not a fix for an undisclosed vulnerability (those go through
      [SECURITY.md](../SECURITY.md) first)
