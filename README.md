![platformd](docs/platformd-logo.png)

# platformd-secretd

platformd-secretd is a Secret Service provider for Linux user sessions. It
implements `org.freedesktop.secrets` and is compatible with libsecret clients.
The daemon provides persistent and session collections, tracks the logind lock
state, and may apply platform authentication policy to individual items.

The `platformd.policy` item attribute accepts:

- `fresh-verification`, evaluated by platformd-trustd as
  `fresh-user-verification`
- `trusted-platform`, evaluated by platformd-trustd as
  `local-trusted-session`

When trustd reports missing or stale verification, the daemon asks
platformd-verifyd to verify the user and then evaluates the policy again.
Unprotected items do not require either service. Protected items remain
unavailable when a required service or eligible logind session is unavailable.

`secretctl` reports provider and session state and can list, lock, or unlock the
default collection. Applications should use libsecret or `secret-tool` to store
and retrieve secrets.

## Requirements

- libsystemd 257 or newer
- OpenSSL 3.0 or newer
- Meson 1.1 or newer
- libsecret for tests
- polkit for interactive collection unlock
- platformd-trustd for protected items
- platformd-verifyd 0.1.4 or newer for reads that require user verification
- a desktop notification service to display PAM informational and error messages

## Building

```sh
meson setup build --prefix=/usr
meson compile -C build
meson test -C build
sudo meson install -C build
```

## Usage

Only one service may own `org.freedesktop.secrets` in a user session. Enable
platformd-secretd after disabling any other Secret Service provider:

```sh
systemctl --user enable --now platformd-secretd.service
```

Collections share one lock state. The session collection is kept in memory and
cleared when the last ordinary login session ends. Persistent stores are
upgraded to version 3 when loaded; earlier package versions cannot read the
upgraded format.

New persistent stores use cleartext unless a vault key is configured. Pass
`--require-vault-key` to refuse startup without a key.

See [Secret Service](docs/secret-service.md),
[platformd-secretd.service(8)](man/platformd-secretd.service.xml), and
[secretctl(1)](man/secretctl.xml).

## License

LGPL-2.1-or-later
