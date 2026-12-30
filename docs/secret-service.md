# platformd Secret Service

## Description

`platformd-secretd` provides the freedesktop.org Secret Service API on the user
bus. It owns `org.freedesktop.secrets` and stores secrets for applications using
libsecret or another compatible client.

The daemon provides:

- the standard Service, Collection, Item, Session, and Prompt interfaces
- plain and `dh-ietf1024-sha256-aes128-cbc-pkcs7` transport sessions
- persistent collections and items
- a volatile session collection
- optional AES-256-GCM encryption for the store
- collection lock state derived from logind and explicit Service.Lock requests
- per-item release policy evaluated by platformd-trustd
- user verification through platformd-verifyd when trustd reports missing or
  stale verification
- a read-only Varlink interface for status and item metadata

`secretctl list`, `secretctl lock`, and `secretctl unlock` resolve the
`default` alias with `ReadAlias` and fail if it is unset. They do not accept a
collection name. `secretctl list` fails if it cannot read the collection's
`Locked` property. Locking or unlocking the default collection affects all
collections.

## D-Bus interface

The service uses this object hierarchy:

```text
/org/freedesktop/secrets
/org/freedesktop/secrets/collection/default
/org/freedesktop/secrets/aliases/default
/org/freedesktop/secrets/collection/session
/org/freedesktop/secrets/aliases/session
/org/freedesktop/secrets/collection/cN
/org/freedesktop/secrets/collection/cN/iID
/org/freedesktop/secrets/session/N
/org/freedesktop/secrets/prompt/N
```

The `default` alias initially names the default collection. Aliases can be
assigned or removed with `SetAlias`. Aliases to persistent collections persist
across restarts. The `session` alias is reserved for the volatile session
collection and cannot be reassigned. An alias path exports the same Collection
interface as its canonical target.

### Session collection

The `session` collection implements `SECRET_COLLECTION_SESSION`. Its items,
labels, and aliases are held in memory and are not included in the persistent
store. Mutations do not write the store and remain available when persistent
storage is read-only. Secret Service transport sessions remain connection-bound
and do not determine the collection lifetime.

The collection is shared by the UID's ordinary logind sessions. Sessions of
class `user`, `user-early`, `user-light`, or `user-early-light` in state `active`
or `online` retain the collection. Closing sessions, greeters, and lingering
user managers do not. The last eligible session ending clears all items and
additional aliases. A new session set with no surviving session from the
previous set also clears the collection.

Daemon restart, loss of the logind bus owner, unavailable session state, and
monitor failure clear session secrets. The collection is unavailable until
logind ownership and an eligible login session are established. Failed session
monitors are recreated with a retry delay increasing from one to 30 seconds.
The collection remains unavailable until monitoring and a fresh session query
succeed. Discarded items are not restored. Persistent collections do not require
session collection availability. Existing collection locks and per-item release
policies apply to session items.

### org.freedesktop.Secret.Service

The service implements:

- `OpenSession`
- `SearchItems`
- `GetSecrets`
- `ReadAlias`
- `SetAlias`
- `CreateCollection`
- `Lock`
- `Unlock`
- `Collections`

`OpenSession` accepts `plain` and
`dh-ietf1024-sha256-aes128-cbc-pkcs7`. A session object belongs to the D-Bus
connection that created it. Another connection cannot use or close it.

`GetSecrets` returns only items that pass their local restrictions and release
policy. Policy evaluation and verification are asynchronous. A pending protected
read does not block unrelated D-Bus or Varlink requests.

All collections share one lock state. `Lock` and `Unlock` ignore unknown object
paths, and an empty object list is a no-op. Locking a known collection or item
locks the provider and returns all affected canonical collection and item
paths. Lock changes are signaled on collections, aliases, and items.

`Lock` sets the manual lock state. `Unlock` is refused while the tracked logind
session is locked. Clearing the manual lock returns a Prompt object. Prompt
authorization uses the polkit action
`io.platformd.secret1.unlock-collection`.

### org.freedesktop.Secret.Collection

Collections implement:

- `CreateItem`
- `SearchItems`
- `Delete`
- `Items`
- `Label`
- `Locked`
- `Created`
- `Modified`

The default and session collections cannot be deleted. Additional collections
and their items are persisted. Collection labels are writable; the session
collection label is not persisted. Deleted objects are unregistered and no
longer accept requests.

### org.freedesktop.Secret.Item

Items implement:

- `GetSecret`
- `SetSecret`
- `Delete`
- `Attributes`
- `Label`
- `Locked`
- `Created`
- `Modified`

The Secret structure has the D-Bus signature `(oayays)`. It contains the
transport session path, algorithm parameters, secret bytes, and content type.

### org.freedesktop.Secret.Prompt

A Prompt belongs to the D-Bus connection that requested it. `Prompt()` starts
authorization without blocking the daemon event loop. `Dismiss()` cancels a
pending authorization. A prompt is canceled and removed when its owner
disconnects.

## Release policy

Items without a `platformd.policy` attribute use the ordinary Secret Service
path and do not require platformd-trustd or platformd-verifyd.

The following `platformd.policy` values are accepted:

| Item value | trustd policy |
| --- | --- |
| `fresh-verification` | `fresh-user-verification` |
| `trusted-platform` | `local-trusted-session` |

For a protected read, the daemon:

1. validates the collection, item, transport session, D-Bus owner, caller UID,
   and item attributes
2. resolves an eligible logind session for the caller
3. asks platformd-trustd to evaluate the mapped policy for that exact session
4. releases the secret when the result is `policy-satisfied`
5. invokes platformd-verifyd only when the reason code is
   `verification-missing` or `verification-stale`
6. evaluates the same trustd policy again after successful verification
7. validates all release conditions again before replying

Protected reads, including bulk reads, and protected mutations use the
calling process's logind session. It must belong to the caller's UID, be
active and local, and have an eligible user session class. An ineligible
session is never replaced by another session. Release also requires an
unlocked session.

Only if logind reports that the process has no session (`-ENODATA`) does
the daemon select the sole eligible session for the UID. Other lookup
errors, no eligible session, and ambiguous selection deny the operation.

Processes started by the shared user service manager may have no session,
regardless of where the request originated. Locality is a property of the
selected session, not proof of the caller's location.

The trustd request has a two-second timeout. A verifyd request has a 610-second
timeout. After verifyd reports success, trustd may be queried for up to two
seconds while the verification event is recorded. The complete operation has a
615-second suspend-aware deadline, covering verifyd's configurable maximum
verification interval. The deadline is checked again before releasing protected
items, independently of timer dispatch order.

The request is canceled if its D-Bus owner disappears. It also fails if the
collection locks, the item is removed or changes policy, the transport session
changes ownership, the login session becomes ineligible, either sibling service
disappears, or a reply is malformed.

platformd-secretd does not create or cache verification freshness. trustd is the
only freshness authority. verifyd performs authentication and reports a
successful verification event to trustd.

Interactive verification uses `VerifyUserWithMessages`. The daemon displays
PAM informational and error messages through `org.freedesktop.Notifications`.
If a notification server is running, verification starts after the server
accepts an initial notification. Without a server, verification starts
without a notification. A PAM stack that requests input only through a
password agent does not require a notification server. If an informational
or error message cannot be displayed, the read is denied.
Older verifyd implementations without this method
cannot perform interactive step-up. Already-satisfied policies do not require
notification support.

Notifications contain a fixed secret-release reason and PAM module text, not
item labels, attributes, secret values, or authentication responses. Text is
bounded and displayed as a plain summary. Notifications are replaced as messages
arrive and withdrawn when the request ends. Dismissal, expiration, or loss of
the notification server cancels verification. Notification calls have a
two-second timeout and remain bound to the same server connection.

The notification interface is per-user, not per-session. Server acceptance
does not prove visibility; desktop notification settings may suppress display.
Transient and expiration hints are advisory. Notifications do not establish a
trusted display path and never collect input. Passwords and PINs continue to
use verifyd's systemd password interface. Verification through `verifyctl`
remains available when desktop notifications are unavailable.

For a bulk read containing both item policies, `local-trusted-session` is
evaluated first. It includes the requirements of `fresh-user-verification`, so
a successful result permits both groups of items. Otherwise, the weaker policy
is evaluated separately and may permit only its own items. A positive policy
result is used for the final reply and is not retained across another policy
query or verification request. Each bulk operation requests verification at
most once. On timeout, no protected items are returned.

## Protected mutation

An item carrying any `platformd.*` attribute is protected against mutation.
`SetSecret`, `Attributes` and `Label` changes, `Delete`, replace-on-create, and
collection deletion require the current item policy to be satisfied. Mutation
does not invoke verifyd. A failed or unavailable trustd query denies the mutation.
Queries are asynchronous, subject-bound, and limited to two seconds overall.
Repeated policies are evaluated once. Before committing, the daemon checks the
request owner, session, lock state, and store revision again.

`platformd.min-grade` accepts:

- `same-user-weak`
- `systemd-unit`
- `sandboxed-app`

The current caller identity source can establish only `same-user-weak`.
Requiring either stronger value therefore denies access.

Unknown policy values, duplicate platformd attributes, and malformed sibling
replies are rejected. Protected reads and mutations fail closed when an
eligible session or required service is unavailable.

## Lock state

The effective collection lock is the logical OR of:

- the `LockedHint` state of the tracked logind session
- the manual lock set by Secret Service `Lock`

A logind `Lock` request also locks the store immediately. An `Unlock` request
does not clear the desktop lock; the tracked session must report
`LockedHint=false`. Invalidation of `LockedHint` treats the session as locked
until the property is reported again. Locking cancels pending policy requests,
verification, and unlock authorization. A known graphical session whose state
cannot be read remains locked. Without a graphical session, manual locking is
available independently of logind.

Locked collections reject item creation, replacement, secret and metadata
changes, item deletion, and collection deletion with
`org.freedesktop.Secret.Error.IsLocked`. This applies independently of optional
item release policies.

A confirmed logind unlock changes only collection lock state. It does not
clear a manual lock, count as user verification, or refresh a trustd policy.

## Storage

The store is located at:

```text
$XDG_DATA_HOME/platformd-secretd/secrets
```

If `XDG_DATA_HOME` is unset, the path is below
`$HOME/.local/share/platformd-secretd`.

The store has mode 0600. Writes synchronize the temporary file, rename it, then
synchronize the containing directory. The daemon
serializes and writes the complete new state before accepting a mutation. An
unreadable, malformed, encrypted-without-key, or unsupported store makes the
daemon read-only so the existing file is not replaced.
Failure before rename preserves the previous file. Failure to synchronize the
directory after rename leaves durability uncertain; the mutation is not
acknowledged and the service exits for recovery from the visible store.

Version 3 persists item paths, collection labels, and aliases. Version 2 stores
are migrated on load. Item paths in version 2 were not persisted; migration
assigns new stable identifiers. Applications should rediscover items by
attributes. Older package versions cannot read version 3. A failed migration
leaves the service read-only.

The optional `vault-key` systemd credential must be a regular file containing
exactly 32 bytes. When present, the serialized payload is encrypted with
AES-256-GCM. Without a configured key, the payload is stored in cleartext.
An existing plaintext store is migrated before encrypted storage is reported.
`GetStatus.encrypted` describes the successfully loaded or persisted file, not
merely a loaded key. It does not identify the cipher of an unreadable store.
An empty provider has no encrypted file until its first write.
The deployment must provide protection through an encrypted home or another
storage mechanism when cleartext storage is not acceptable.

The daemon reads the credential from `$CREDENTIALS_DIRECTORY/vault-key`.
An existing credential directory without `vault-key` does not enable encryption.
If the credential is absent, `SECRETD_VAULT_KEY_FILE` can select a key file for
testing. A supplied credential takes precedence over this setting.

An inaccessible credential directory, an unreadable or malformed credential,
or failure to load an explicitly selected key file causes startup to fail.
No store is created or modified in this case.

With `--require-vault-key`, the daemon also fails to start if neither source
supplies a key. This check precedes acquisition of the D-Bus name and access
to the store. A key of the correct length need not match the existing store.
If decryption fails, the store remains read-only. See
[platformd-secretd.service(8)](../man/platformd-secretd.service.xml) for an
example using a service credential.

Owned plaintext buffers, transport keys, and the vault key are cleansed on
release. Secret-bearing D-Bus messages are marked sensitive. This does not
establish erasure of copies held by callers or other libraries. The key is locked in
memory where supported. The service unit disables core dumps and swap for the
service.

Loss of the vault key makes an encrypted store unrecoverable.

## Resource limits

The provider accepts at most 256 transport sessions and 64 prompts, with limits
of 16 sessions and 4 prompts per connection. Protected reads and mutations each
allow 32 pending requests globally and 4 per connection. Bulk requests contain
at most 4096 paths. Storage permits 65536 items, 4096 additional collections,
4096 aliases, and 4096 attributes per item.

## Varlink interface

The read-only [`io.platformd.Secret`](../src/secret/io.platformd.Secret.varlink)
interface is served at:

```text
$XDG_RUNTIME_DIR/platformd-secretd/io.platformd.Secret
```

`GetStatus()` returns:

- effective, desktop, and manual lock state
- item count
- store encryption state
- store load state, write availability, and recorded persistence error
- tracked session identifier
- detected home storage type

`storeLoaded` is true after the store was loaded successfully, or if no store
existed at startup. A failed migration preserves readable loaded items.
`storeReadOnly` is true when the daemon has disabled persistence, including
after a failed load or migration, or uncertain post-rename durability.
`storeDegraded` is true while writes are disabled, durability is uncertain, or
a persistence attempt has failed. `storeError` contains the positive Linux
errno from the failed load or most recent persistence attempt, or zero when
no failure is recorded. A successful persistence attempt clears that error.
Rejected writes while persistence is disabled retain the original error.

These fields describe recorded daemon state. `GetStatus()` does not probe the
store, permissions, available space, or filesystem health. In particular,
`storeReadOnly` being false does not guarantee that the next write will succeed.

`ListItems()` returns labels, attributes, and timestamps for items in all
collections. It never returns secret values.

Example:

```sh
varlinkctl call \
  "$XDG_RUNTIME_DIR/platformd-secretd/io.platformd.Secret" \
  io.platformd.Secret.GetStatus '{}'
```

## Limitations

The service does not isolate mutually untrusted processes running under the
same UID. D-Bus peer credentials establish the UID and PID but not a strong
application identity.

Plain Secret Service transport exposes secret bytes on the user bus. Clients
that negotiate the DH transport receive encrypted secret values on the bus, but
the 1024-bit group is fixed by the Secret Service protocol.

Local root and a compromised user session are outside the protection provided
by this service. A manually locked collection uses the desktop polkit agent and
does not provide a trusted display path.
