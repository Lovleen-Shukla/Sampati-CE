# Marketplace trust model

How a plugin gets from the marketplace registry into your instance, and what
is checked at each step. The short version: the registry is authenticated
with a detached Ed25519 signature, every archive must be served from the
source repository its listing claims, and an install only proceeds with the
exact version, commit and SHA-256 you approved on screen.

## The chain

1. **Signed registry.** The marketplace index (`registry.json`) is published
   with a detached signature next to it (`registry.json.sig`, a small JSON
   envelope: `algorithm`, `key_id`, base64 `signature`). The signed message
   is the domain prefix `sampati-marketplace-registry-v1` plus the exact
   registry bytes, so a signature made for anything else cannot be replayed
   here. Sampati fetches both files and verifies the signature **before**
   parsing or trusting any entry. A registry that was edited after signing —
   archive URL, hash and verified status changed together — fails
   verification and is rejected before anything is listed or installed.
2. **Trusted keys.** Verification uses Ed25519 public keys embedded in the
   product, plus any keys the operator pins with
   `SAMPATI_MARKETPLACE_REGISTRY_PUBLIC_KEYS` (comma-separated, base64).
   Pinning any key makes a valid signature mandatory: a missing or invalid
   signature rejects the registry outright. `SAMPATI_MARKETPLACE_REQUIRE_SIGNATURE=true`
   rejects an unverifiable remote registry even before a key is pinned.
   Until a key is embedded or pinned, the registry is shown as **unsigned**
   on the plugins page and installing from it needs an explicit
   acknowledgement — it is never presented as verified.
3. **Archive bound to its source.** Each listing claims a source repository
   and a pinned commit. The archive URL must actually be served from that
   repository: for GitHub, a release asset under the approved version tag
   (`<repo>/releases/download/v<version>/...`), a source archive of the
   exact pinned commit (`<repo>/archive/<commit_sha>.tar.gz`), the matching
   `codeload.github.com` URL, or a `raw.githubusercontent.com` URL at the
   pinned commit. For other forges, the archive must live under the
   repository path on the same host. A listing whose archive points
   anywhere else is not shown as installable and cannot be installed.
4. **Approval pinning.** When you click install, the dashboard sends the
   exact version, commit SHA and archive SHA-256 you saw. The backend
   re-fetches and re-authenticates the registry, then refuses the install
   if that entry changed in between. What you approved is exactly what
   gets installed.
5. **Streamed, bounded download.** Registry, signature and archive are
   downloaded as a stream with the size limit enforced **while**
   downloading (5 MB registry, 50 MB archive), so a server that omits or
   lies about `Content-Length` cannot exhaust memory. Redirects are capped
   at five hops and every hop must stay on HTTPS; a downgrade to plain
   HTTP or any other scheme refuses the download. (GitHub release assets
   redirect to a signed storage URL over HTTPS — that stays allowed, and
   the pinned SHA-256 still decides whether the bytes are accepted.)
6. **Checksum and manifest.** The downloaded archive must match the pinned
   `artifact_sha256`, and the manifest inside it must match
   `manifest_sha256`, the plugin id and the approved version, before
   anything is written to the plugins directory.
7. **Review and revocation.** A release is only shown as reviewed when the
   registry names a reviewer and a review date for that exact version.
   Revoked versions cannot be installed, and an already-installed revoked
   version stops collecting.

The offline cache keeps the exact registry and signature bytes of the last
good fetch and re-authenticates them on every read, so an edited cache
fails the same way a tampered live registry does. A local `file://` mirror
is the operator's own choice and is labelled as such; a remote registry can
never instruct Sampati to read local files.

## Maintainer runbook: signing the registry

The private signing key is the marketplace root of trust. Keep it offline
(hardware token or encrypted backup), never commit it, and never put it in
CI secrets for a public repository workflow that untrusted pull requests can
trigger.

```bash
# One time: generate the keypair. The private key is written to a new
# owner-only file and never printed; the public key and key id are printed.
sampati-ce marketplace-keygen --out-private-key /secure/path/registry-signing-key.txt

# Every registry change: rebuild the registry, then sign the exact bytes.
sampati-ce marketplace-sign-registry \
  --registry marketplace/registry.json \
  --private-key-file /secure/path/registry-signing-key.txt
# -> writes marketplace/registry.json.sig; publish it next to registry.json.
```

After the first signed registry is published, pin the public key for
operators with `SAMPATI_MARKETPLACE_REGISTRY_PUBLIC_KEYS=<base64 public key>`
and embed it in `TRUSTED_REGISTRY_PUBLIC_KEYS`
(`backend/crates/sampati-core/src/core/marketplace.rs`) in a release, so
every install verifies by default. Key rotation: publish signatures from
the new key, ship a release trusting both keys, then drop the old key in
the next release.

## What this does not prove

A valid signature proves the registry is the one the key holder published;
it does not prove a plugin is safe. Review status, declared permissions and
the install warnings still matter, and subprocess plugins run with the same
OS user privileges as the backend. Install only plugins you trust as code.
