# Formal model of the PAL/3 handshake (ProVerif)

A second, independent check of the PAL/3 session handshake in `spec/v3/PAL-3.0.md`
§5.1–5.2 (Draft 0.7.x, suite `0x0004`), with the ProVerif prover. It mirrors the Tamarin
model in `../tamarin/` (same messages, key schedule, signatures, certificates, pinning and
key-reveal model, same properties). It also checks identity hiding, which the Tamarin model
does not cover, with ProVerif's observational-equivalence mode (`choice[]`).

The attacker controls the whole network: it reads, drops, changes, replays and injects any
message, and in the handshake model it can steal any identity or device key at any time.

**Carriers (Draft 0.9.0, hn2/pal-spec#194).** The network attacker above is the only carrier model. It covers C2 and also C1 (WebRTC): the models contain no DTLS, ICE or SCTP term, because §3.1 makes the C1 carrier untrusted bytes with no input to any PAL/3 key, transcript, pin or authentication. A browser-chosen DTLS that is not CNSA 2.0 therefore adds no assumption to any result below. The models were not changed in Draft 0.9.0 and were not re-run for it; the text only states what they already assume.

Tracked in hn2/pal-spec#152. Draft 0.7.8 changes found by these models: hn2/pal-spec#154
(authenticated `SEALED_HELLO`), #155 (`expected_id_R` check, multi-identity host), #156 (no
`capabilities_I` in the cleartext HELLO). Ephemeral-key and state leaks, the rekey and PSK
resumption: hn2/pal-spec#157.

## Files

| File | What it is |
|---|---|
| `pal3-handshake.pv` | Secrecy, forward secrecy, agreement, injective agreement, key confirmation, sanity queries |
| `pal3-ephemeral.pv` | The handshake with leaks of ephemeral ML-KEM secrets and of session state: exact forward secrecy, authentication under those leaks (#157) |
| `pal3-rekey.pv` | The rekey of §5.3 on top of an established session: post-compromise security, passive and active (#157) |
| `pal3-resumption.pv` | PSK resumption of §5.5: secrecy, forward secrecy, agreement, and what a stolen ticket key gives (#157) |
| `pal3-identity-hiding.pvl` | Shared library for the identity-hiding scenarios: primitives, roles, `SEALED_HELLO` |
| `pal3-identity-hiding-*.pv` | One `choice[]` equivalence scenario each (ProVerif checks one equivalence per run) |
| `pal3-identity-hiding-responder-sealed-known-nomac.pv` | Regression: the Draft 0.7.7 `SEALED_HELLO` without `hello_mac`, which attack 2 breaks |
| `run-all.sh` | Runs every model and prints the `RESULT` lines |

## Results

ProVerif 2.05 (built from source), 2026-12-07, Draft 0.7.8 models. Every query terminates; the
handshake model runs in about 6 s, the ephemeral, rekey and resumption models in a few seconds
each, all identity-hiding scenarios together in under a minute.

### Handshake (`pal3-handshake.pv`)

| Query | What it shows | Result |
|---|---|---|
| Executable | `Confirm_I && Commit_R ==> some reveal of I or R` is refuted: two honest peers complete the handshake with no key revealed, so the model is not vacuous | false (expected; trace found) |
| Secrecy + FS, initiator | `Secret_I(I,R,k)@i && attacker(k)` needs `RevealId(R)` or `RevealDev(R)` **before** `i`. Later leaks don't expose the keys | true |
| Secrecy + FS, responder | The same for the responder, with respect to the initiator it authenticated | true |
| Agreement, initiator | `Commit_I(I,R,t)` implies an earlier `Running_R(R,t)` (same transcript and keys), unless R's keys leaked before | true |
| Injective, initiator (sessions) | Two initiator sessions never accept the same transcript and keys | true |
| Injective, initiator (events) | `Commit_I(I,R,t)` happens at most once per `t` | true |
| Injective agreement, responder | Each `Commit_R(R,I,t)` matches a distinct earlier `Running_I(I,R,t)`, unless I's keys leaked before. Rules out identity misbinding (unknown key share) | true |
| Key confirmation | After READY, the responder has accepted this initiator with the same keys, unless a key of I or R leaked before | true |
| `expected_id_R` names the responder | A FINISH that identity R accepts carries R's identity digest (the responder's check, §5.2) | true |
| FINISH meant for the responder | That FINISH was sent, with that `expected_id_R` and the same keys, by the initiator, unless a key of I leaked before, also when R shares its device key with another identity on one host | true |
| Sanity: secrecy without exceptions | `Secret_I(I,R,k) && attacker(k)` is reachable | false (expected) |
| Sanity: responder agreement without exceptions | `Commit_R(R,I,t) ==> Running_I(I,R,t)` | false (expected) |
| Sanity: key confirmation without exceptions | `Confirm_I(I,R,t) ==> Commit_R(R,I,t)` | false (expected) |

All handshake queries are checked with a multi-identity host present (two identities whose
certificates certify one device key; revealing that key counts as a reveal for both). This agrees
with the Tamarin results in `../tamarin/README.md`.

### Ephemeral-key and state leaks (`pal3-ephemeral.pv`)

The full handshake of `pal3-handshake.pv`, where the attacker can also reveal, for any session
and at any time, the initiator's ephemeral decapsulation key `dk_I`, the responder's ML-KEM
shared secret `ss`, and after READY the session state (`prk_0`, `exporter_secret_0`, record
keys). Runs in about a second.

| Query | What it shows | Result |
|---|---|---|
| Executable | An honest handshake completes with nothing revealed | false (expected; trace found) |
| Secrecy, initiator | The keys leak only through this session's `dk_I`, `ss` or state, or a key of the pinned responder revealed before acceptance | true |
| Secrecy, responder | The same for the responder | true |
| Sanity: no ephemeral exceptions | One ML-KEM secret carries the whole session: a leaked `dk_I` or `ss` exposes it, even to a passive attacker | false (expected) |
| Agreement, initiator | Holds under every ephemeral and state leak; only the responder's long-term keys are exceptions | true |
| Injective agreement, responder | Holds under every ephemeral and state leak; only the initiator's long-term keys are exceptions | true |

So: **forward secrecy** against later theft of identity and device keys (also `pal3-handshake.pv`),
no protection of a session whose own ephemeral secret leaks, and **key-compromise impersonation
resistance**: a peer whose own long-term keys are stolen still cannot be fooled about who the
other peer is, because the queries list only the other peer's keys as exceptions.

### Rekey (`pal3-rekey.pv`)

The full handshake is abstracted: an established session is fresh epoch-0 secrets shared by
the two peers, which the two models above prove (a model with the handshake underneath ran
out of memory, because the nested transcripts make the terms very large). The session initiator
runs one rekey as in §5.3. The attacker can reveal the epoch-0 state of any session at any
time, and the rekey initiator's ephemeral key.

| Query | What it shows | Result |
|---|---|---|
| Executable | An honest rekey completes | false (expected; trace found) |
| Epoch-1 secrecy, initiator and responder | The epoch-1 keys leak only if the epoch-0 state leaked **before** the rekey, or if the state and the rekey ephemeral key both leaked | true |
| Sanity: state before the rekey is not an exception | An active attacker that holds the epoch-0 keys replaces `mlkem_ek'` in `rekey_init` and learns the epoch-1 keys | false (expected; trace found) |
| Passive post-compromise security | The epoch-0 state is revealed before the rekey, the attacker reads but does not change the rekey: the epoch-1 keys stay secret | true |

This is exactly the statement in §5.3: the rekey restores secrecy against an attacker that
obtained the keys and then only observes, not against one that stays active.

### PSK resumption (`pal3-resumption.pv`)

The original full handshake is abstracted as above: an honest initiator holds a fresh
resumption secret and the ticket its responder sealed under its ticket key. The attacker can
reveal each responder's ticket key, the resumption secret of an original session, and the
ephemeral ML-KEM secrets of a resumed session. Each initiator presents a ticket once.

| Query | What it shows | Result |
|---|---|---|
| Executable | An honest resumption completes | false (expected; trace found) |
| Secrecy, initiator and responder | A resumed session leaks only through its own ephemeral secret, or the ticket key or resumption secret revealed **before** it. A ticket key or resumption secret stolen afterwards does not expose it (forward secrecy) | true |
| Agreement, initiator and responder | Each side agrees with the peer of the original session, unless the ticket key or the resumption secret leaked before | true |
| Sanity: no ticket-key exception (secrecy, initiator) | Whoever holds the ticket key opens the ticket in a HELLO, learns the resumption secret and answers as the responder | false (expected; trace found) |
| Sanity: no ticket-key exception (agreement, initiator) | A stolen ticket key lets the attacker impersonate the **responder** to the initiator | false (expected; trace found) |
| Sanity: no ticket-key exception (agreement, responder) | A stolen ticket key also lets the attacker impersonate an **initiator** to that responder: it can open any ticket it sees, or seal its own naming any initiator whose certificate the responder caches | false (expected; trace found) |

After a ticket-key compromise, therefore: no past session is exposed, but until the responder
stops accepting that key (§5.5: tickets live at most 24 hours, and a key is accepted while
current and for one more rotation period) the attacker can resume as the responder towards
initiators that present such tickets and as any cached initiator towards the responder. §5.5
calls the ticket key "as sensitive as a device signing key for the ticket lifetime"; the model
shows the exposure runs in both directions.

### Second KEM to a responder prekey (design note, #157 item 3)

The idea: the initiator also encapsulates to a static or prekey ML-KEM key of the responder
and mixes that secret into `prk_hs`, as X3DH or Noise IK/KK do.
- **Cost:** 1,568 more bytes in HELLO (one more ML-KEM-1024 ciphertext), one encapsulation
  for the initiator and one decapsulation with a long-term or medium-term key for the responder,
  on input from an unauthenticated sender (§11.2 item 7 asks for constant time there). A
  prekey cache per contact, with the expiry and fallback rules of §4.5, on every dial.
- **Identity hiding:** it does not fix the plain-HELLO leak against anyone who holds the
  prekey's public key. Such an attacker makes the second encapsulation itself, knows both
  secrets, and derives `k_id`. It hides the responder only from attackers without that public
  key, which `SEALED_HELLO` with `hello_mac` (Draft 0.7.8) already does for every attacker
  without a pair key, and more strongly.
- **Ephemeral leaks:** it would keep a session secret when `dk_I` or `ss` leaks but the
  responder's prekey secret does not. In practice `dk_I` and `ss` live in the same process,
  for the same few milliseconds, as the session keys they produce. An attacker that reads that
  memory also reads the record keys (`RevealState`), which no KEM protects.
- **Recommendation:** not worth the size and complexity now. `SEALED_HELLO` with `hello_mac`
  covers the identity case, and the remaining gain needs an attacker that sees ephemeral secrets
  but not session keys. Revisit if a deployment keeps handshake secrets in a separate component,
  such as a hardware or enclave KEM, from the record keys.

### Identity hiding (`pal3-identity-hiding-*.pv`)

In every scenario the attacker knows the identity keys and device certificates of both
candidates and of the honest peers, but no secret key of them. It is the question "which of
two known identities is it", which is stronger than "who is it".

| Scenario | Question | Result |
|---|---|---|
| `responder-passive` | Passive observer of complete honest handshakes: responder A or B? | **true** (equivalence proved) |
| `responder-active` | Active attacker, plain `HELLO`: responder A or B? | **cannot be proved**, with a concrete distinguishing trace (attack 1, below). Draft 0.7.8 forbids plain `HELLO` for non-public responders |
| `responder-sealed` | Active attacker, responder accepts only `SEALED_HELLO` with `hello_mac`, attacker does not hold the signaling keys: A or B? | **true** |
| `responder-sealed-known` | As above, but the attacker holds the public signaling keys of A and B (any past contact does), not a pair key | **true** (Draft 0.7.8; was attack 2) |
| `responder-sealed-known-nomac` | As above, with the Draft 0.7.7 `SEALED_HELLO` that has no `hello_mac` | **cannot be proved**, with the trace of attack 2 (regression) |
| `initiator-active` | Active attacker, plain `HELLO`: initiator IA or IB dialled the pinned responder? IA and IB send **different** `capabilities_I` | **true** (Draft 0.7.8, capabilities in FINISH). With `capabilities_I` in the cleartext HELLO (Draft 0.7.7) it cannot be proved, checked on a local copy |

ProVerif proves diff-equivalence, which implies observational equivalence. When diff-equivalence
fails it prints "cannot be proved" even when it has reconstructed a trace, because a
diff-equivalence trace is not always an observational attack. The two traces below were read
and checked by hand: both distinguish the two sides for real. In `responder-active` ProVerif
first reports a spurious trace on the unsimplified biprocess (the initiator's pin test
differs between sides, but the attacker sees no difference because `sig_R` fails on both);
the trace on the simplified biprocess is the real one.

**Attack 1 (`responder-active`): anyone who sends a HELLO learns the responder identity.**
1. The attacker creates its own ML-KEM-1024 key pair `(dk_A, ek_A)` and a nonce.
2. It sends `HELLO(nonce, ek_A)` to the responder's address. No man in the middle is needed; it
   can equally replace `mlkem_ek_I` in an honest initiator's HELLO.
3. The responder encapsulates to `ek_A` and returns `ACCEPT` with `mlkem_ct` and
   `encrypted_identity_R` under `k_id`.
4. The attacker decapsulates `mlkem_ct` with `dk_A`, computes `th_hs`, `prk_hs` and `k_id`
   exactly as an initiator does (§5.2 steps 2–3), and opens `encrypted_identity_R`.
5. It reads `device_cert_R` and compares the device and identity keys with A's and B's.

`k_id` depends only on the unauthenticated ML-KEM exchange chosen by whoever sent HELLO, so
encryption under `k_id` protects the responder identity only from passive observers. In the
man-in-the-middle variant the honest initiator then aborts (`sig_R` covers the modified HELLO),
but the identity has already leaked. Spec §5.1 states this exposure ("The responder reveals
its identity to any initiator that completes the KEM"); the model confirms it.

**Attack 2 (`responder-sealed-known`, Draft 0.7.7; fixed in Draft 0.7.8): anyone holding the
responder's signaling key could confirm who it is.**
1. The attacker holds the public ML-KEM-1024 signaling key of B (from a pal code or a past contact).
2. It builds its own `SEALED_HELLO` to that key, around a HELLO with its own `ek_A`.
3. If the responder is B, it opens the sealed box and answers with `ACCEPT`; then the attacker
   reads the identity as in attack 1. If the responder is A, the box does not open and nothing
   comes back. Either way the attacker learns whether B is at this address.

`SEALED_HELLO` carries no sender authentication, so a responder cannot tell a known contact
from anyone else who holds its public signaling key before it has sent its identity.
"Accept only `SEALED_HELLO` from known contacts" (§5.1) is therefore not enforceable at the
point where the identity is revealed. Against attackers who never held the signaling key,
`SEALED_HELLO`-only mode does hide the responder (`responder-sealed` is true).

**Fix (Draft 0.7.8, hn2/pal-spec#154).** The sealed plaintext is `HELLO || hello_mac`, with
`hello_mac` an HMAC under the pair key of the two pals over the label, the ML-KEM ciphertext, the
responder identity digest and the HELLO. The responder checks it, inside the same step that opens
the box, against the pair keys of its contacts and answers nothing when it fails. In the model the
open and the MAC check are one term (`checkmac(aedec(..., kdec(...)))`), which is faithful because
the responder sends nothing between them; it also lets ProVerif see that both sides fail silently.
With the MAC, `responder-sealed-known` is proved: the signaling key alone no longer makes the
responder answer. Non-public responders must not answer a plain `HELLO` at all (§5.1), so attack 1
applies only to public responders, whose identity is not secret.

## Running it

```
proverif pal3-handshake.pv
proverif -lib pal3-identity-hiding pal3-identity-hiding-responder-active.pv   # and the other scenarios
./run-all.sh [path-to-proverif]                                               # all of them
```

From Windows with ProVerif in the dev-local WSL distro: `wsl -d dev-local -- bash -lc 'bash /mnt/c/<path-to-repo>/formal/proverif/run-all.sh ~/.local/bin/proverif'`.

## What is modelled

- **Messages:** HELLO with `nonce_I` and a fresh `mlkem_ek_I`; ACCEPT with `nonce_R`,
  `mlkem_ct` and the responder identity (device certificate, revocation version, `sig_R`)
  under `k_id`; FINISH as the first record under the initiator-to-responder key, holding
  `device_cert_I`, `expected_id_R` and `sig_I`; READY.
- **Key schedule:** `th_hs`, `prk_hs`, `k_id`, `th`, `prk_0`, and the epoch-0 directional keys of channel 0.
- **Signatures:** the signed contents of `sig_R` and `sig_I` with their labels and context strings.
- **Certificates:** the device certificate signed by the identity key.
- **Pinning:** the initiator pins the responder's identity key (from the table of honest
  identities). The responder learns the initiator's identity from its certificate and, in the
  handshake model, accepts only registered identities, as in the Tamarin model. Identities are
  named by their identity public key, so they are unique by construction.
- **Key leaks (handshake model):** each identity's identity key and device key can be
  revealed at any time, with an event. The queries use ProVerif's temporal syntax (`@i`,
  `j < i`) to state "revealed before acceptance", matching the Tamarin lemmas.
- **`SEALED_HELLO` (identity-hiding models only):** the sealed box v2 (§15.4) reduced to an
  ML-KEM-1024 encapsulation to the signaling key and an AEAD of the HELLO with aad
  `pal3-sealed-hello-v2`.

## Assumptions

Standard for symbolic analysis; the model doesn't prove the primitives.
- ML-KEM-1024 is an ideal KEM: only the holder of the decapsulation key recovers the shared
  secret, and a ciphertext does not reveal the encapsulation key it was made for.
- ML-DSA-87 is an ideal (unforgeable) signature.
- AES-256-GCM is an ideal authenticated encryption.
- SHA-384 and HKDF are ideal hash functions.
- In the identity-hiding models, both candidates send identical non-identity fields
  (extensions, revocation version), except `capabilities_I` in `initiator-active`, which differ.
  Message lengths are not visible in a symbolic model; Draft 0.7.8 fixes the HELLO at 2,048 bytes
  so that its length carries nothing.

## Not covered

- Cookies and proof of work (§5.4), revocation and clocks, channels 1–3, and suite negotiation
  (one suite exists). `SEALED_HELLO` appears only in the identity-hiding models.
- The rekey and resumption models abstract the full handshake (see above); simultaneous rekey,
  several rekeys in a row, the epoch limits, the C2 packet keys, the ticket lifetime, key
  rotation and the responder's used-ticket cache. The three #157 models are cross-checked in
  Tamarin (hn2/pal-spec#159, `../tamarin/README.md`): every lemma agrees; three secrecy lemmas need its goal-ranking oracle.
- Fingerprinting through the remaining cleartext fields: the cookie, `psk_ticket` /
  `psk_binder` in HELLO (a ticket is single-use on both sides in Draft 0.7.8), and timing.
- The responder side of the `SEALED_HELLO` contact binding (FINISH must come from the contact
  whose pair key verified `hello_mac`) is in the spec, not in the identity-hiding models.
- The `SEALED_HELLO` `timestamp_ms`, its ±5 minute window and the replay cache (no clocks or
  state in the model). A replayed honest `SEALED_HELLO` gets the same answer on both sides of
  each scenario, so it cannot distinguish them; the spec bounds replays to one per record.
- Presence at an address. Both sides of every scenario run a responder at the address, so the
  models show which identity is hidden, not whether something listens there. The carrier-level
  cookie challenge (§5.4) answers before any `SEALED_HELLO` is opened and shows presence; spec
  Draft 0.7.10 states this as an accepted exception (hn2/pal-spec#162).
- A multi-identity host with one pair key per identity, and its choice of identity by the
  signaling key that opened the record.
- `expected_id_R names the responder` is immediate from the responder's equality check; the
  informative query is "FINISH meant for the responder".
- Identity hiding of the initiator against the responder itself (it learns the initiator by design).
- The implementation. A correct design can still be coded wrongly.
- The secrecy and agreement queries do not depend on the `expected_id_R` check, because `sig_I`
  covers ACCEPT and with it the responder identity; the check is defence in depth for
  multi-identity hosts.

## What this result means

Two independent provers, Tamarin and ProVerif, agree that the handshake design meets its
secrecy, forward-secrecy, agreement and key-confirmation properties under the stated
assumptions. ProVerif further shows key-compromise impersonation resistance, the exact effect of
ephemeral and state leaks, passive-only post-compromise security of the rekey, and forward
secrecy of resumption with a two-way impersonation window after a ticket-key theft. Identity hiding holds against passive observers for both peers, and against
active attackers for the initiator, also when initiators differ in capabilities. With Draft
0.7.8 a non-public responder hides its identity from active attackers too, including former
contacts and anyone else who holds its public signaling key but no current pair key; a
responder that answers plain `HELLO` (a public one) reveals its identity to any sender. This is
evidence anyone can re-run, not an audit.
