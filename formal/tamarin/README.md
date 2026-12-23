# Formal model of the PAL/3 handshake (Tamarin)

`pal3-handshake.spthy` is a symbolic model of the PAL/3 session handshake in
`spec/v3/PAL-3.0.md` §5.1–5.2 (Draft 0.7.x, suite `0x0004`). The Tamarin prover checks
it against an attacker who controls the whole network: the attacker reads, drops, changes,
replays and injects any message, and can steal long-term keys.

**Carriers (Draft 0.9.0, hn2/pal-spec#194).** The network attacker above is the only carrier model. It covers C2 and also C1 (WebRTC): the models contain no DTLS, ICE or SCTP term, because §3.1 makes the C1 carrier untrusted bytes with no input to any PAL/3 key, transcript, pin or authentication. A browser-chosen DTLS that is not CNSA 2.0 therefore adds no assumption to any result below. The models were not changed in Draft 0.9.0; they were re-run on Draft 0.9.8 (below).

Tracked in hn2/pal-spec#148. Draft 0.7.8 additions (the responder's `expected_id_R` check and a
multi-identity host) in hn2/pal-spec#155.

Cross-checked with ProVerif 2.05 in `../proverif/` (hn2/pal-spec#152), which also checks identity hiding.
The leak, rekey and resumption models of ProVerif (hn2/pal-spec#157) are cross-checked here in hn2/pal-spec#159 (see "Leaks, rekey and resumption" below).

## Re-run on Draft 0.9.8 (hn2/pal-spec#228)

Tamarin 1.12.0, Maude 3.2, 2026-12-22, one lemma at a time with `+RTS -N1 -M12g -RTS`, on a
20-core WSL2 machine. The model files are unchanged. The changes to section 5 since the last run
(channel 4 with `dgram.v1`, the C2 packet count as a rekey trigger, replay-cache limits, wording)
add no message and no key input to what the models cover. The new C2 packet keys, channel 4 and
the replay cache are themselves not modelled. Draft 0.9.9 changes
only 5.4 (address validation and denial of service) in section 5, which the models do not cover,
so these results also hold for it.

The `sanity_*` lemmas drop the key-leak exceptions and are expected to be falsified. The times
below replace those in the older tables further down, which are kept for the notes on heuristics.

| Model | Lemma | Result | Time |
|---|---|---|---|
| `pal3-handshake` | `executable` | verified (13 steps) | 21 s |
| `pal3-handshake` | `secrecy_initiator_pfs` | verified (814 steps) | 140 s |
| `pal3-handshake` | `secrecy_responder_pfs` | verified (589 steps) | 153 s |
| `pal3-handshake` | `agreement_initiator` | verified (425 steps) | 52 s |
| `pal3-handshake` | `injective_initiator` | verified (76 steps) | 8 s |
| `pal3-handshake` | `injective_agreement_responder` | verified (506 steps) | 100 s |
| `pal3-handshake` | `key_confirmation_initiator` | verified (569 steps) | 114 s |
| `pal3-handshake` | `finish_names_responder` | verified (2 steps) | 1 s |
| `pal3-handshake` | `finish_meant_for_responder` | verified (290 steps) | 66 s |
| `pal3-handshake` | `sanity_secrecy_without_exception` | falsified, attack trace (27 steps) | 685 s |
| `pal3-ephemeral` | `executable` | verified (16 steps) | 3 s |
| `pal3-ephemeral` | `secrecy_initiator` | verified (922 steps) | 135 s |
| `pal3-ephemeral` | `agreement_initiator` | verified (39 steps) | 6 s |
| `pal3-ephemeral` | `injective_agreement_responder` | verified (37 steps) | 7 s |
| `pal3-ephemeral` | `sanity_secrecy_without_ephemeral_exception` | falsified, attack trace (18 steps) | 32 s |
| `pal3-ephemeral` | `secrecy_responder` | verified (108 steps) | 17 s |
| `pal3-rekey` | `executable` | verified (6 steps) | 1 s |
| `pal3-rekey` | `epoch1_secrecy_initiator` | verified (19 steps) | < 1 s |
| `pal3-rekey` | `epoch1_secrecy_responder` | verified (19 steps) | < 1 s |
| `pal3-rekey` | `passive_post_compromise` | verified (7 steps) | 1 s |
| `pal3-rekey` | `passive_rekey_after_state_leak` | verified (4 steps) | < 1 s |
| `pal3-rekey` | `sanity_active_rekey_after_state_leak` | falsified, attack trace (14 steps) | 1 s |
| `pal3-rekey-full` | `executable` | verified (13 steps) | 7 s |
| `pal3-rekey-full` | `passive_post_compromise` | verified (129 steps) | 40 s |
| `pal3-rekey-full` | `passive_rekey_after_state_leak` | verified (11 steps) | 14 s |
| `pal3-rekey-full` | `sanity_active_rekey_after_state_leak` | falsified, attack trace (22 steps) | 555 s |
| `pal3-rekey-full` | `epoch1_secrecy_initiator` | verified (365 steps) | 86 s |
| `pal3-rekey-full` | `epoch1_secrecy_responder` | verified (199 steps) | 54 s |
| `pal3-resumption` | `executable` | verified (14 steps) | 3 s |
| `pal3-resumption` | `resumed_secrecy_initiator` | verified (80 steps) | 10 s |
| `pal3-resumption` | `resumed_secrecy_responder` | verified (22 steps) | 5 s |
| `pal3-resumption` | `resumed_agreement_initiator` | verified (27 steps) | 3 s |
| `pal3-resumption` | `resumed_agreement_responder` | verified (25 steps) | 5 s |
| `pal3-resumption` | `sanity_secrecy_initiator_without_ticket_key_exception` | falsified, attack trace (28 steps) | 16 s |
| `pal3-resumption` | `sanity_agreement_initiator_without_ticket_key_exception` | falsified, attack trace (16 steps) | 9 s |
| `pal3-resumption` | `sanity_agreement_responder_without_ticket_key_exception` | falsified, attack trace (23 steps) | 12 s |
| `pal3-handshake` | `sanity_agreement_without_exception` | **no result**: stopped after 120 min, and after 25 min with `oracle.py` | n/a |

The lemma without a result is not a security property: it asks for an attack on responder agreement
once a key has leaked. ProVerif finds that attack on its matching model (`../proverif/README.md`,
"Sanity: responder agreement without exceptions"), and Tamarin found it on the Draft 0.7.7 model,
before the multi-identity host was added.

## Results

Tamarin 1.12.0, Maude 3.2, 2026-12-07, Draft 0.7.8 model. All nine lemmas are proved automatically
in about 8 minutes (the multi-identity host makes the search larger; the Draft 0.7.7 model took
under a minute).

| Lemma | What it shows | Result |
|---|---|---|
| `executable` | Two honest peers complete the handshake, so the model is not vacuous | verified |
| `secrecy_initiator_pfs` | The initiator's session keys stay secret unless the pinned responder's identity or device key leaked **before** the handshake. Later leaks don't expose them (forward secrecy) | verified |
| `secrecy_responder_pfs` | The same for the responder, with respect to the initiator it authenticated | verified |
| `agreement_initiator` | When the initiator accepts, the pinned responder ran with the same transcript and keys | verified |
| `injective_initiator` | An initiator never accepts the same session twice | verified |
| `injective_agreement_responder` | When the responder accepts initiator I, I really ran with this responder, the same transcript and the same keys, exactly once. This rules out identity misbinding (unknown key share) | verified |
| `key_confirmation_initiator` | After READY, the responder has accepted this initiator with the same keys | verified |
| `finish_names_responder` | A FINISH that identity R accepts carries R's identity digest in `expected_id_R` (the responder's check, §5.2) | verified |
| `finish_meant_for_responder` | That FINISH was sent, with that `expected_id_R` and the same keys, by the initiator R authenticated, also when R shares its device key with another identity on one host | verified |

All lemmas hold with the multi-identity host present: it registers two identities whose device
certificates certify one device key, answering at one address; revealing that key counts as a
device-key reveal for both identities.

Sanity check: run with `-DSANITY` and two extra lemmas drop the key-leak exceptions. On the
Draft 0.7.7 model both are **falsified** with an attack trace, which shows the modelled attacker
is strong enough to break the properties once a peer's keys leak. On the Draft 0.7.8 model (with
the multi-identity host) the automatic attack search did not finish within 25 minutes on
2026-12-07 (see the Draft 0.9.8 re-run above for the current result); the matching ProVerif sanity queries in `../proverif/` are false with traces on the
Draft 0.7.8 model.

## Leaks, rekey and resumption (hn2/pal-spec#159)

Four more models, the Tamarin counterparts of `../proverif/pal3-ephemeral.pv`, `pal3-rekey.pv` and
`pal3-resumption.pv` (hn2/pal-spec#157), with the same reveal rules and the same lemmas. Tamarin
1.12.0, Maude 3.2, Draft 0.7.13, 2026-12-08; one thread and a 4 GB heap per lemma unless noted, on
a 20-core WSL2 machine. Sanity lemmas run with `-DSANITY`. The `executable` lemmas run with
`-DEXEC`, which adds a restriction that no reveal rule fires (this prunes the search far better
than the same guard inside the lemma).

| File | What it models | Underneath |
|---|---|---|
| `pal3-core.spthy` | Shared part: primitives, restrictions, single-device identities, the full handshake of 5.1-5.2, the reveal rules `RevealEphI`, `RevealEphR` and `RevealState` | (included by the ephemeral and `-full` files) |
| `pal3-ephemeral.spthy` | Leaks of ephemeral ML-KEM secrets and of the epoch-0 state | the full handshake |
| `pal3-rekey.spthy` | Rekey (5.3) with `RevealState`, `RevealEph1` | abstracted handshake (composition assumption, as in ProVerif) |
| `pal3-rekey-full.spthy` | The same rekey | the full handshake |
| `pal3-resumption.spthy` | PSK resumption (5.5) with `RevealTicketKey`, `RevealState`, `RevealEphI2`, `RevealEphR2` | abstracted original session (composition assumption, as in ProVerif) |

The multi-identity host of `pal3-handshake.spthy` is not in these models, as in the ProVerif ones.

Every lemma agrees with the ProVerif result in `../proverif/README.md`. Three needed the goal-ranking oracle `oracle.py` to finish (see below).

**`pal3-ephemeral.spthy`** (full handshake)

| Lemma | ProVerif | Tamarin | Time |
|---|---|---|---|
| `executable` (nothing revealed) | query false (a run exists) | verified: an exists-trace is found | 5 s |
| `secrecy_initiator` | true | verified (922 steps) | 291 s |
| `secrecy_responder` | true | verified (108 steps) with `oracle.py`; without it the default heuristic exhausted 4 GB after 25 min and a 16 GB run was still searching after 45 min (hn2/pal-spec#171) | 24 s |
| `agreement_initiator` | true | verified | 8 s |
| `injective_agreement_responder` | true | verified | 9 s |
| `sanity_secrecy_without_ephemeral_exception` | false | falsified, attack trace of 18 steps | 45 s |

**`pal3-rekey.spthy`** (abstracted handshake)

| Lemma | ProVerif | Tamarin | Time |
|---|---|---|---|
| `executable` | query false (a run exists) | verified: an exists-trace is found | 1 s |
| `epoch1_secrecy_initiator`, `epoch1_secrecy_responder` | true | verified | 1 s each |
| `passive_post_compromise` | true | verified | 1 s |
| `passive_rekey_after_state_leak` (non-vacuity) | n/a | verified | 1 s |
| `sanity_active_rekey_after_state_leak` | false | falsified, trace of 14 steps | 1 s |

**`pal3-rekey-full.spthy`** (full handshake underneath, so no composition assumption):
`executable` (11 s), `passive_post_compromise` (53 s, 129 steps) and `passive_rekey_after_state_leak`
(21 s) are verified with the default heuristic. The two epoch-1 secrecy lemmas are verified with
`oracle.py` (hn2/pal-spec#171): `epoch1_secrecy_initiator` in 110 s (365 steps) and
`epoch1_secrecy_responder` in 72 s (199 steps). Without the oracle they exhausted 4 GB (36 and 29
min) and a 16 GB run of the responder lemma was stopped after 9 min.

**`pal3-resumption.spthy`** (abstracted original session)

| Lemma | ProVerif | Tamarin | Time |
|---|---|---|---|
| `executable` | query false (a run exists) | verified | 6 s |
| `resumed_secrecy_initiator`, `resumed_secrecy_responder` | true | verified | 16 s, 8 s |
| `resumed_agreement_initiator`, `resumed_agreement_responder` | true | verified | 7 s, 8 s |
| `sanity_secrecy_initiator_without_ticket_key_exception` | false | falsified, trace of 28 steps | < 1 min |
| `sanity_agreement_initiator_without_ticket_key_exception` | false | falsified, trace of 16 steps | < 1 min |
| `sanity_agreement_responder_without_ticket_key_exception` | false | falsified, trace of 23 steps | < 1 min |

Resumption was first modelled with the full handshake underneath. All five lemmas, including
`executable`, ran out of the 4 GB heap after 16 to 22 minutes (the logs of that attempt were lost in a WSL crash), so the final model abstracts the
original session like ProVerif does: its result is a fresh resumption secret and a ticket sealed
under the responder's ticket key, and every leak of the original session is `RevealState`. The
three sanity lemmas show what the ticket key buys an attacker: it can impersonate the responder to
the initiator and the initiator to the responder.

"Executable" has opposite polarity in the two tools: ProVerif states it as a query that is
expected to fail (the counter-example is a successful run), Tamarin as an exists-trace lemma that
is expected to hold. Same meaning.

Running them (WSL, `tamarin-prover` 1.12.0; `#include "pal3-core.spthy"` is resolved relative to the file):

```
tamarin-prover --derivcheck-timeout=0 -DEXEC --prove=executable pal3-ephemeral.spthy
tamarin-prover --derivcheck-timeout=0 --prove=secrecy_initiator pal3-ephemeral.spthy
tamarin-prover --derivcheck-timeout=0 -DSANITY --prove=sanity_secrecy_without_ephemeral_exception pal3-ephemeral.spthy
```

The three lemmas that exhausted memory with the default heuristic (`secrecy_responder` of
`pal3-ephemeral.spthy`, `epoch1_secrecy_initiator` and `epoch1_secrecy_responder` of
`pal3-rekey-full.spthy`) are proved with the goal-ranking oracle `oracle.py`:

```
tamarin-prover --derivcheck-timeout=0 --heuristic=O --oraclename=oracle.py --prove=secrecy_responder pal3-ephemeral.spthy
tamarin-prover --derivcheck-timeout=0 --heuristic=O --oraclename=oracle.py --prove=epoch1_secrecy_initiator pal3-rekey-full.spthy
tamarin-prover --derivcheck-timeout=0 --heuristic=O --oraclename=oracle.py --prove=epoch1_secrecy_responder pal3-rekey-full.spthy
```

Why it works: the responder accepts a HELLO built by the attacker, who then knows the ML-KEM
secret `ss` of that session, so the default ranking spends its time deducing keys from `ss`
through the key schedule. Those branches die only at the end, at the signature checks of FINISH.
The oracle ranks first the deduction goals for fresh secret values (`~ss`, `~dkI`, the
identity and device keys, `~ss1`, `~dk1`), which are dead ends unless revealed
(a revealed secret is also ranked first: the oracle does not tell), then reveal actions, then all non-deduction goals, then the other deductions by head function (key derivations, then encryptions and hashes), and the
deduction of public values (nonces, public keys) last. It does not change what is proved: it only
chooses the order in which Tamarin solves the same goals. No helper or sources lemma was needed.

Prove the secrecy lemmas one at a time, with a heap limit (`+RTS -M12g -RTS`): proving all the
lemmas of a file in one run, or several runs in parallel, exhausted memory and crashed the WSL VM.

No lemma failed that ProVerif proves, so the cross-check found no spec finding, and every lemma
of the three #157 models now has a machine-checked Tamarin result.

## Running it

```
tamarin-prover --derivcheck-timeout=0 --prove pal3-handshake.spthy
tamarin-prover --derivcheck-timeout=0 -DSANITY --prove=sanity_* pal3-handshake.spthy
```

Tamarin 1.12.0 warns that Maude 3.2 (the Ubuntu 24.04 package) is not on its supported list.
Re-running with a supported Maude (3.2.1 or later) is a cheap way to confirm these results.

## What is modelled

- **Messages:**
  - HELLO with `nonce_I` and a fresh ML-KEM-1024 key `mlkem_ek_I`
  - ACCEPT with `nonce_R`, `mlkem_ct` and the responder identity encrypted under `k_id`, holding `device_cert_R` and `sig_R`
  - FINISH as the first record under the initiator-to-responder key, holding `device_cert_I`, `expected_id_R` and `sig_I`
  - READY
- **Key schedule:** `th_hs`, `prk_hs`, `k_id`, `th`, `prk_0`, and the epoch-0 directional keys of channel 0.
- **Signatures:** the signed contents of `sig_R` and `sig_I` with their labels and context strings.
- **Certificates:** the device certificate signed by the identity key.
- **Pinning:** the initiator knows the responder's identity key, as pals do. The responder learns the initiator's identity from its certificate.
- **`expected_id_R`:** FINISH carries the identity digest of the responder the initiator authenticated, and the responder accepts FINISH only when it equals its own (Draft 0.7.8).
- **Multi-identity host:** rule `Register_MultiHost`, two identities over one device key.
- **Key leaks:** the attacker can reveal any identity key and any device key at any time. Those of third parties are always allowed, which is what lets the model find misbinding attacks.

## Assumptions

These are standard for symbolic analysis; the model doesn't prove the primitives themselves.
- ML-KEM-1024 is an ideal KEM: only the holder of the decapsulation key recovers the shared secret.
- ML-DSA-87 is an ideal (unforgeable) signature.
- AES-256-GCM is an ideal authenticated encryption.
- SHA-384 and HKDF are ideal hash functions.

## Not covered

- `SEALED_HELLO`, cookies and proof of work, extensions, revocation and clocks, channels 1–3, and suite negotiation (one suite exists).
- Identity hiding. It is an indistinguishability property and needs Tamarin's observational-equivalence mode. Here the certificates are public, so a trace property can't express it.
- The implementation. A correct design can still be coded wrongly; the code needs its own review.
- The secrecy and agreement lemmas do not depend on the `expected_id_R` check: `sig_I` covers ACCEPT and with it the responder identity. The check is defence in depth for multi-identity hosts; `finish_names_responder` states what it adds.

## What this result means

The handshake design meets the properties above under the stated assumptions. It is evidence
anyone can re-run, not an audit: it covers only the handshake, not the implementation or the
rest of the protocol.
