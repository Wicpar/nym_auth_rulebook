---
title: "System rulebook: Longfellow nym_auth 0.7, item layout"
author: "Peter Altmann & Frédéric Nieto"
version: "0.1"
status: "draft"
date: "2026-12-09"
---

# System rulebook: Longfellow nym_auth 0.7, item layout

This system is a `zkp_req` system ([zkp_req](../zkp_req.md), Section 4.3). It runs on
[`longfellow-libzk-v1`](../proof_backends/longfellow-libzk-v1.md). It proves functions of the
nym_auth catalogue ([nym_auth](../nym_auth_rulebook.md)) over attestations of nym_auth version 0.7
in the item layout. Its identifier is `urn:circuits:sha256:` and the SHA-256 of its artifact. The
artifact is to be published (Section 8).

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**, **SHOULD**,
**SHOULD NOT**, **RECOMMENDED**, **MAY** and **OPTIONAL** are to be interpreted as described in
RFC 2119.

## 1. Identity

| Item | Value |
| :-- | :-- |
| Source format | `mso_mdoc` |
| Type value | `doctype_value`, any `docType` |
| Attestations | nym_auth version 0.7, in the item layout (nym_auth, Item layout) |
| Functions | `pseudonym` `ver` 1, required in every option; `age_check` |
| Circuits | `hash` over GF(2^128) and `sig` over the P-256 base field (Section 8) |
| Identifier | `urn:circuits:sha256:` and the SHA-256 of the artifact, to be published (Section 8) |

## 2. Supported requests

| `_req` item | Supported parameters |
| :-- | :-- |
| `pseudonym` | `config` `known-offender-matching-ssc`, `prf` `aes-128`, `ver` 1. |
| `age_check` | `range`, with E and C from 0000-01-01 to 9999-12-31. |

Every `verifier_id` form of nym_auth works.

An option may leave out `age_check`. The statement then takes the widest bounds (Section 4),
which every birth date passes.

This system forms no usable pair for an option ([zkp_req](../zkp_req.md), Section 1.3) when:

* the option has no `pseudonym` item;
* `pseudonym.config` is another configuration;
* `pseudonym.prf` is another pseudorandom function.

The circuits read credentials in the item layout (nym_auth, Item layout) with these properties:

* `issuerAuth` is a `COSE_Sign1` with ES256, and the Document Signer key is a P-256 key.
* The device key is a P-256 key.
* The issuer's `Sig_structure` S has at most L_S,max bytes.
* The `bsc` item and the `psc` item have at most L_I,max bytes each.

L_S,max and L_I,max are to be published with the artifact (Section 8). The Wallet rejects any
other credential with `credential_form`.

These names hold in the rest of this document:

* S is the issuer's `Sig_structure` `["Signature1", protected, h'', payload]` (RFC 9052,
  Section 4.4). `protected` and `payload` are those of `issuerAuth`. The MSO lies inside
  `payload`.
* I_b and I_p are the `IssuerSignedItemBytes` of the `bsc` and `psc` items, as `IssuerSigned`
  holds them.
* h(t, n) is any head of major type t with argument n (RFC 8949, Section 3). The argument sits in
  the initial byte, or in 1, 2, 4 or 8 following bytes.
* `'text'` is the ASCII bytes of text, and `‖` joins bytes.

## 3. Prover-supplied values

| Name in `inputs` | CBOR type | Meaning |
| :-- | :-- | :-- |
| `issuer_key_set` | `[ bstr ]`, exactly one element | The DER X.509 Document Signer certificate of the credential's `x5chain` (Section 6). |
| `proof_time` | `tdate` (`#6.0`), in the form of `proof_time` (nym_auth, Prover-supplied values) | The time T at which the hash circuit tests validity (Section 6). |

The `longfellow-libzk-v1` parameters of this system are:

| Parameter | Value |
| :-- | :-- |
| Circuits, in order | N = 2: C_1 the hash circuit, C_2 the signature circuit |
| Linked values | T = 4: m = [e mod 2^128, e >> 128, x mod 2^128, x >> 128]; e = SHA-256(S) and x the device key's x-coordinate, each a big-endian integer |
| MAC keys | a_1 … a_4, 16 bytes each; private inputs of both circuits |
| Tags | t_k = a_k + c·m_k in GF(2^128), c the challenge of `longfellow-libzk-v1` |
| Transcript seed | `"nym_auth/v1/mdoc-v07-item/longfellow"` ‖ e2, the 36 ASCII bytes and the 32 bytes of e2 (Section 5) |
| Ligero | `rateinv` 7, `nreq` 132, `block_enc` of each circuit to be published (Section 8) |

`zk_proof` is t_1 ‖ … ‖ t_4 ‖ π_1 ‖ π_2.

## 4. Statement

Encodings:

* A GF(2^128) element is 16 bytes little-endian. Integer bit i is the coefficient of x^i.
* The GF(2^128) modulus is x^128 + x^7 + x^2 + x + 1. x^n is the n-th power of the element x.
* A P-256 base-field element is 32 bytes little-endian, below p.
* A bit is the element 0 or 1.
* In the bits of a byte string, bit j of byte d is at offset 8d + j.

The hash circuit has 267 public slots, in slot order:

| Slots | Value | Source |
| :-- | :-- | :-- |
| 0 | 1 | constant |
| 1 | x^(T + 533,333,333,333,328), T the 14 digits of `proof_time` as the integer YYYYMMDDhhmmss | `inputs.proof_time` |
| 2–257 | bits of H = SHA-256(`"nym_auth/v1/aes-128/known-offender-matching-ssc"` ‖ 32 zero bytes ‖ `verifier_input`), bit j of byte d at slot 2 + 8d + j | `verifier_input` (nym_auth, PRF `aes-128`) |
| 258, 259 | pseudonym bytes 0–15 and 16–31, each a GF(2^128) element | `results` |
| 260 | x^(E + 533,333,328), E the integer YYYYMMDD, and E = 0 without E | `range` at D (nym_auth, `age_check`) |
| 261 | x^(C + 533,333,328), C the integer YYYYMMDD, and C = 99,999,999 without C | `range` at D (nym_auth, `age_check`) |
| 262 | c | the transcript |
| 263–266 | t_1 … t_4 | `zk_proof` |

The signature circuit has 899 public slots, in slot order:

| Slots | Value | Source |
| :-- | :-- | :-- |
| 0 | 1 | constant |
| 1, 2 | issuer key Q: x, y | `inputs.issuer_key_set[0]` (Section 6) |
| 3–258 | bit i of e2, as a big-endian integer, at slot 3 + i | session (Section 5) |
| 259–386 | bit j of c at slot 259 + j | the transcript |
| 387–898 | bit j of t_k at slot 387 + 128(k − 1) + j | `zk_proof` |

Besides Sections 5 and 6, the hash circuit proves the checks of Section 4.1, and:

* `secret_seed` and `birth_date` open the 32 bytes at p_vb of I_b as `bsc` (nym_auth,
  Attributes);
* E ≤ `birth_date` ≤ C, on the 8 digits of `birth_date`;
* the pseudonym is AES-128-Enc(`secret_seed`, H[0..16]) ‖ AES-128-Enc(`secret_seed`, H[16..32]);
* m_1 … m_4 are e and the x at p_x of S, and the tags hold.

Both circuits check the tags, so they read the same e and x. The statement holds no `docType` and
no namespace. e2 binds the query's `doctype_value` (Section 5).

The Verifier verifies `zk_proof` as `longfellow-libzk-v1` defines, with the parameters of
Section 3 and the slots above.

### 4.1 Positions and checks

The prover supplies the position of each value the circuit reads, as a private input:

| Position | Value | In |
| :-- | :-- | :-- |
| p_db | the digest of I_b, 32 bytes | S |
| p_dp | the digest of I_p, 32 bytes | S |
| p_x | the device key's x, 32 bytes | S |
| p_f | the 20 characters of `validFrom` | S |
| p_u | the 20 characters of `validUntil` | S |
| p_ib | `'bsc'`, the identifier of I_b | I_b |
| p_vb | the 32 bytes of `bsc` | I_b |
| p_ip | `'psc'`, the identifier of I_p | I_p |

The positions MUST stay private. Public positions reveal the issuer's MSO layout and fingerprint
the credential. So a cheating prover chooses every position (Section 4.2).

The circuit parses no CBOR. It hashes S, I_b and I_p, each at the length the prover supplies.
It keeps these checks, each with the attack it stops and the vector of Section 4.3 that shows it:

| # | Check | Attack it stops |
| :-- | :-- | :-- |
| 1 | e = SHA-256(S). The signature circuit verifies the issuer signature on e under Q. | Bytes that the issuer did not sign. |
| 2 | Every value of the table above, and every label byte below, lies inside S, I_b or I_p. | A read of bytes that no hash covers, such as bytes after S (`read_beyond_sig_structure`). |
| 3 | The 32 bytes at p_db of S are SHA-256(I_b). | A fake `bsc` item at a window that is no digest (`fake_item_at_window`). |
| 4 | I_b holds the 17 bytes `'elementIdentifier'` exactly once. | An identifier `'bsc'` that the holder placed inside the value of another item (`identifier_in_holder_value`). |
| 5 | The bytes before p_ib of I_b are `'elementIdentifier'` ‖ h(3, 3), and the 3 bytes at p_ib are `'bsc'`. | Another item's digest, such as the `psc` item with a `bsc` commitment as its value (`other_item_digest`). |
| 6 | The 32 bytes at p_dp of S are SHA-256(I_p). | A decoy-digest MSO whose `psc` the holder chose as the digest of a fake `bsc` item (`decoy_mso`). |
| 7 | The bytes before p_ip of I_p are `'elementIdentifier'` ‖ h(3, 3), and the 3 bytes at p_ip are `'psc'`. | The same MSO, with the fake `bsc` item read as I_p too (`decoy_mso_one_item`). |
| 8 | The bytes before p_f of S are h(3, 9) ‖ `'validFrom'` ‖ h(6, 0) ‖ h(3, 20). | `signed` or another date read as `validFrom` (`signed_as_validFrom`). |
| 9 | The bytes before p_u of S are h(3, 10) ‖ `'validUntil'` ‖ h(6, 0) ‖ h(3, 20). | `expectedUpdate` or another date read as `validUntil` (`expectedUpdate_as_validUntil`). |
| 10 | The signature circuit verifies the device signature on e2 under (x, y), with x the 32 bytes at p_x of S. | A key other than the device key (`digest_window_as_device_x`). |

Every other well-formedness property of S, I_b and I_p is the issuer's duty (nym_auth, Item
layout). The circuit does not validate the CBOR structure. It does not check that `bsc` and `psc`
are unique either. The issuer carries these duties, and the Verifier relies on them through its
trust in the issuer.

### 4.2 Soundness

A cheating prover holds a credential that a trusted issuer signed. It chooses the whole witness,
the positions included. This section takes each value that the circuit reads. It shows what the
prover gains by pointing elsewhere. Each claim rests on one of these:

* **A hash:** a window that is no real digest needs a SHA-256 preimage, about 2^256 work.
* **Label bytes inside issuer-signed data:** a match elsewhere happens only by chance.
* **The commitment:** a key k with AES-128-Enc(k, b) equal to a given block, for a fixed block b,
  takes about 2^128 AES evaluations.
* **An issuer rule:** a rule of nym_auth, Item layout, Issuer duties, cited by its number.

**The message S.** The circuit reads S as bytes. Check 1 makes S a message that the Document Signer
key signed. Issuer rule 7 makes every such message the `Sig_structure` of an MSO.

**The digest at p_db.** Check 3 makes the window the SHA-256 of I_b. The prover knows such an
I_b for these windows only:

1. The digest of an item that the issuer signed. Checks 4 and 5 then make I_b an item named
   `bsc`.
2. A value that the holder chose. In an item-layout MSO, issuer rule 5 leaves the device key's x
   as the only one. Check 10 needs the discrete logarithm of x. A known item with x as its
   digest then needs a SHA-256 preimage of x.
3. The `psc` digest of a decoy-digest MSO, which the holder chose. The paragraph on I_p shows that
   checks 6 and 7 stop this case.

Any other window needs a SHA-256 preimage (`fake_item_at_window`).

**The identifier at p_ib.** In a well-formed item (issuer rule 1), the key `elementIdentifier` holds
the 17 bytes `'elementIdentifier'`. Check 4 admits one occurrence, so the bytes of check 5 are that
key. h(3, 3) then fixes the identifier to the text string `"bsc"`. Without check 4, the holder can
place the bytes and a commitment inside another item's value. A portrait that the holder supplies
is an example (`identifier_in_holder_value`). Check 5 refuses every item with another identifier,
the `psc` item included (`other_item_digest`). The holder chooses the value of `psc`, so it can
send a `bsc` commitment as its `psc`.

The 17 bytes can occur by chance in the `random` of an honest `bsc` item. For a `random` of R
bytes, the chance is at most (R − 16)·2^-136, which is 2^-132 for R = 32. Check 4 then refuses the
honest item, which costs completeness alone.

**The value at p_vb.** The value has no label check. The opening needs AES-128-Enc(k, `"nym/b"` ‖
0x02 ‖ 0x00×10) to equal the last 16 bytes of the window. The holder knows such a k for the
genuine `bsc` alone. Every other window of I_b ends in 16 other bytes, which the issuer chose. A
key for them takes a search of about 2^128 AES evaluations.

**The `psc` item at p_dp and p_ip.** This system opens no `psc`. Checks 6 and 7 stop a decoy-digest
MSO from passing as an item-layout MSO:

* An issuer trusted for nym_auth signs decoy-digest MSOs too. Their `psc` digest is a window that
  the holder chose (issuer rule 5).
* The holder can choose it as SHA-256 of a fake `bsc` item over its own key and birth date. Check 3
  accepts that window.
* Check 6 needs a second window: SHA-256(I_p). Check 4 admits one `'elementIdentifier'` in I_b,
  followed by `'bsc'`. Check 7 needs one followed by `'psc'` in I_p. So I_p differs from I_b.
* Two different items with the same digest are a SHA-256 collision, about 2^128 work
  (`decoy_mso_one_item`).
* The other windows of a decoy-digest MSO are the `bsc` commitment, the device key's x and bytes
  that the issuer chose. Each needs a preimage (`decoy_mso`).

In general, a decoy-digest MSO holds two values that the holder chose: x and the `psc` digest. The
circuit needs three: a key for check 10, and digests for checks 3 and 6. One window cannot hold
both a known key and a known digest. That needs a discrete logarithm or a SHA-256 preimage. So a
decoy-digest MSO fails whichever role the holder gives each window.

An item-layout MSO cannot pass as a decoy-digest MSO either. The decoy-digest system reads `bsc` at
the place of a digest, which is a SHA-256 output. Its opening needs the key search of 2^128 AES
evaluations.

**The device key's x at p_x.** Check 10 needs the private key of (x, y). Issuer rule 5 leaves the
device key as the only value in an item-layout MSO that the holder chose. A window with a known
discrete logarithm needs bytes that the prover chose. So x is the device key's x
(`digest_window_as_device_x`). A label check before x would stop no further attack, so the circuit
has none. The circuit takes y as a private input, and the curve equation limits it to the two points
with that x. A signature under (x, −y) needs the private key −d, which only the holder of d has.

**`validFrom` and `validUntil` at p_f and p_u.** Checks 8 and 9 put the key and the heads of the
tag and the text string before the 20 characters. In a well-formed MSO (issuer rule 1), these label
bytes can lie in four places:

* Before a date of `validityInfo`. Only the key `validFrom` matches check 8, and only the key
  `validUntil` matches check 9.
* Before a date elsewhere in the MSO. Issuer rule 6 forbids such a date. A text string that ends
  in `'validUntil'` would otherwise match too.
* Inside a text string: never. h(6, 0) is 0xC0, or 0xD8 to 0xDB followed by 0x00. Neither form
  is valid UTF-8.
* Inside a byte string. Issuer rule 5 leaves the device key as the only one that the holder chose.
  Digests and x are uniformly distributed, so a match there happens by chance.

The chance of a match at one offset of random bytes, summed over the 125 head forms of each label:

| Label | Shortest form | Chance per offset | Over 65,536 offsets |
| :-- | --: | --: | --: |
| `validFrom` | 12 bytes | 2^-95.98 | 2^-79.98 |
| `validUntil` | 13 bytes | 2^-103.98 | 2^-87.98 |

The key texts separate the two bounds from `signed` and `expectedUpdate` (`signed_as_validFrom`,
`expectedUpdate_as_validUntil`).

**The cross-namespace case.** An issuer trusted for nym_auth may sign an item named `bsc` in another
namespace. The circuit reads no namespace, so check 5 accepts that item.

* **A value that the holder did not choose.** The opening needs the key search of 2^128 AES
  evaluations, because the second block of each commitment is constant. `"nym/b"` and `"nym/p"`
  also separate `bsc` from `psc`: a `psc` opens as `bsc` only after the same key search.
* **A value that the holder chose.** The holder computes a valid commitment over a key and a birth
  date of its choice. The domain separation does not stop it. Issuer rule 3 closes the case. An
  issuer trusted for nym_auth signs no `bsc` value that it did not compute under this rulebook
  (`foreign_namespace_bsc`, a non-vector).
* **An item named `psc`.** The holder supplies `psc` by design, so domain separation adds nothing.
  This system reads no `psc` value. For a system that opens `psc`, a second `psc` from one issuer
  would evade One `psc` per subject. Issuer rule 4 closes that case.

Soundness therefore needs no namespace parsing. The issuer rules and the Verifier's trust in the
issuer carry the rest.

**Uniqueness.** An issuer that signs two `bsc` items lets the holder choose between two seeds or two
birth dates. The circuit does not check uniqueness. Issuer rule 2 forbids two items. The Verifier
relies on that rule through its trust in the issuer.

**Reads after S.** The prover places S in a buffer of L_S,max bytes. Bytes after the length of S
are no input of e. Check 2 keeps every read inside S (`read_beyond_sig_structure`).

### 4.3 Reference statement and vectors

`test-vectors/nym_auth_v0.7_item/verify_nym_auth_v07_item.py` implements the statement of this
section. It takes the positions as private inputs. `test-vectors/nym_auth_v0.7_item/statements.json`
holds its instances. The cheat vectors use bytes that the test issuer signed, with the prover's
positions and witness.

| Instance | Credential | Expected |
| :-- | :-- | :-- |
| `honest_item_iso` | `item_iso` | accepted |
| `honest_item_reordered` | `item_reordered` | accepted |
| `honest_pid` | `pid` | accepted |
| `other_item_digest` | `cheat_psc_as_bsc` | refused by check 5 |
| `identifier_in_holder_value` | `cheat_portrait` | refused by check 4 |
| `decoy_mso` | `cheat_decoy` | refused by check 6 |
| `decoy_mso_one_item` | `cheat_decoy` | refused by check 7 |
| `fake_item_at_window` | `pid` | refused by check 3 |
| `signed_as_validFrom` | `item_reordered` | refused by check 8 |
| `expectedUpdate_as_validUntil` | `item_reordered` | refused by check 9 |
| `digest_window_as_device_x` | `pid` | refused by check 10 |
| `read_beyond_sig_structure` | `item_iso` | refused by check 2 |
| `foreign_namespace_bsc` | `foreign_bsc` | accepted; a non-vector, closed by issuer rule 3 |

The verifier checks the reason of each refusal. It also runs each cheat vector without its check,
and the statement then accepts. So each check alone stops its case.

## 5. Session binding

```
SessionTranscript         = [null, null, Handover]            ; Handover: nym_auth, Binding
DeviceAuthenticationBytes = #6.24(bstr .cbor ["DeviceAuthentication", SessionTranscript,
                                              doctype, #6.24(bstr .cbor {})])
message                   = ["Signature1", h'A10126', h'', DeviceAuthenticationBytes]
e2                        = SHA-256(CBOR(message))
```

* `doctype` is the query's `doctype_value`. The Wallet answers with a credential of that
  `docType`. The MSO's `docType` stays outside the statement.
* The device signature is the `deviceSignature` of nym_auth, Binding. `message` is its COSE
  `Sig_structure` (RFC 9052, Section 4.4), with the protected header `{1: -7}` and empty external
  AAD.
* Its last element is a byte string with content `DeviceAuthenticationBytes`.
* Every CBOR item has definite lengths and the shortest head (RFC 8949, Section 4.2.1).
* The device key signs `CBOR(message)` with ES256.
* The signature is r ‖ s. Each half has 32 bytes, big-endian.
* The signature circuit verifies the device signature on e2 under (x, y). x comes from the linked
  words. y is a private input (Section 4.2).
* e2 also seeds the Fiat–Shamir transcript (Section 3).

## 6. Validity and issuer trust

* T is `inputs.proof_time`. The hash circuit proves `validFrom` ≤ T ≤ `validUntil`, both bounds
  included, on the 14 date-time digits at p_f and p_u.
* The Wallet sets `proof_time` to its UTC clock, to the second.
* D is the date of `proof_time` at the query's `utc_offset` (nym_auth, `age_check`). The Verifier
  computes E and C from it, and the hash circuit reads only E and C.
* `inputs.issuer_key_set` holds the Document Signer certificate of the credential's `x5chain`.
* The certificate key is the uncompressed P-256 point Q. Its algorithm is `id-ecPublicKey`. Its
  curve is `prime256v1`.
* The signature circuit proves the ECDSA signature of `issuerAuth` on e under Q.
* The Verifier validates that certificate against its trust configuration at its own clock.
* That trust configuration lists only issuers that follow the issuer duties of nym_auth, Item
  layout.

## 7. Witness

The prover holds:

* the credential's IssuerSigned;
* the opening of `bsc`: the 16-byte `secret_seed` and the 10-byte `birth_date`;
* the device key;
* a clock;
* a CSPRNG.

It computes E, C, H and e2 as the Verifier does.

1. The prover tests the credential. A failure gives the error of Section 9. The tests are:
   * the credential has the form of Section 2;
   * the issuer signature verifies under the `x5chain` key;
   * `birth_date` has the form `YYYY-MM-DD`;
   * `secret_seed` and `birth_date` open `bsc`;
   * `validFrom` ≤ `proof_time` ≤ `validUntil`;
   * the birth date lies in [E, C];
   * the device signature verifies under the MSO's device key.
2. It decodes S, I_b and I_p, and takes the positions of Section 4.1 from them. For each label of
   checks 5, 7, 8 and 9, it takes the head forms that the credential uses.
3. It builds both input vectors. The number of each kind of input is to be published with the
   artifact (Section 8). The hash circuit's private inputs are:
   * the 208 bits of `secret_seed` ‖ `birth_date`;
   * S, I_b and I_p, with their lengths;
   * the positions of Section 4.1, and the head forms of the labels;
   * 2 × 47 validity-difference bits and 2 × 27 age-difference bits;
   * the SHA-256 compression traces of S, I_b and I_p;
   * the AES trace of four encryptions under `secret_seed`;
   * m_1 … m_4 and a_1 … a_4.

   The signature circuit's private inputs are:
   * the 512 bits of m and the 512 bits of the MAC keys;
   * y;
   * the advice of the two ECDSA verifications: the issuer's over e and the device's over e2.
4. It proves as `longfellow-libzk-v1` defines, with the parameters of Section 3.

## 8. Artifacts

The Wallet and Verifier apps use these artifacts.

* An app MAY obtain an artifact from any source: built in, local storage, or a web location.
* Before use, the app MUST check the artifact's size and SHA-256 against the table below.
* The app MUST refuse an artifact that does not match.

| Artifact | SHA-256 | Bytes |
| :-- | :-- | --: |
| the compressed circuit archive | to be published | to be published |
| the circuit archive, decompressed | to be published | to be published |

The system identifier is `urn:circuits:sha256:` and the SHA-256 of the compressed archive
([zkp_req](../zkp_req.md), Section 4.3).

These values are to be published with the archive:

* L_S,max and L_I,max (Section 2);
* `block_enc` of each circuit (Section 3);
* each circuit's id, its number of inputs and public inputs, and its subfield boundary;
* the number of each kind of private input (Section 7).

Wallet and Verifier MUST read both circuits from the archive. They MUST recompute each circuit's id
and match it against the published ids.

## 9. Refusal codes

| Side | Kind | Code | Condition |
| :-- | :-- | :-- | :-- |
| Wallet | no usable pair ([zkp_req](../zkp_req.md), Section 1.3) | `unsupported` | The option lies outside Section 2. |
| Wallet | item refusal (`age_check` item) | `age_out_of_range` | The birth date lies outside [E, C]. |
| Wallet | credential refusal | `seed_mismatch` | `birth_date` is not 10 ASCII bytes `YYYY-MM-DD` with a digit at each Y, M and D, or `secret_seed` and `birth_date` do not open `bsc`. |
| Wallet | credential refusal | `validity` | `proof_time` lies outside [`validFrom`, `validUntil`]. |
| Wallet | credential refusal | `issuer_signature` | `issuerAuth` fails under the `x5chain` key. |
| Wallet | credential refusal | `issuer_untrusted` | The certificate chains to no authority in the query's `trusted_authorities`. |
| Wallet | credential refusal | `device_binding` | The device signature fails under the MSO's device key. |
| Wallet | credential refusal | `credential_form` | The credential lies outside the form of Section 2. |
| Verifier | rejection | `request` | The Verifier's own query lies outside Section 2. |
| Verifier | rejection | `proof_encoding` | `proof` is not the deterministic encoding of its value ([zkp_req](../zkp_req.md), Section 6.1) or breaks the format of `longfellow-libzk-v1`, or `inputs` breaks Section 3. |
| Verifier | rejection | `issuer_key_set` | It holds several certificates, the certificate key is no uncompressed P-256 key, or validation fails. |
| Verifier | rejection | `proof_time` | It breaks the form of `proof_time` (nym_auth, Prover-supplied values), or it lies beyond the tolerance. |
| Verifier | rejection | `results` | The keys of `results` differ from the `return` handles, or the pseudonym value is no 32-byte `bstr`. |
| Verifier | rejection | `proof_invalid` | A circuit's proof fails. The Verifier MAY name the circuit, `hash` or `signature`. |

Item and credential refusals are those of [zkp_req](../zkp_req.md), Section 4.3. A value of
`inputs` with its CBOR type of nym_auth, `[+ bstr]` for `issuer_key_set` and `tdate` for
`proof_time` (nym_auth, Prover-supplied values), gets the code of its row for a fault in a count, a
form, trust or tolerance. Every other fault of `proof` or `inputs` gets `proof_encoding`.

## 10. Reference implementation

The reference statement is `test-vectors/nym_auth_v0.7_item/verify_nym_auth_v07_item.py`
(Section 4.3). A circuit implementation is to be published with the artifact (Section 8).
