# Prior work and what is new

Every part of the Fettwise pipe has been built before. What is new is four rules, one delivery point and the combination. This paper lists who built each part, what Fettwise takes from them, and what each one warns about. All pages were opened on December 7, 2026.

Bitcoin was also a combination. Its paper lists eight references, among them b-money, hashcash and three timestamping papers by Haber and Stornetta, and its section 3 builds on a timestamp server ([Bitcoin paper](https://bitcoin.org/bitcoin.pdf)).

## Who built each part

| System | What it already does | What Fettwise takes | Gap or warning |
| --- | --- | --- | --- |
| [Nostr, NIP-01](https://raw.githubusercontent.com/nostr-protocol/nips/master/01.md) | The key is the identity. Each event is hashed with SHA-256 and signed with Schnorr on secp256k1. Any relay can carry it. | Signed entries that any host can carry; the same hash and signature scheme | No link to the author's previous event. References to other events are optional. The content travels inside the event. |
| [Nostr, NIP-03](https://raw.githubusercontent.com/nostr-protocol/nips/master/03.md) | An event of kind 1040 carries an OpenTimestamps proof for another event | The same idea as the Fettwise anchor | Marked unrecommended: "vulnerable to one specific attack, needs update." The attack is pre-stamp forgery: the proof covers the unsigned event id, so a signature added later inherits the old date. A fix that also hashes the signature is proposed in open pull request 2569. |
| [Secure Scuttlebutt](https://ssbc.github.io/scuttlebutt-protocol-guide/) | One append-only feed per identity. Each message references the previous one and carries a sequence number. Keys are Ed25519. | The per-author chain | A lost key means a new identity |
| [AT Protocol](https://atproto.com/specs/repository) | An account's records sit in a signed Merkle tree. The identity is separate from the host, the signing key can be rotated, and the repository can be exported to move. | Handles are local, keys are global; a host can fail without loss; rotation as a model for key recovery | None noted |
| [Keybase](https://book.keybase.io/docs/server) | A signature chain: each link is signed and holds the hash of the one before. Identities and device keys are linked by signed claims. Its Merkle root is published to Bitcoin. | Keys are claimed, not counted; a link is one entry signed by both keys | One company's server sits in the middle |
| [Certificate Transparency, RFC 6962](https://datatracker.ietf.org/doc/html/rfc6962) | Public append-only logs on a SHA-256 Merkle tree. Proofs show a log only adds. Anyone can audit. | A proven way to show nothing was removed; the model for the open checker | It needs monitors and auditors, and someone has to be them |
| [Project Xanadu](https://en.wikipedia.org/wiki/Project_Xanadu) | Conceived by Ted Nelson in 1960: links visible from both ends, every author identified, and authors paid for any portion used | The required "built on" link, with credit flowing back | First demo in 1972, partial releases in 1998, 2007 and 2014. Wired called it "the longest-running vaporware story." |
| [Preregistration, Center for Open Science](https://www.cos.io/initiatives/prereg) | A research plan is recorded before the study and can stay private for up to 4 years | Seal the hypothesis before the data; sealed, then revealed | Held by a registry, with a limit on privacy |
| [CRediT](https://credit.niso.org/) | 14 named contributor roles, an ANSI/NISO standard since 2022 | A proven list of kinds of work, to compare with the seven Fettwise work tags | Applied to finished papers |
| [Octopus](https://www.octopus.ac/about) | Research split into eight linked publication types, from Research Problem to Peer Review. Publishing sets priority. | Small linked units, with credit for each part | A platform with institutional partners, not a protocol |

Not opened yet: Haber and Stornetta's 1991 paper (the publisher's page failed; it is cited here only as listed in Bitcoin's references), ORCID, Hypercore and git commit signing.

The NIP-03 attack and its proposed fix are described in [Nostr pull request 2569](https://github.com/nostr-protocol/nips/pull/2569), opened December 4, 2026 and still open when read on December 7. One reviewer there notes that a single entry can have more than one valid signature, so the stamp has to name the exact signature.

## What is new, checked against the specs above

| Fettwise rule | Found in prior work? |
| --- | --- |
| "Built on" is required on every entry | Not required in Nostr. Xanadu designed it and never shipped it at scale. |
| Sealed entries with a priority rule and marked late reveals | No such rule in Nostr's list. Preregistration is the nearest thing, held by a registry. |
| Only the fingerprint is shared; content stays with its author | Nostr carries the content inside the event; AT Protocol's records are public |
| Credit recorded with no coin or token, with failures credited | Not found in the systems opened. Nostr has zaps, badges and labels, which are different. |
| The faucet: delivery inside the member's own AI | Not found in the systems opened. AI memory tools were not checked. |

Not new: keys as identity, signed entries, a per-author chain, Bitcoin dating, linking keys, local handles, append-only logs anyone can audit, sealing a plan before the work, named kinds of contribution, and small linked research units.

## What the prior work warns about

1. **The anchor design has a known attack somewhere.** NIP-03 is the same construction and is marked unrecommended for pre-stamp forgery. Version 0.2 stamps the signed entry, not the bare fingerprint, and binds the key inside a sealed commitment.
2. **A complete vision can fail to ship.** Xanadu is a second Esperanto. The smallest working pipe matters more than the full design.
3. **Key loss is unsolved elsewhere too.** In Scuttlebutt a lost key means a new identity. AT Protocol's rotatable key is the lead to follow.
4. **A company in the middle is the weak point.** Keybase's chain was sound; its server was one owner's.
5. **Audit needs auditors.** Certificate Transparency works because monitors watch the logs. Fettwise's maintainers are unfunded.

## Decided: compatible with Nostr, not dependent on it

The question was whether to build entries as Nostr event kinds or define a new format. It was decided on December 7, 2026. Version 0.2 defines its own entry: five signed fields and an optional sixth, a SHA-256 id and a BIP-340 Schnorr signature. Nostr events use the same hash and signature scheme, so an entry can also travel as a Nostr event. Nothing in the protocol needs a Nostr relay, which keeps the dependency rule: Nostr is replaceable.

|  | What version 0.2 does |
| --- | --- |
| Entry format and signature | Its own five fields and an optional sixth, with SHA-256 ids and Schnorr signatures as in Nostr |
| Hosts | Plain files any web server can serve (`host.py`) |
| Direct sends, groups, spam cost | Not designed. Nostr's NIPs 17, 29 and 13 are prior work to read first |
| The NIP-03 problem | Not inherited: the signed entry is stamped |

Not tested: carrying a version 0.2 entry as a Nostr event.

## One flaw each: the pattern

These systems do the same job: they let strangers rely on a record without trusting each other. Each closed most of seven slots and left a different one open. None in this list closed all seven. This reading is an analysis, not a sourced finding; the facts in each row come from the sources above and the core paper. The rows for exchange escrow, Flash and Google+, and email have no source in this release.

The seven slots: **binding** (the proof ties the claim to the key at that time), **custody** (nothing waits with a middleman), **continuity** (identity survives a lost or stolen key), **ownerless** (it runs with no single owner), **day one** (it ships and pays the first user alone), **abuse cost** (spam and fakery are expensive), **upkeep** (someone watches and maintains it).

| System | Slot left open | The flaw | Fettwise today |
| --- | --- | --- | --- |
| Nostr, NIP-03 | Binding | The stamp covered an id without the signature | Closed in v0.2, unreviewed |
| Exchange escrow (as described to the founder, not verified) | Custody | The exchange holds the asset while the trade waits | Closed for content; open for the first host and matching sessions |
| Mt. Gox, FTX | Custody | Customers' coins sat with the exchange, and it failed | Same as above |
| Preregistration | Custody | A registry holds the plan, and privacy ends after 4 years | Closed by sealed entries in v0.2 |
| Scuttlebutt | Continuity | A lost key means a new identity | Open; key retirement is a partial answer |
| Keybase | Ownerless | One company's server in the middle | Open until the single host can be removed |
| Flash, Google+ | Ownerless | The owner ended it | Format is open; the reference build has an owner |
| Octopus | Ownerless | A platform with partners, not a protocol | Protocol by design |
| Project Xanadu | Day one | A complete design that shipped in pieces over decades | Partly closed: a signer, a stamper and a checker are built; no member uses them yet |
| Esperanto | Day one | Pays a learner only once others use it | Unproven: the island test has not run |
| Email | Abuse cost | Zero price invited spam | Open: flooding and credit sniping |
| Certificate Transparency | Upkeep | Works only while monitors watch | Open: maintainers are unfunded |
| Bitcoin | Upkeep, paid in a priced coin | The reward is tied to an outside price, so shocks reach the core | Zero coupling, which leaves upkeep and day one unpaid |

**Closing one slot tends to open another.** Zero money coupling closes Bitcoin's flaw and opens upkeep and day-one pull. Pseudonymous keys close gatekeeping and open one person counting once. Sealing closes the fear of sharing and opens ambush. Keeping content off the record closes custody and makes work harder to find. The design question is which slot is left weakest on purpose, and how it is guarded.

**Fettwise's own risk is still Xanadu's.** The pipe now exists in its smallest form: a signer, a stamper, a checker and one real stamp in Bitcoin. No member has used it. Day one is the slot to close first.

## The wait audit

Many of these flaws are timing flaws: something waits, and someone controls or exploits the wait. Every wait in the Fettwise design, and who gains from it:

| Wait | Who holds it | Who can exploit it | Gap |
| --- | --- | --- | --- |
| Spark to seal | The member's AI | An AI platform that delays or drops it | AI platforms close or copy the faucet |
| Seal to confirmed stamp (hours) | Timestamp servers, then Bitcoin | A server that refuses; anyone reading digest timing | 21 |
| Seal to reveal | The author | The author, by ambush | 23 |
| Reveal to first built-on | No one | A sniper posting the obvious next step for credit | Candidate, with 18 |
| Two stamps in one block window | Bitcoin's block time | Whoever claims the tie | 20 |
| Key theft to key retirement | The thief | The thief | 16 |
| Host failure to a new host | The failed host | A host that holds seals or content | Candidate, with 21 |
