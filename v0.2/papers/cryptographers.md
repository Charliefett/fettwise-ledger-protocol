# For cryptographers

You have seen systems claim more than their primitives prove. This one states its claim so that it can be attacked:

**Key K signed content with digest H, and H was committed no later than Bitcoin block B.**

Nothing more is claimed. Not authorship by a person, not originality, not truth.

## Construction (v0.2, open to attack)

The founder approved this as the working construction on December 7, 2026. `v0.2/SPEC.md` gives the byte-level rules for what is built and lists what is not. It has not been reviewed by a cryptographer, and nothing is frozen.

1. **Entry fields.** A random nonce, the fingerprint of the content, the link to the author's previous entry, the built-on links, and the author's public key. An entry may add an optional sixth field, the height and hash of one Bitcoin block that already existed; it joins the id only when present, and the checker reports the entry as signed after that block only when the header on file confirms it (`v0.2/SPEC.md`, section 5).
2. **Entry id.** SHA-256 over those fields in a fixed order.
3. **Signature.** The author signs the id. Working scheme, not frozen: Schnorr on secp256k1 (BIP-340), which Nostr events already use ([NIP-01](https://raw.githubusercontent.com/nostr-protocol/nips/master/01.md)), so an entry can also travel as a Nostr event. The protocol is compatible with Nostr and does not depend on it.
4. **Stamp.** The stamped digest is SHA-256 over a fixed label, the id and the exact signature. Making it needs the private key.
5. **Sealed entry.** The same entry, kept private. Only the stamp exists until reveal. The key is bound at sealing time, and the unpublished signature blinds the commitment.
6. **Nonce.** It stops guessing once an id becomes visible through a later entry's previous-entry link.
7. **Retiring a key.** A stamped entry signed by the key retires it. Entries of that key anchored after the retirement do not count. Retiring through a linked key is not specified: `SPEC.md` does not yet say what is stamped when an entry has two signatures.
8. **Stamping and the proof.** A calendar sees a salted commitment of the stamp, and two calendars must accept it. The checker takes a date only when the proof replays from the entry's own stamp, through append, prepend and SHA-256 steps only, to a block's merkle root; the header on file carries that root; the header meets its stated target, at or below a floor of 2^180; and the header is shown to be at the height the proof names. A header does not state its height, so the headers file carries the block's first transaction and its merkle branch. The checker uses a header at height N only if N is 227931 or higher, the transaction has the one-input form that only a block's first transaction has, its input script begins with N as BIP 34 writes it, and it hashes up to the header's merkle root. A not-before block is held to the same rule. The checker reads headers from a file and does not show that a header is in Bitcoin's chain. Whoever forges a header with real work chooses the height it states. The byte-level rules are in `v0.2/SPEC.md`, section 5.

**Rules around the entry**

- **Content digest:** SHA-256 over the content. Content stays with the author; only the digest is shared.
- **Order:** each entry carries the digest of the author's previous entry, forming a per-author hash chain.
- **Direction of links:** a built-on link can only reference an entry anchored earlier. A commitment anchored before another party's reveal is evidence of independence.
- **Device keys:** meant to be limited: able to seal, unable to publish or cite. Not designed.
- **Keys:** claimed, not counted. A person may hold any number of keys. A claim linking two keys is one entry signed by both; key linking is not built in version 0.2. A key's weight comes from its dated trail.
- **Proof of control:** pseudonymous. Proving control, linking keys and attaching a real name are three optional steps. The protocol requires none of them.
- **Handles and hosts:** a handle such as "member 0" is one host's label. Digest, signature and anchor verify on any host. There is no global member list, and a removed entry breaks its author's chain visibly.
- **Anchor:** OpenTimestamps, applied to each entry's own stamp. The client sends a salted commitment of the stamp to calendar servers, which aggregate commitments in a Merkle tree and commit the root in one Bitcoin transaction. The proof is the path to the block header ([announcement](https://petertodd.org/2016/opentimestamps-announcement), [client](https://github.com/opentimestamps/opentimestamps-client/blob/master/README.md)).
- **Priority rule:** the earliest anchor wins, for conflicting copies and for identical content only. Whether two different texts are the same idea is the reader's call.
- **Late reveals:** a late reveal wins a date, not links. The anchor says when, and nothing more. No one can build on an entry they cannot see, so a sealed entry receives no links from others, and a reveal moves no link already signed. The date can still be used outside the ledger. The core does not date a reveal, so marking one as late is a host's label. Fettwise, as a host, proposes to mark late reveals and to fade weight from the moment of sealing; neither is built.
- **Agility:** wrap, never replace. A new method is applied over the old entry, old digest and anchor included, then anchored again.

**Scope of the first build.** Only the entry format and the signature are core decisions. Everything else uses proven parts: SHA-256, OpenTimestamps and Bitcoin. Scoring belongs to hosts, and key recovery is left out of the first build.

**Freeze.** Nothing in this construction is frozen yet. The core freezes only after the open items below are settled, an open checker exists, and a throwaway test ledger has survived public attack. The seven proposed conditions are in the core paper.

| Hole | In version 0.2 |
| --- | --- |
| Pre-stamp forgery | Closed: no stamp without the private key |
| A seal claimed later by another key | Closed: the key is inside the stamped digest |
| Guessing a low-entropy seal | Closed by the unpublished signature and the nonce |
| More than one valid signature for one id | Handled: the exact signature is stored with the entry and stamped |
| A thief who holds the key before it is retired | Open: entries stamped in that window still count |
| One person holding many keys | Open: unchanged |
| Ties inside the block-time window | Open: unchanged |
| Timestamp servers see each digest and its timing | Changed: a calendar sees a salted commitment, not the stamp. Timing is still visible |

Nostr's proposed fix for the same attack stamps a label, the id and the signature in the same way ([pull request 2569](https://github.com/nostr-protocol/nips/pull/2569)). When read on December 7, 2026 that thread did not cover sealed entries, nonces or retiring a key. Those three points are this draft's own and are the least tested.

## The earlier draft and its flaw

Version 0.1 stamped a digest that did not include the signature, and its sealed entries attached identity after the stamp. That is the pre-stamp forgery reported against Nostr's NIP-03 ([pull request 2569](https://github.com/nostr-protocol/nips/pull/2569)): anyone can stamp an entry in someone else's name and sign it later, after a key leaks, with the old date. Version 0.2 closes it by signing first and stamping a digest of the id together with the exact signature.

## What the anchor does and does not give

- An upper bound on creation time. Bitcoin block time is accurate to within hours, not seconds.
- No proof that the content is authentic, unique or owned.
- Calendars can deny service. They cannot forge a proof.
- A proof is incomplete until upgraded, which takes hours, and verifying needs a Bitcoin node. A pruned node is enough.

## Threat model

| Attack | Result | Status |
| --- | --- | --- |
| Backdating an entry | Bounded by Bitcoin's own reorg resistance | Holds |
| Relabeling a block's height: filing a real stamp under an earlier block, or naming a not-before block that does not exist | Worked against the code of December 7, 2026, where a height was only a label | Closed: a header is used at a height only when the block's first transaction states that height |
| Rewriting history | The rewrite anchors later and loses; the chain breaks | Holds |
| Forging authorship | Needs the private key | Holds; key theft is the real risk |
| Copying a revealed idea | The copy anchors later | Holds |
| Guessing a sealed low-entropy entry | Brute force against a bare digest | Closed in version 0.2 by the nonce and the unpublished signature |
| Idea-squatting with many sealed variants | Cheap today | Open |
| Flooding to force half-life doublings | Dilutes honest members' weight on a host that uses the half-life rule | Open: count doublings by verified people |
| Sybil keys for citation credit | A key is not a person | Open |
| Many keys held by one person | Free to make; a key with no dated trail carries no weight | By design: keys are claimed, not counted |
| Sealing to ambush: reveal only after someone else publishes | Wins an earlier date and none of the links. The date can still be used outside the ledger | Holds for links. Marking a reveal as late is a host label, not built |
| Pre-stamp forgery: stamp an unsigned fingerprint in someone's name, sign it after their key leaks | The late signature inherits the old date; a sealed stamp can be claimed by any key | Closed in version 0.2: the signed entry is stamped and the key is bound inside every seal |
| Calendar withholding | Denial of service only | Mitigated: several calendars, or your own |
| Linking stamps by timing | Stamps made close together can be linked | Accepted for now |
| Near-simultaneous anchors | Ties inside the block-time window | Open: define a tie window |
| Hash or signature break | Wrap and re-anchor before failure | Planned; trigger undecided |
| Key loss | Record orphaned | Open: recovery undecided |

## Why the incentives hold

There is no coin, no fee and no priced reward, so there is nothing to pump and no payout to steal. An outside shock reaches the core only in proportion to how much of the core's reward the outside world prices, and on the money channel that share is zero. The exposure that remains is reputational.

Two dependencies the founder names first are Bitcoin as the only clock and the cost of hosting. Bitcoin's own core was repaired in 2010, 2013 and 2018; the dates and sources are in the core paper.

## What we ask

Break it. Five questions matter most:

1. Which signature scheme and key hierarchy fit limited device keys?
2. How should commitments be salted, and who holds the salt?
3. What tie window is honest given block-time accuracy?
4. How can one person count once without biometrics?
5. Who triggers a migration, and on what signal?

## What you get

There is no public ledger yet, so nothing can be credited today. Once the ledger takes entries from outside, an attack can be recorded as an entry under your key, failed or successful. A break that holds will be the most valuable contribution the record can receive. The code and spec are MIT-licensed.

*The construction is a draft. The field list and the priority rule are proposed, not final.*
