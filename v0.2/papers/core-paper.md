# The Fettwise Ledger Protocol: A Peer-to-Peer Idea Ledger

Charles Fett · December 7, 2026

## Summary

Fettwise does not try to own the place where ideas get used. It fixes the leaks that many systems share at once: the points where a thought is lost between one person's head and another person's work. In this paper's picture, that means fixing the pipe, not capturing the faucet.

Fettwise is the universal adapter for knowledge and projects: one open record format that every member's own AI reads and writes. Don't reshape the people. Standardize the port.

People already think, build and work together in their own ways, on their own tools. What is missing is a shared port between them. Today collaboration runs peer to business to peer, with a different format at each business, so most of what people think never reaches anyone else.

Fettwise records four facts about a contribution: who said it, exactly what was said, when, and what it was built on. The member signs it with a key they hold, and Bitcoin's clock dates it. Fettwise does not judge whether an idea is good.

The paper has four layers:

| Layer | What it is | Who owns it |
| --- | --- | --- |
| 1. The protocol | An open record format and the rules for checking it | No one |
| 2. The reference build | The first working implementation of the protocol | Its builder, Charles Fett; anyone may build another |
| 3. The seed | The founder as member zero, under the same rules as everyone | Member zero, with no power over the record |
| 4. Closing the flywheel | The point where the system runs without its founder | The members |

The protocol has no fee and no token. What a host charges, shows and scores is that host's own choice. The ledger records credit; redeeming it happens with hosts and in the markets around the ledger.

**Three names.** The Fettwise Ledger Protocol (FLP) is the form: the record format and the rules for checking it. The Peer-to-Peer Idea Ledger is the ledger itself: the entries made in that form. Fettwise hosting is a supporting business model beside them, and the first host.

*Review release. Nothing here is frozen. Known gaps are listed in `known-gaps.md`.*

## The problem: collaboration leaks

Most of what people think is lost before anyone else can build on it. Two measurements show the size of the leak:

- **Failed studies vanish.** Franco, Malhotra and Simonovits (*Science*, 2014) tracked 221 social-science studies. About 65% of the studies with null results were never written up, and only about 20% reached a journal ([Nature news report](https://www.nature.com/articles/nature.2014.15787)).
- **Finding costs a day a week.** Knowledge workers spend about 19% of working hours tracking down information. Treat this as an estimate: it is McKinsey's 2012 re-basing of IDC figures from 2009, and the original survey method could not be retrieved ([source review](https://ainora.lt/blog/hours-wasted-searching-for-information-studies)).

Think of collaboration as a pipe that carries a thought from one person's head to another person's work. It leaks at six joints:

| # | Joint | What is lost there |
| --- | --- | --- |
| 1 | Thought to said | The spark never leaves the person's head |
| 2 | Said to recorded | It was said in a chat or a meeting and never kept |
| 3 | Recorded to remembered | The note exists and its author forgets it |
| 4 | Remembered to found | Nobody else can find it |
| 5 | Found to understood | The result is there; the path, the failures and the reasoning are not |
| 6 | Understood to used in time | It arrives after the decision was made |

The first joint is held to be the largest leak. That is the founder's working claim and has not been measured yet.

**Root cause.** Collaboration today runs peer to business to peer, and each business keeps its own format. Every person is a complex adapter with a different shape, so people cannot connect cleanly with each other, or even with their own earlier thinking. Until a person makes or gets a link, they are on an island.

**From priority to credit.** The old system rewards being first and makes publishing costly, so most of the path is never published and is lost. This protocol records priority for free and rewards being built on.

## Layer 1: the protocol

The protocol is an open set of rules for recording who contributed what, when, and built on what. Anyone can implement it and no one owns it. In the picture this paper uses, it is the pipe: the standard fitting that every person's tools can connect to.

**What the core proves.** The working construction is version 0.2. Five parts are fixed, and nothing else is:

| Core part | What it is in version 0.2 | What it proves |
| --- | --- | --- |
| Entry | Five signed fields: a random nonce, the content fingerprint (SHA-256), a link to the author's previous entry, the built-on links, and the author's public key. An entry may add a sixth: one Bitcoin block it was signed after | What was claimed, in what order, built on what, under which key |
| Entry id | SHA-256 over those fields in one fixed encoding, under a version label | There is one way to write an entry and one way to read it |
| Signature | Schnorr on secp256k1 (BIP-340) over the id; the exact signature is kept with the entry | Which key claimed it; the key may be a pseudonym |
| Stamp | SHA-256 over a fixed label, the id and the exact signature | The date belongs to this signed entry; making a stamp needs the private key |
| Proof | An OpenTimestamps path from the stamp to a Bitcoin block | The signed entry existed no later than that block |

Anyone can check all five offline, with the entry, its proof file and Bitcoin block headers. The byte-level rules are in `v0.2/SPEC.md` in the reference repository.

**The claim is kept narrow on purpose.** A record proves that a key signed exactly this content no later than this date. It does not prove who the person behind the key is, that the idea is true or original, or that a person and not an AI wrote it. Every checker says "claimed," never "verified true."

**Rules every entry follows**

- **Identity is a key.** A member's ID is a key pair they hold, backed by a seed phrase. The private key never leaves their device.
- **Keys are claimed, not counted.** Anyone may hold many keys. Linking two keys is one entry signed by both; key linking is not built in version 0.2. A key's weight comes from its dated trail, so fake keys are free and fake trails are slow.
- **Proof of control is pseudonymous.** Three steps, each optional: prove control of a key, link keys, attach a real name. Nothing in the protocol requires the third. Many people will not want a name attached, so a private proof to one checker has to be easy.
- **Handles are local, keys are global.** A label such as "member 0" belongs to one host. The fingerprint, the signature and the Bitcoin date check out on any host. There is no global member list. Each member has their own chain, and a removed entry breaks it visibly.
- **Every entry says what it was built on.** The "built on" link is required and signed. A member's own earlier entry counts.
- **Content stays off the chain.** Only fingerprints, signatures and links are shared. The words and files stay where their author keeps them.
- **Sealed until revealed.** A sealed entry is the same entry, kept private. Only its stamp is public, and the key is bound at sealing time. To reveal, the author publishes the entry and its signature, and anyone recomputes the stamp and finds the original date.
- **Time comes from Bitcoin.** The author signs first, and then each entry's own stamp is anchored through OpenTimestamps. Bitcoin is used as a clock only: Fettwise mines nothing and issues no coin.
- **Earliest anchor wins.** Among entries with the same content fingerprint, the one anchored first stands. A rewrite can only be anchored later, so it loses. Two anchors in the same block are reported as a tie.
- **A key can be retired.** A stamped entry signed by the key retires it. Entries of that key anchored after the retirement do not count.
- **The clock replaces perception.** Order is a fact, not an opinion. A "built on" link can only point backward in time. A seal anchored before someone else's reveal proves the work was independent.
- **The claim is fixed; the interpretation is the reader's.** What an entry means belongs to each reader. An interpretation is its own entry, signed and dated like any other.
- **Editing is visible, not impossible.** The fingerprint works like a tamper seal. A changed file no longer matches its seal, and an honest edit is a new entry built on the old one.

**How an entry gets its date.** Stamping needs no key, so anyone who holds a stamp can have it dated. The stamper sends a salted commitment of the stamp to OpenTimestamps calendar servers, and at least two must accept it. The calendars see only that commitment. Later the proof is upgraded with the path to a Bitcoin block. The checker accepts a date only when all five of these hold:

1. The proof starts from the entry's own stamp, which the checker recomputes from the id and the exact signature.
2. Replaying the proof, through append, prepend and SHA-256 steps only, arrives at the merkle root of a named block.
3. The block header on file carries exactly that merkle root.
4. That header meets the proof-of-work target it states, and the target is at or below a fixed floor of 2^180.
5. That header is shown to be a block of the height the proof names. A header does not state its own height, so a height written beside it is only a label. Since block 227931 the first transaction of every Bitcoin block states the block's height (BIP 34), and the header commits to that transaction through its merkle root. The headers file carries that transaction and its path, and the checker checks both offline.

Anything less is no date: a proof still waiting at the calendars, a block with no header on file, a header with nothing that shows its height, or a path through any other hash. The lowest block that passes is the entry's date.

The fifth check was added after a break attempt on December 7, 2026. Before it, a real stamp could be filed under an earlier block, and an entry could claim it was signed after a block that does not exist. The block an entry names as signed after is held to the same check.

Once a proof is upgraded, a date depends on SHA-256 and the Bitcoin block alone. Calendars and block explorers are replaceable ways in. One limit is stated plainly: the checker reads block headers from a file and does not prove that a header is in Bitcoin's chain, so it prints the hash of every block it used for comparison with a Bitcoin node. A forged header would still need real work at or above the floor, and whoever does that work chooses the height the block states, so the fifth check adds nothing against such a header.

The first real stamp was made on December 7, 2026. A throwaway test entry is committed in Bitcoin block 979188. It is a test of the construction, not a ledger entry.

**A late reveal wins a date, not links.** A member could seal an idea, hide it, and reveal it only after someone else publishes the same thing. The core does not forbid this. Three facts of the record leave the ambusher with a date and nothing else.

1. **The anchor says when, and nothing more.** A revealed entry shows its original date. The earliest-anchor rule covers identical content only. Whether two different texts are the same idea is the reader's call.
2. **Links need sight.** No one else can build on an entry they cannot see, so a sealed entry receives no links from others while it is sealed.
3. **A reveal moves no link.** Every link already signed to the public entry stays there for good. After the reveal, each later author chooses what to build on.

So the ambush wins an earlier date and none of the links. Under any score that reads links, that is priority without credit, and the cost of hiding is every link the entry could not receive while hidden. The same date has an honest use: a seal anchored before someone else's publication shows the sealed work was not copied from it.

Three limits are stated plainly. Outside the ledger an earlier date can still be used in an argument or a dispute, and the protocol cannot stop that. A date proves that one text existed, not that it was the author's only guess: someone can seal many guesses under throwaway keys and reveal the one that fits. The core does not date a reveal, so marking one as late is a host's label, based on when that host first saw the content. Fettwise, as a host, proposes to mark late reveals and to fade weight from the moment of sealing; neither is built.

**Four ways to share one entry.** The fingerprint is public and the content stays with its author, so the author chooses who receives the content.

| Mode | Who sees the content | What everyone else sees |
| --- | --- | --- |
| Sealed | Only the author | A dated fingerprint |
| Direct | One address the author sends it to | The same dated fingerprint |
| Group | The members of one group | The same dated fingerprint |
| Public | Everyone | The content and its date |

A receiver checks what was sent against the public fingerprint. A match proves it is the exact thing sealed on that date. Groups stay independent because each holds its own content and index; they share only the clock. Sharing is copying with proof, not moving: the sender still has the idea. Direct and group sharing need encryption to the receiver's key, which is not designed yet.

**What a member can choose to post.** Each is voluntary.

- **Proof of work:** what was done.
- **Proof of planning:** a plan sealed before the work. The record then shows plan, work and result in dated order, and the plan cannot be written afterward.
- **Proof of funds or payment:** a signed claim about money that moved outside the protocol. It is strongest when payer and receiver both sign. The protocol never holds or moves the money.

**Communication and ledger are one act.** Each send delivers content peer to peer and leaves a dated fingerprint on the ledger, so every message carries its own receipt. This points to a larger use: a proof layer that any peer-to-peer communication could carry. That is a direction, not a claim. Delivery, encryption, unwanted messages and the privacy of who talks to whom are not designed.

**Fixed core, open expansion.** Extensions can add fields, entry types and scoring. They can never change or cancel a core part. If SHA-256 or the signature method weakens, entries are wrapped under a new method on top of the old proofs: wrap, never replace.

**When the core freezes.** The core is secured before it is made unchangeable. The working construction is version 0.2, and until the freeze every "fixed" part in it means "proposed to be fixed." Publishing or date-stamping a draft freezes nothing: a stamp proves a file existed, and a later version is a new entry built on it. The core freezes only when all of these hold (proposed):

1. The signature scheme and the entry field list are chosen.
2. Sealed commitments are salted, and the tie window is defined.
3. An open checker exists that a stranger can run.
4. A throwaway test ledger has run under public attack with no unresolved break.
5. At least one outside cryptographer has reviewed it.

A sixth proposed condition comes from prior work. Nostr marks its own OpenTimestamps attestation, the same construction as this anchor, as unrecommended. The attack is pre-stamp forgery: the proof covers a fingerprint that leaves out the signature, so anyone can stamp an entry in someone else's name today and sign it later, after a key leaks, with the old date ([Nostr pull request 2569](https://github.com/nostr-protocol/nips/pull/2569)). Version 0.1 of this paper had the same flaw, and its sealed entries had it by design, because identity was attached after the stamp. Version 0.2 closes it: the author signs first, the signed entry is stamped, and the key is bound inside every sealed entry. The systems this design builds on are listed in Prior work.

No entry is sealed as final before then. After the freeze, the only way to change the core is wrap, never replace. Bitcoin's own core was tightened after launch: the 2010 fix changed its consensus rules ([Bitcoin wiki](https://en.bitcoin.it/wiki/CVE-2010-5139)). The length of the attack period is undecided.

**Where the conditions stand on December 7, 2026.** Condition 1 is chosen as a working design and not frozen: BIP-340 Schnorr and five signed fields, with an optional sixth. Condition 2 is half met: a seal is blinded by its nonce and its unpublished signature, and the tie window is undefined. Condition 3 is half met: a checker exists and runs offline, but the repository is private, so no stranger has run it. Conditions 4 and 5 have not started. A seventh condition is proposed: a second, independent person runs the checker on their own copies.

**Record apart from score.** Scoring is interpretation. It sits outside the core, with hosts and readers, and more than one scoring method can read the same record. Value, interpretation and credit depend on each host's scale, and they do not decide what the ledger is for. No scoring rule is part of the protocol. One host rule is used as the example in this paper: the half-life rule, where an entry's reputation weight halves each time the ledger doubles in size. The entry, its author and its priority stay on the record for good.

**The discount per step back.** The core holds no number for credit. It records one fact per link: this entry was built on that one, signed and dated. How far back a link pays is a reading of those facts, so it belongs to hosts and readers, like every other score. The protocol cannot make a host publish its formula. The links are public, so any reader can compute a score of their own and compare.

Fettwise's working rule as a host is one half per step. A direct link counts in full, and each further step back counts half the step before. An entry that names several sources splits each share equally among them. One half is the largest factor at which the entries built on directly always receive more than everything behind them combined. Above one half, a long enough chain of earlier entries collects more than the direct sources do. One new entry also hands back less than two links' worth in total, however long its chain. This number is Fettwise's interpretation, not the best way to track credit. The right discount differs from one scenario to the next by nature, so the same links can be read with a different number. It is a working value, not a measured one.

The rule rewards being built on. The cheapest ways to collect it are rings of keys that build on each other, broad early claims and padded source lists. These are attacks on a score, so they land on hosts. None of them can change the record.

**How rules change.** No vote can change the core. It changes only if members choose, one by one, to run a new checker. How scoring rules change is still open.

**How design choices are made.** Most choices should not turn on the founder's preference. The rule is to use proven parts, keep the core minimal, and leave everything arguable outside it. Under that rule the first build has two core decisions: the entry format and the signature. The half-life rule and key recovery sit outside the core and are left out of the first build.

**The dependency rule.** Nothing in the protocol may depend on anything except Bitcoin, the basic internet and hosts. Read strictly, the rule is sorted by act:

| Act | Depends on | Never on |
| --- | --- | --- |
| Check a record that exists | The files in hand (entry, proof, block headers), SHA-256 and the signature math. A Bitcoin node only to confirm that a block header is in Bitcoin's chain | A host, Fettwise or the founder |
| Date a new record | Bitcoin producing blocks | Any one calendar server or block explorer |
| Move a record | Any carrier that can move a file, including a USB drive | Any one network or app |
| Keep and serve records | The host role | Any one host. A member's own copy can serve as the next host |

Bitcoin is the one dependency accepted with no replacement today, and only new dates need it. The math is depended on too: SHA-256 and the signature method have no owner, and if either weakens the answer is wrap, never replace. Everything that has an owner must be replaceable: a calendar server, a block explorer, an AI platform, Nostr, the reference build, Fettwise, the founder. The test is removal. Take any one of them away: every existing record still checks, and a new one can still be made. Two parts do not pass in practice yet. Every way into Bitcoin used so far is a calendar server that volunteers run, and no second host exists.

**Decided and proposed.** Bitcoin anchoring, the fixed core and wrap-never-replace are decided. The core records credit and holds no money. Scoring, the half-life rule and how credit is redeemed are host matters. The version 0.2 construction is approved as the working design and is built. It has not been reviewed by a cryptographer, and nothing is frozen.

## Core and hosts

The core is only what makes an entry valid: that it was said, under which key, when, and built on what. Everything done with the record after that belongs to a host. A host is its own app store over the one shared record. Fettwise is the first host, not the standard.

| Aspect | Core | Host |
| --- | --- | --- |
| Decides | Whether an entry is valid | What to show, rank, match, reward and redeem |
| Holds | Nothing. Members hold their entries and proofs | Copies, an index, accounts and a storefront |
| Changes | Only when members choose, one by one, to run a new checker | Whenever its owner decides |
| Can remove an entry | Never | From its own storefront only, never from the record |
| Checks on every host | Fingerprint, signature, stamp and proof | Nothing has to. Handles, scores and rankings are local |
| May earn | No. There is no coin, fee or payment field | Yes. Each host sets its own terms |

**The sorting test.** Every design question gets one test: does it decide whether an entry is valid? If it does, it is core. If it judges, ranks, rewards, displays or matches, it belongs to a host.

| Question | Layer |
| --- | --- |
| Entry fields, id, signature, stamp, proof, sealing and key retirement | Core |
| The earliest anchor of the same content | Core |
| Signed built-on links | Core |
| Reputation weight, half-life and the discount per step back | Host |
| Marking a late reveal | Host |
| Ranking, matching, lessons, group projects and how credit is shown | Host |
| Claim against result, measured by use | Host |
| Moderation and the legal floor | Host |
| Fees, ads and at-cost hosting | Host |

**The incentive is in the core; the score is interpretation.** The core issues the link. Every built-on link is signed, permanent and points back to the earlier author, on every host. A score is a host's or a reader's reading of those links. Two hosts can read the same record and show different scores, and the record and its proofs are identical on both. The founder's words: "the scoring is the interpretation not the incentive of how the system works."

**Fettwise hosting and the protocol.** Fettwise hosting is a supporting business model, not part of the protocol. What it charges, whether it shows ads and how it scores are its own choices as a host, and its terms are stated apart from this paper. Running at cost is a choice its builder makes as a host. It is not a rule. Other hosts will advertise, charge and earn. The split is stated here because the choices of the first host are otherwise mistaken for the standard.

**Where the books are kept.** Undocumented learning is like a firm that prices only its finished products and never records the materials and labor. The split puts each record in one place. Only the last row is the founder's own statement; the rest is a proposed mapping.

| Cost record | In the ledger | Layer |
| --- | --- | --- |
| Bill of materials | Built-on links | Core |
| Labor record | Key, signature and date on each entry | Core |
| Work in process | Sealed entries | Core |
| Scrap and rework | Recorded failures and ruled-out paths | Core records them; hosts credit them |
| Variance analysis | Claim against result, measured by use | Host |

**Two risks of the split.** Reputation can fragment when hosts score differently. One dominant host can become the faucet this design set out not to capture. The proposed guards are exit, where a member leaves with keys, entries and proofs, and an open record that any new host can read from its first day.

Stated by the founder on December 7, 2026: "the hosts are their own appstore" and "our version of what to do with the ledger is not part of the core but supports it." The two layer tables are a proposed reading of those lines.

## Design principle: rule, structure and time

The shape a system takes is the result of three things: its rule, its structure and what happens over time. No one can draw that shape in advance.

| Part | What it is | In this ledger |
| --- | --- | --- |
| Rule | Fixed and the same for everyone | How an entry is made, signed, dated, sealed and checked |
| Structure | Built around the rule; adjustable | Hosts, tools and the incentive to post |
| What happens | Not controllable | Who takes part and what they think of |
| Outline | The result | The map of who built on whom |

Three consequences follow.

1. **The rule stays small.** A rule shapes the structure that grows around it, including in ways no one wrote down: people find the cheapest way to collect whatever the rule rewards. Every line in the rule is something that can bend the structure.
2. **The rule is frozen; the structure is not.** The rule holds still so people can rely on it. Hosts, tools and incentives stay adjustable, because that is where unplanned effects are corrected.
3. **The free-form shape is learned only by running it.** A rule and structure shape the future only as far as room was planned for what people will do. The test with real members comes before the freeze.

Each rule is checked with one question: what does it reward, and what is the cheapest way to collect it?

*Stated by the founder on December 7, 2026. How rule, structure and time act on each other is an open study.*

## Layer 2: the reference build

The reference build is the first working implementation of the protocol, and it has to ship the pipe and the faucet together. The pipe carries an idea between people. The faucet is where it comes out in a usable form: inside the member's own AI, in their own work, when they need it.

Bitcoin did the same. Its first release, announced on January 8, 2009, was one program: it held coins, sent and received them, and could be switched on to run a node and generate blocks ([release announcement](https://satoshi.nakamotoinstitute.org/emails/cryptography/16/)). Pricing and exchange grew up outside the program. The earliest exchange rates were published by a separate service in October 2009 ([Bitcoin wiki](https://en.bitcoin.it/wiki/2009)).

The split shows where the risk moved. Mt. Gox, an exchange, filed for bankruptcy protection on February 28, 2014 and said 850,000 bitcoins were lost ([TechCrunch](https://techcrunch.com/2014/02/28/mt-gox-files-for-bankruptcy)). FTX, another exchange, filed for Chapter 11 on November 11, 2022 ([CBC News](https://www.cbc.ca/lite/story/1.6648872)). Both were faucet failures: businesses built on the protocol, not the protocol itself.

| Piece | Role | What it does | Status |
| --- | --- | --- | --- |
| Fettwise Library | First host | Shared library, posts, lessons, member accounts | Running; hosting paid by Fett Ventures; code private until security fixes are done |
| Connector and plugin | Faucet | Lets a member's own AI read and write Fettwise from inside the AI they already use | Running |
| Groundwork | Faucet | Group projects through the connector | Merged into the Library |
| Working construction v0.2 (SPEC.md) | Pipe | Entry, id, signature, stamp, proof, sealing and key retirement | Approved as the working design on December 7, 2026; not reviewed, not frozen |
| Signer and stamper | Pipe | Signs entries with a member's key; stamps them through OpenTimestamps | Built and merged. The first real stamp is in Bitcoin block 979188 |
| Checker (verifier) | Pipe | Open tool that tests any entry against the rules | Built and merged: entry checking and proof checking |
| Host tool (`host.py`) | Pipe | Lays one entry out as plain files any web server can serve, and fetches one back with every file checked | Built and merged |

The pipe rows were checked against the repository on December 7, 2026. The other rows come from the drafts and were not re-checked against the live system.

**How it was built.** Charles Fett directed the design, the rules and the tests. AI wrote most of the code. The founder's skill here is articulating and coordinating a system, with AI as the developer.

**What the reference build still has to change to match the protocol**

1. Sign-in by key and seed phrase.
2. Member content moved into members' own storage.
3. The return path: when someone builds on an entry, its author sees it and what changed.
4. A public "try to change it" check: no account, drop in a sealed file, change one letter, watch it fail.
5. Open security work on the reference host finished before members share runnable work.

Price, seats and how credit is redeemed are not on this list. They are Fettwise hosting's own choices as a host, covered in Core and hosts.

**What it is not.** The reference build is not the protocol. Anyone may build another host or another faucet on equal terms, and a failed host must not harm the record. Members hold their own keys, so a host that fails loses nothing of theirs.

## Layer 3: the seed

The seed is the founder acting as member zero. He supplies the first records, the first host and the first costs, under the same rules as every later member.

**Why a seed is needed: the rule of zero.** Results come from timing, action and continuing multiplied together. If any one is zero, the result is zero.

```latex
\text{Result} = \text{Timing} \times \text{Action} \times \text{Continuing}
```

A protocol with no one acting on it is an idea. The seed is the action term.

**The Esperanto trap.** Esperanto, designed in 1887, is free to join, owned by no one and hard to corrupt, and it never ignited ([Britannica](https://www.britannica.com/topic/Esperanto)). A language pays a learner only once other people already speak it. Fettwise avoids the trap only if the first member is paid on day one by their own record.

**What member one gets, alone**

1. Their own past, usable: their AI can read their earlier sparks, failures and reasoning. Your own end is your next start.
2. A record that moves with them to any AI.
3. Dated proof of what they had and when. This pays later, once someone accepts it as evidence.
4. The habit of saying a thought out loud, which closes the first leak.

**The island test.** Would member one keep recording if no one else ever joined? If the answer is no, the design is Esperanto. Bitcoin did not pass this test. Its coins had no published exchange rate until October 2009, nine months after launch ([Bitcoin wiki](https://en.bitcoin.it/wiki/2009)). This paper reads that as ignition on belief in future value. Fettwise claims to do better, so the claim has to be proven with the first few members.

**What is seeded, and what replaces it.** Resistance to shocks is built in by nature, held up by incentive, or paid for from outside until the system makes its own fuel. Outside funding with no written end turns into dependence. Bitcoin wrote the end into its launch: the release announcement said new coins would be cut in half every four years ([release announcement](https://satoshi.nakamotoinstitute.org/emails/cryptography/16/)).

| Seeded by the founder | Replaced by |
| --- | --- |
| The hosting bill | Hosts running at cost, and members hosting their own |
| His moderation | Each member's own AI, plus the host's legal floor |
| His entries | Member-sourced lessons |
| His pitching | Members inviting members |

**Member zero's terms.** His entries face the same checks as everyone's. He gets no better deal now or later, and he holds no power over the record. Removing illegal or unsafe content is ordinary host moderation: every host can take an entry off its own storefront, and no host can take it off the record. On the Fettwise host, each removal is logged in public.

**What member zero seals.** Five kinds of entry, each labeled by kind: design decisions, theories (spoken and crafted), his vision of peer-to-peer and collaborative work, his vision of the supporting business models, and the problems exposed. The first design decision on the list is "no money in the core." His first public entries are this paper set and the protocol's inner workings.

**A named founder.** The record shows "member 0." The paper names Charles Fett, and he states the link between the two once, himself. A named founder is a larger target than an anonymous one, which makes the written exit more important.

**What the founder gets.** His name on the record as the originator, and the businesses he builds beside the core, Fettwise hosting among them. The core charges nothing and captures nothing: an uninterrupted value-creation core, with value capture kept apart from it.

**First test.** A first group of about 200 members on the Fettwise host. Who that group is has not been decided. The first success marker is the first lesson sourced from a member. The 200 is a test, not the goal.

## Layer 4: closing the flywheel

The flywheel is closed when the system runs without its founder. T. S. Eliot's "Little Gidding" makes the point that an ending is where a beginning is made. The founder's end is the system's start.

**Three documented repairs of Bitcoin's core, two of them without its founder.**

| Date | What broke | How it was repaired | Source |
| --- | --- | --- | --- |
| September 17, 2018 | A bug could have let a miner inflate the supply | Fixed versions were released the next day; no exploit was known | [Bitcoin Core disclosure](https://bitcoincore.org/en/2018/09/20/notice/) |
| March 11, 2013 | Versions 0.7 and 0.8 disagreed about block 225,430, and the chain split | Two mining pools downgraded so the old chain won; version 0.8.1 followed | [bitcoin.org notice](https://bitcoin.org/chainfork), [BIP 50](https://raw.githubusercontent.com/bitcoin/bips/master/bip-0050.mediawiki) |
| August 15, 2010 | A bug let one block create about 184 billion coins | A patched client was out within five hours; the fix is credited to Satoshi Nakamoto | [Bitcoin wiki](https://en.bitcoin.it/wiki/CVE-2010-5139) |

Satoshi Nakamoto's last public forum post was on December 12, 2010 ([Blockworks](https://blockworks.co/news/satoshi-nakamoto-last-online)). The last known email from the founder, on April 23, 2011, said he had moved on ([Cointelegraph](https://cointelegraph.com/news/satoshi-nakamoto-final-email-revisited-after-13-years)). The 2013 and 2018 repairs were made by the people left behind. That is a closed flywheel under stress.

**The flywheel rule.** It runs without end only while more fuel is put back than is burned and lost:

```latex
\text{Fuel put back} > \text{Fuel burned} + \text{Fuel escaped}
```

- **Fuel put back** is recorded links. Other people start from your end points, and theirs become part of your starting points. Counting each member's link to every member, themselves included, links grow as the square of the group: 1 member has 1, 3 have 9, 5 have 25, and 200 have 40,000.
- **Fuel burned** is the effort and cost of recording and hosting. AI capture and at-cost hosting keep it low. At-cost hosting puts nothing back; it only pays for what is burned.
- **Fuel escaped** is every idea lost along the way.

**Where ideas are lost, and what the protocol does at each stage**

| Stage in an idea's life | How it is lost | What the protocol does |
| --- | --- | --- |
| Sparked | Never said | The member's AI asks for the spark and seals it in the background |
| Captured | Forgotten | A sealed, dated entry |
| Shaped (refined, shrunk, combined) | Stalled, or cut until it lost what mattered | Each version is its own entry; nothing is overwritten |
| Shared | Held back or buried | Sealing keeps priority, so sharing early is safe |
| Tested | The failure is thrown away | A failure is recorded as a ruled-out path and credited |
| Adopted | Not noticed as useful, or too late | The faucet: the member's AI brings it up at the point of use |
| Built on | Used without credit | A required, signed "built on" link, returned to the author |

Only the first two losses are fatal. Once an idea is recorded it cannot die; it can only go dormant, and a dormant idea can be woken. Two working claims, not yet measured: the most ideas are lost at the first stage, and the most valuable ones are lost at adoption.

**Leading signals.** Adoption starts slowly because people feel these losses late. Early progress is measured by signals, each tied to a stage:

| Signal | Stage it measures |
| --- | --- |
| Sparks recorded per member per week (proposed) | Sparked to captured |
| Record completion | Captured |
| Failures included | Tested |
| "Inspired by" links from other members | Shared |
| Reproductions between members | Adopted |
| Time to the first member-sourced lesson | The whole loop |
| Unlinked members still recording weekly after 30 days (proposed) | The island test |

**Three closing tests**

1. **Mainland.** More than one recorded link to another member's work, per member, on average. Below that, members are islands. In random networks a connected mainland forms once the average passes one link each ([giant component](https://en.wikipedia.org/wiki/Giant_component)). Real networks depend on how links are spread, so this is the first marker, not a guarantee.
2. **Ignition.** Every seeded item in Layer 3 has been replaced by the system's own fuel.
3. **Removal.** One full month in which nothing needed the founder, tracked by his hours per week and the share of lessons and decisions made without him.

**Write the fail line now.** Before adoption, invisible success and invisible failure look the same. A design that cannot fail a test is a belief. The island test and the mainland test are the fail lines.

## Use cases, what is asked, what is given

The same record serves very different people. These are illustrations, not forecasts.

| Who | Situation | What the record does |
| --- | --- | --- |
| A student | Works a problem set with her AI | Her sparks, wrong turns and fixes are sealed as she goes. The record shows which parts the AI drafted, so AI use is not something to hide. |
| A group project | An argument over who did the work | Credit follows what each member signed. |
| A researcher | A study fails | The hypothesis was sealed before the data. The failure is published as a ruled-out path, and others cite it and skip the dead end. |
| A job applicant | Needs proof of skill | Shares a pseudonymous key. The employer reviews the trail blind, then asks for a signed challenge to prove it is hers. |
| A songwriter | A dispute over who wrote it first | The melody was sealed the night it was written, and the date settles it. |
| A family | Recipes, stories, a child's ideas | Kept on the family's own devices, dated, and impossible to rewrite quietly. |
| Any member | The first host disappears | Every record still checks out from members' own copies. |

**What members are asked to do**

1. Record the path, not only the result: sparks, wrong turns and failures.
2. Say what each entry was built on, and sign it.
3. Hold their own key and seed phrase.
4. Check other people's work in their own AI before running it.
5. Put in their own input and effort. The system gives nothing to a member who only takes.

**What members get**

1. Their own record, usable by their AI and portable to any other.
2. Permanent priority: dated proof of who was first.
3. Credit each time someone builds on their work, small contributions and failures included.
4. A shared library of processes, not only finished outputs.
5. People with different views who sharpen an idea.
6. Ownership. No one can sell a member's work as their own without the record showing it. The proof of who made it, and when, is always there, and it is the evidence in any dispute. The record is evidence; the law decides the dispute.
7. No fee and no token in the protocol. Each host states its own terms.

**What credit is not.** On the ledger, credit is not money, and a record is not a patent or any legal protection. Turning credit into real value happens outside the ledger, with hosts and in the markets around it. An idea's defense is that other people still need its author to apply it well, and the record shows who that is.

## How and why it works

The design rests on three things: seven seeds that explain why anyone would start, four rules that explain why it lasts, and the rule of zero from Layer 3.

**The seven seeds.** These are the seven steps of the theory chain in "The Start Is the End," applied to Fettwise.

| Seed | In Fettwise |
| --- | --- |
| 1. The missing gap | No one shows people how to keep and share the path of an idea. The protocol fills that gap. |
| 2. The start is the end | One member's end point is another member's start. The founder's exit is the system's start. |
| 3. There was never a starting line | Nobody approves a new member. People already produce ideas every day; the ideas are simply not recorded. |
| 4. Paths untravelled | Dead ends are recorded as ruled-out paths, so their cost is paid once. |
| 5. The three no-ones | No one fires the gun: posting needs no permission. No one controls the clock: Bitcoin keeps it. No one walks the path for you: members bring their own effort. |
| 6. Someone and no one | There is no owner to wait for, and no owner who can stop it. |
| 7. It is only what we keep on doing | The record lives only while members keep recording. This is the "continuing" term in the rule of zero. |

**The four stability rules**

| Rule | How the design meets it |
| --- | --- |
| Free to join | Anyone can make a key. No ID check, no approval, no fee. |
| Cheap to use well | A member's AI seals entries in the background. Anchoring is batched and costs the member nothing. |
| Costly to abuse | Each selfish move has a counter, listed below. |
| Near impossible to corrupt | A hash chain, signatures, Bitcoin anchors, copies held by members, an open checker, and the right to leave with everything. |

**Costly to abuse: the hidden negative links.** Every group carries links of self-interest that drain fuel. They are named here so each can be made expensive.

| Negative link | Counter |
| --- | --- |
| Taking without saying | The "built on" link is required and signed |
| Holding back | Sealing keeps priority, so sharing early costs nothing |
| Claiming sole credit | The earliest anchor wins |
| Citation rings, which appear at four or five members | Links from outside a group weigh more; random checkers; one person counts once |
| Flooding the ledger with AI-made entries | A small cost that rises with volume, and ledger doublings counted by verified people. Proposed; this is an open hole today. |

**Matching, by choice and by demand.** The public record lets people find each other by what they have actually done. A proposed session for two to four people has five fixed steps: seal apart, reveal, force one bridge between the ideas, name the smallest test, record the result. Nobody is placed. The record describes what someone did and never limits what they may join.

**A market for the work an idea needs next.** Each entry can carry a tag for what it needs: articulation, critical thinking, design, testing, implementation, continuation or adaptation. No price is attached. Whether scarce kinds of work should earn more reputation weight is an open proposal.

**Why metaphor is part of the method.** A metaphor is a link between a field a person already knows and one they have never seen, and it carries a structure across. It is how the few people who can articulate a new vision make it visible to everyone else before it exists. It is also a test. Pushing the pipe picture one step further, to where the water comes out, exposed the missing faucet in this design.

Every picture stops being true somewhere. Water is used up; an idea is not. Credit multiplies when an idea is built on. It does not move from one person to another.

**The method is one loop.** State the idea compressed. Watch how it is read. Specify where it was misread. Step to the next gap. Each pass targets one weak spot. The founder shaped this design that way, and the record is that loop kept.

## The core that resists outside incentives

A shock from outside can hurt the core only as far as the core's reward is tied to something the outside world prices. That is the formula of value:

```latex
\text{Countershock to the core} = \text{Outside shock} \times \text{Coupling}
```

Coupling is the share of the core's reward paid in something the outside world prices, from 0 to 1. Put into the flywheel rule:

```latex
\text{Fuel put back} \times (1 - \text{Coupling} \times \text{Shock}) > \text{Fuel burned} + \text{Fuel escaped}
```

Bitcoin's coupling on the money channel is close to 1, because the people who make blocks are paid in the coin ([release announcement](https://satoshi.nakamotoinstitute.org/emails/cryptography/16/)). When an exchange fails and the price falls, the people securing the core take a pay cut. On the morning FTX filed for bankruptcy, bitcoin fell below $17,000, a level not seen since 2020 ([CBC News](https://www.cbc.ca/lite/story/1.6648872)). The core's coupling on that channel is 0, because it has no coin, no fee and no payment field.

**The four outside incentives, sorted by layer**

| Incentive | Layer | What holds it | What it cannot promise |
| --- | --- | --- | --- |
| Owners | Core | No one owns the format. Any valid entry checks on any machine, with no one's permission. | Every host has an owner. The guard is exit: members keep their keys, entries and proofs. |
| Money | Core | The core has no coin, no fee and no payment field. | Hosts may charge and earn. A host or an outsider can still put a price on a score. |
| Ads | Host | Nothing in the format. Showing ads or not is each host's choice. | The format cannot lock a host's storefront. Some hosts will advertise. |
| Attackers | Core | A rewrite anchors later and loses. A changed file fails its fingerprint. A stamp needs the private key. | A stolen key counts until it is retired. Attacks on scores, such as rings, floods and late reveals, land on hosts. |

Each row was tested at the design level on December 7, 2026, by asking whether its weak point can be turned into its defense. The test itself is not in this release. Owners, Ads and Attackers came out at risk, and Money held. The Money and Ads rows were reworded after that test. Nothing is live yet.

**Where the coupling is not zero.** Zero coupling on money does not mean zero exposure. These are the shocks expected after adoption:

| Shock | How it reaches the core | Status |
| --- | --- | --- |
| Spam that doubles the ledger | On a host that uses the half-life rule, every honest member's weight shrinks. The core is untouched | Not guarded. Fix first: count doublings by verified people. |
| A timestamp read as a truth stamp | The first recorded fraud gets blamed on the protocol | Guard: the narrow claim, "claimed, never verified true" |
| A third party prices the credit | Sold scores or a token reopen the money channel | Partly guarded: many scores, no single number to buy |
| AI platforms close or copy the faucet | Members lose their way in | Proposed: a plain-file format that works with no AI |
| The founder's name | A scandal or a stolen member-zero key hits trust directly | Guard: same rules and a written exit. The protocol carries the Fettwise name, so a separate name is not a guard |
| A host fails or leaks | People blame the protocol for the host | Guarded: keys with members, content off the chain |
| Bitcoin trouble | Fees, timestamp servers closing, a hash break | Guarded: batching, more than one clock, wrap-never-replace |
| Lost or stolen keys | A member loses their record | Open: recovery method undecided |

Zero coupling has a price. No outside money pushes shocks in, and none pulls people in either. That is the Esperanto risk again, and the reason day-one payoff matters.

**What Fettwise does not recover.** The best ideas often stay inside a company or a person by choice. Fettwise recovers what is lost by neglect, not what is kept by choice.

**Posting has to pay more than hiding.** There are three levers. Posting costs almost nothing: that is the protocol. Hiding pays less: that is scoring, since weight fades from the moment of sealing. Posting pays more: that is adoption by people outside who accept the record. The third lever is outside the protocol's control.

**Backlash to expect.** Shocks are not the only resistance. People will object to a permanent record, to being required to use one, to the work of articulating, to a new elite of early or fluent members, and to sharper fights over credit. Employers, lawyers and existing gatekeepers have reasons to resist, and the tie to Bitcoin will put some people off. One objection is treated as a claim to test, not a given: that everyone starting from others' end points makes ideas converge. The proposed signal is branching, the number of distinct directions that grow from one entry.

**The routed closure check.** A second test asks whether value from outside use reaches the people who keep the core running. Applied here: authors are paid in reputation and in their own usable record; the Fettwise host is paid cost and no more, while other hosts may earn; the people who maintain the rulebook and the checker are paid nothing. The loop is not closed for maintainers. One fix within the rules: treat upkeep as a real cost, published as a line in each host's recorded costs. Routing more money inward buys coverage and raises coupling, so this is a trade to be chosen, not a free fix. The test comes from Xubin Luo's 2026 preprint on routed closure, which asks whether outside payment reaches the critical workers by a verifiable route and covers their reward ([arXiv:2605.25372](https://arxiv.org/abs/2605.25372)). A preprint is not peer-reviewed.

**What makes people accept the record as evidence**

1. It cannot be broken, and that has been shown under attack, not claimed.
2. It is cheap to check: one file, one proof, a yes or no.
3. It proves something the checker cares about. A long trail of small sealed entries is strong evidence, because dates cannot be backfilled. One sealed essay is weak.
4. Someone credible accepts it first.

Adoption takes vision, because the thing is almost invisible until it is adopted and battle tested. So the breaking is invited early, while the stakes are small.

## Total value creation

Fettwise creates value in five ways and keeps none of it.

1. **Recovered losses.** Every stage in an idea's life leaks today. Unwritten null results and hours spent searching are the two measured examples in this paper.
2. **Links.** Each recorded link lets one person start where another ended. Links grow as the square of the group.
3. **New combinations.** Possible pairings grow far faster than the library: 100 recorded processes allow 4,950 pairs, and 1,000 allow 499,500. Most will be useless, so checking has to stay cheap.
4. **Learned value.** A recorded failure saves everyone who would have repeated it.
5. **A new kind of record.** How people actually think and work with AI, troubles included, owned by the members who made it.

Money is captured outside the core, by the businesses built beside it: the founder's, members' own, and hosts. They pay back in records and capacity, not cash.

No dollar figure is claimed. The value is measured by the leading signals in Layer 4 and by the businesses the core supports.

## Limits and open questions

- **Not a judge.** The record cannot say whether an idea is true, good or original.
- **Not legal protection.** A record is not a patent or a copyright filing. A lawyer should confirm how it would be treated.
- **A key is not a person.** Verifying one person per ID beyond a single campus is unsolved.
- **Day-one payoff is unproven.** The island test has not been run.
- **Maintainers are unfunded.** See the routed closure check.
- **The spam hole.** On a host that uses the half-life rule, it can be used against honest members until doublings are counted by verified people.
- **One clock, and hosting.** Bitcoin is the only clock today, and someone pays for hosting. The founder names these two holes first. A proposed ranking by risk: day-one payoff, then hosting, then the single clock.
- **Sealing can hide.** A late reveal wins a date and no links, but the date can still be used outside the ledger, and throwaway keys can seal many guesses. Marking late reveals is left to hosts and is not built.
- **Open decisions.** How a host's scoring rules change; key recovery; who the first test group is.
- **Scores differ by host.** Reputation can fragment across hosts, and one dominant host can become the faucet. The guards, exit and an open record, are proposed and not tested.
- **Unmeasured claims.** Which stage loses the most ideas, and which loses the most valuable ones.

## Sources

- Franco, Malhotra and Simonovits, *Science*, 2014, as reported in [Nature news](https://www.nature.com/articles/nature.2014.15787)
- [Source review of the 19% search-time figure](https://ainora.lt/blog/hours-wasted-searching-for-information-studies) (McKinsey Global Institute, 2012; IDC, 2009)
- [Esperanto, Britannica](https://www.britannica.com/topic/Esperanto)
- [Giant component](https://en.wikipedia.org/wiki/Giant_component)
- [OpenTimestamps](https://opentimestamps.org)
- Fettwise source documents: The Start Is the End; Verification (draft); The Ledger, Founderless Design and Fairness; Ledger Protocol (draft v0.1). These are unpublished.
- `v0.2/SPEC.md`, the working construction as built, in this release

Bitcoin history and the routed closure paper, opened December 7, 2026:

- [Bitcoin v0.1 release announcement, January 8, 2009](https://satoshi.nakamotoinstitute.org/emails/cryptography/16/) (Satoshi Nakamoto Institute archive)
- [Bitcoin wiki, 2009 timeline](https://en.bitcoin.it/wiki/2009)
- [Bitcoin wiki, value overflow incident, 2010](https://en.bitcoin.it/wiki/CVE-2010-5139)
- [bitcoin.org, March 2013 chain fork notice](https://bitcoin.org/chainfork) and [BIP 50 post-mortem](https://raw.githubusercontent.com/bitcoin/bips/master/bip-0050.mediawiki)
- [Bitcoin Core, CVE-2018-17144 full disclosure](https://bitcoincore.org/en/2018/09/20/notice/)
- [TechCrunch, Mt. Gox bankruptcy filing, February 28, 2014](https://techcrunch.com/2014/02/28/mt-gox-files-for-bankruptcy)
- [CBC News, FTX bankruptcy filing, November 11, 2022](https://www.cbc.ca/lite/story/1.6648872)
- [Blockworks, Satoshi Nakamoto's last forum post](https://blockworks.co/news/satoshi-nakamoto-last-online) and [Cointelegraph, the last known email](https://cointelegraph.com/news/satoshi-nakamoto-final-email-revisited-after-13-years)
- [Xubin Luo, Routed Closure: Rethinking Value Capture in Decentralized Ecosystems, arXiv:2605.25372, 2026](https://arxiv.org/abs/2605.25372)
