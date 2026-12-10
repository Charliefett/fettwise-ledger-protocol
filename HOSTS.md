# Hosts

A host is a web address that serves a ledger folder (`v0.2/SPEC.md`, section 11). A host holds no key and decides nothing. A changed copy fails the check, and any copy that passes is as good as any other.

| Host | Address | Run by |
| --- | --- | --- |
| This repository | `ledger/` in a clone | Charles Fett |
| fettventures.com | https://www.fettventures.com/ledger | Charles Fett |

The two are separate copies. An entry merged here is not copied to fettventures.com automatically.

## List your own

Serve a folder made with `python3 host.py publish` from any static web server, then open a pull request that adds one row to the table above. Send it as a pull request of its own: one that also adds an entry is refused by the check (`ENTRIES.md`).

A row in this list is not an endorsement. Nobody has to trust a host: fetching checks every file before it is written.

```
cd v0.2
python3 host.py fetch --from <address> --to mycopy <entry-id>
python3 checker.py ledger mycopy
```
