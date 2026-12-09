# Implementation notes

Release policy is an opt-in extension. A threshold applies before exception evaluation affects the decision. An exception is bound to one exact package/advisory identity, its authorized maximum severity, an independently approved ticket, and a bounded inclusive lifetime. Every finding carries a reason and exception state. Old high risks can be treated strictly with block_existing. The fictional fixture has an existing high-risk advisory with a valid waiver and a new critical advisory whose waiver only approved high severity. Ticket IDs are audit references, not cryptographic authentication. This tool has no network access or dependency execution.

Run the extended fixture:

```sh
python3 main.py examples/extended.json
```
