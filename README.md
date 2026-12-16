# OpenGxP

A zero-dependency Python and SQLite kernel that records every change in an append-only hash chain, so you can see who changed a record and whether that history was rewritten.

![Local demo: one controlled document and the audit chain that records it](docs/demo.png)

Interactive walkthrough, on your machine only:

```bash
python3 -m opengxp.demo
```

Then open http://127.0.0.1:8765

The public page is [exp-snowy-nine.vercel.app](https://exp-snowy-nine.vercel.app). As of this writing that host answers with Vercel's `NOT_FOUND`.

## Quickstart

Python 3.10 or newer. Nothing to install.

```bash
python3 -m unittest discover -s tests -t .
python3 -m opengxp.demo
python3 -m opengxp.admin opengxp.db create-user qa1 "Q. Approver" qa
python3 -m opengxp.api opengxp.db 8080
```

`create-user` asks for a password. The API listens on `127.0.0.1` and reads `X-User` and `X-Password` on each request. `python3 -m opengxp.admin opengxp.db verify` prints whether the chain still matches.

```python
from opengxp import open_system
system = open_system("opengxp.db", audit_key=b"replace-this-key!")
```

Set the same secret in `OPENGXP_AUDIT_KEY` when you use the API or `verify` on that file. The key is not written into the database.

## How it works

Lab samples, deviations and CAPA, controlled documents, batch records, and a validation trace matrix are declarative workflows on one kernel (`opengxp/core.py`). A transition checks the current state, the caller's role, an optional reason, and, when the step needs a signature, the password. The previous version stays in the file.

An audit row is the SHA-256 of the previous row's hash plus the time, actor, action, and detail. With an `audit_key`, that digest is an HMAC. Triggers reject updates and deletes of the trail, the signature log, the version snapshots, and a parallel anchor of those hashes. `verify_audit_chain()` recomputes the chain and checks the anchor.

The workflows are inspired by record-keeping practices described in 21 CFR Part 11 and EU GMP Annex 11. OpenGxP is not certified, validated, or a compliance claim against those regulations.

## Limitations

Someone who can drop the triggers and rewrite both the chain and the anchor, and who has the HMAC key if one was set, can build a new history that verifies. The kernel will not append to a chain that does not verify under the key it was given. Replacing the file with an older copy is invisible without a witness outside the database. The API process is trusted, and passwords travel in request headers. There is no SSO and no PostgreSQL. Verification reads the whole trail. Detail is in [THREAT_MODEL.md](THREAT_MODEL.md).

## License

MIT.
