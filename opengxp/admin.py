"""Administrative commands.

  python -m opengxp.admin DB create-user USERNAME "FULL NAME" ROLE[,ROLE...]
  python -m opengxp.admin DB unlock USERNAME
  python -m opengxp.admin DB verify

``create-user`` prompts for a password. ``verify`` exits 0 when the audit chain
matches and 1 when it does not. If the database was opened with an audit key,
set the same value in OPENGXP_AUDIT_KEY.
"""
import getpass
import os
import sys

from . import open_system
from .core import GxPError


def main():
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    db, command = sys.argv[1], sys.argv[2]
    system = open_system(db, audit_key=os.environ.get("OPENGXP_AUDIT_KEY") or None)
    try:
        if command == "create-user" and len(sys.argv) == 6:
            username, full_name, roles = sys.argv[3:]
            password = getpass.getpass(f"Password for {username}: ")
            system.create_user(username, full_name, roles.split(","), password, actor="admin-cli")
            print(f"created {username}")
        elif command == "unlock" and len(sys.argv) == 4:
            system.unlock_user(sys.argv[3], actor="admin-cli")
            print(f"unlocked {sys.argv[3]}")
        elif command == "verify" and len(sys.argv) == 3:
            ok, bad = system.verify_audit_chain()
            where = "" if bad is None else bad
            print(f"intact={'true' if ok else 'false'} first_bad_seq={where}")
            sys.exit(0 if ok else 1)
        else:
            sys.exit(__doc__)
    except GxPError as exc:
        sys.stderr.write(str(exc) + "\n")
        sys.exit(1)
    finally:
        system.close()


if __name__ == "__main__":
    main()
