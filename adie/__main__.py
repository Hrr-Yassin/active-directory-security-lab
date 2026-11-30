import argparse
import getpass
import sqlite3
from pathlib import Path

import uvicorn
from pydantic import TypeAdapter

from .api import create_app
from .auth import CAPABILITIES
from .models import Key
from .settings import load_settings
from .storage import Binding, Store


def main():
    parser = argparse.ArgumentParser(prog="python -m adie")
    modes = parser.add_subparsers(dest="mode", required=True)
    server = modes.add_parser("serve", help="Serve the control plane and its single durable worker")
    server.add_argument("--port", type=int, default=8091)
    user = modes.add_parser("user", help="Create a user or grant a project role")
    user.add_argument("organization")
    user.add_argument("project")
    user.add_argument("username")
    user.add_argument("role", choices=CAPABILITIES)
    user.add_argument("--grant-only", action="store_true")
    backup = modes.add_parser("backup", help="Create a consistent database backup at a new path")
    backup.add_argument("destination", type=Path)
    workspace_backup = modes.add_parser("backup-workspace", help="Archive metadata and referenced document artifacts")
    workspace_backup.add_argument("destination", type=Path)
    workspace_restore = modes.add_parser("restore-workspace", help="Restore and verify a private workspace in a new directory")
    workspace_restore.add_argument("archive", type=Path)
    workspace_restore.add_argument("destination", type=Path)
    schema = modes.add_parser("schema", help="Print a versioned JSON Schema")
    schema.add_argument("--kind", choices=("desired", "profile", "exchange", "external-exchange", "greenfield"), default="desired")
    greenfield = modes.add_parser("greenfield", help="Validate and compile a JSON design for a dedicated new AD DS server")
    greenfield.add_argument("design", type=Path)
    args = parser.parse_args()

    if args.mode == "schema":
        import json
        from .greenfield import GreenfieldDesign
        from .integrations import Exchange, ExternalExchange
        from .models import DesiredState
        from .settings import Profile

        contract = {"desired": DesiredState, "profile": Profile, "exchange": Exchange, "external-exchange": ExternalExchange,
                    "greenfield": GreenfieldDesign}
        print(json.dumps(contract[args.kind].model_json_schema(), indent=2))
    elif args.mode == "greenfield":
        import json
        from .greenfield import GreenfieldDesign, design_plan

        design = GreenfieldDesign.model_validate_json(args.design.read_bytes())
        print(json.dumps(design_plan(design), indent=2))
    elif args.mode in {"backup-workspace", "restore-workspace"}:
        import json
        from .recovery import backup, restore

        result = (backup(load_settings().root, args.destination) if args.mode == "backup-workspace" else
                  restore(args.archive, args.destination))
        print(json.dumps(result, indent=2))
    elif args.mode == "serve":
        uvicorn.run(create_app(), host="127.0.0.1", port=args.port, proxy_headers=False, access_log=False)
    else:
        settings = load_settings()
        store = Store(settings.root)
        if args.mode == "user":
            key = TypeAdapter(Key)
            org, project, username = (key.validate_python(item.casefold()) for item in (args.organization, args.project, args.username))
            password = None if args.grant_only else getpass.getpass("New ADIE password: ")
            if password is not None and not 12 <= len(password) <= 512:
                raise SystemExit("Use an ADIE password of at least 12 characters")
            store.set_user(Binding(org, project), username, password, args.role)
        else:
            import os
            os.umask(0o077)
            with args.destination.open("xb"):
                pass
            with store.db() as source, sqlite3.connect(args.destination) as out:
                source.backup(out)


if __name__ == "__main__":
    main()
