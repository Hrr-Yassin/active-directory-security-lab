"""Provision and independently measure the disposable Samba portability directory."""

import json
import logging
import os
from pathlib import Path
import socket
import sys

DESTINATION = Path("/var/tmp/adie-portability")
CONFIG = DESTINATION / "smb.conf"
REALM = "adie-portability.example.test"
HOST = "portdc." + REALM
READER = "adie-discovery"
SUBJECT = "AdieApplySubject"
PILOT_GROUP = "AdieApplyGroup"
PARENT_GROUP = "AdiePortabilityParent"


def provision_directory(password):
    from samba.auth import system_session
    from samba.provision import provision

    DESTINATION.mkdir(mode=0o700)
    directory = provision(
        logging.getLogger("adie-portability"), system_session(), smbconf=str(CONFIG), targetdir=str(DESTINATION),
        realm=REALM.upper(), domain="ADIEPORT", hostname="portdc", hostip="127.0.0.1",
        dns_backend="SAMBA_INTERNAL", serverrole="active directory domain controller", skip_sysvolacl=True,
    )
    sam = directory.samdb
    ou = "OU=Validation"
    sam.create_ou(f"{ou},{sam.domain_dn()}")
    sam.newuser(READER, password, useusernameascn=True, userou=ou)
    sam.newuser(SUBJECT, None, useusernameascn=True, userou=ou, setpassword=False)
    sam.newgroup(PILOT_GROUP, groupou=ou)
    sam.newgroup(PARENT_GROUP, groupou=ou)
    sam.add_remove_group_members(PILOT_GROUP, [SUBJECT])
    sam.add_remove_group_members(PARENT_GROUP, [PILOT_GROUP])
    sam.newcomputer("AdiePortClient", computerou=ou)
    directory.lp.set("interfaces", "lo")
    directory.lp.set("bind interfaces only", "yes")
    directory.lp.set("server services", "ldap, cldap, dns")
    directory.lp.dump(False, str(CONFIG))


def measure():
    import ldb
    from samba.auth import system_session
    from samba.param import LoadParm
    from samba.samdb import SamDB

    parameters = LoadParm()
    parameters.load(str(CONFIG))
    sam = SamDB(url=str(DESTINATION / "private" / "sam.ldb"), lp=parameters, session_info=system_session(),
                flags=ldb.FLG_RDONLY)
    domain_dn = str(sam.domain_dn())
    filters = {
        "ou": "(objectClass=organizationalUnit)",
        "user": "(&(objectClass=user)(!(objectClass=computer)))",
        "computer": "(objectClass=computer)",
        "group": "(objectClass=group)",
    }
    counts = {kind: len(sam.search(base=domain_dn, scope=ldb.SCOPE_SUBTREE, expression=expression, attrs=["dn"]))
              for kind, expression in filters.items()}
    policy, = sam.search(base=domain_dn, scope=ldb.SCOPE_BASE, attrs=["minPwdLength"])
    ou = f"OU=Validation,{domain_dn}"
    pilot, = sam.search(base=f"CN={PILOT_GROUP},{ou}", scope=ldb.SCOPE_BASE, attrs=["member"])
    parent, = sam.search(base=f"CN={PARENT_GROUP},{ou}", scope=ldb.SCOPE_BASE, attrs=["member"])
    reader, = sam.search(base=f"CN={READER},{ou}", scope=ldb.SCOPE_BASE, attrs=["memberOf", "primaryGroupID"])
    return {
        "domain": parameters.get("realm").casefold(), "sid": str(sam.get_domain_sid()), "counts": counts,
        "minimum_length": int(policy["minPwdLength"][0]),
        "ordinary_reader": not reader.get("memberOf") and int(reader["primaryGroupID"][0]) == 513,
        "pilot_members": sorted(value.decode().casefold() for value in pilot["member"]),
        "parent_members": sorted(value.decode().casefold() for value in parent["member"]),
    }


if __name__ == "__main__":
    os.umask(0o077)
    if socket.gethostname() != HOST or set(os.listdir("/sys/class/net")) != {"lo"}:
        raise SystemExit("The fixture requires the dedicated network-isolated container")
    if sys.argv[1:] == ["provision"]:
        provision_directory(sys.stdin.readline().strip())
    elif sys.argv[1:] == ["measure"]:
        print(json.dumps(measure()))
    else:
        raise SystemExit("Expected provision or measure")
