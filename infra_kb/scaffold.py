"""`python -m infra_kb init <folder>`: start a data folder for your own knowledge base.

The folder gets a sources.toml that explains every setting, and three small example
sources (a host list, a team list and one runbook) so the first build works before
you add anything. Replace the examples with exports from your own systems.
"""

from __future__ import annotations

from pathlib import Path

SOURCES_TOML = '''\
# Every source this knowledge base reads. Paths are relative to this folder.
# Build and use it from anywhere:
#   python -m infra_kb --data {folder} check
#   python -m infra_kb --data {folder} ask "who owns example-web-01?"
# The store is kept in {folder}/.kb/ and rebuilds by itself whenever a file here changes.

# Judge staleness against a fixed date. Leave it out to use today's date.
# as_of = 2026-01-31

# Properties that can only have one true value. When two sources disagree on one of
# these it is reported as a conflict. ip_address, os, status, owned_by and a few more
# are already on the list; add your own here.
single_valued = ["rack"]

# Each [[source]] needs id, path and collector. The rest is optional:
#   collected_at   when the export was taken (default: as_of, or the build date)
#   max_age_days   how long its facts are trusted before they are flagged stale (default 365)
#   description    a name for it in answers (default: the id)
#
# Collectors:
#   table_csv          any CSV where each row describes one thing (see the options below)
#   cmdb_csv           host inventory: hostname, ip_address, os, environment, location,
#                      status, owner_team, last_verified
#   teams_csv          team list: team, display_name, chat_channel, pager_rotation
#   backup_csv         backup report: host, last_success (host names are matched to known hosts)
#   dns_zone           a BIND zone file (A records)
#   terraform_state    a terraform.tfstate with vsphere_virtual_machine resources
#   monitoring_agents  JSON: {{"agents": [{{"hostname", "os", "last_seen"}}]}}
#   service_catalog    TOML: [[service]] and [[datastore]] with owner_team, depends_on, runs_on
#   runbooks_md        a folder of Markdown files. Front matter (title, applies_to,
#                      last_reviewed, system_owner) is optional.
#
# If your CSV uses other column names, map them instead of renaming the file:
#   [source.options.columns]
#   hostname = "Server Name"     # the collector's name = the name in your file
# Dates are read as YYYY-MM-DD, or set date_format = "%m/%d/%Y" in [source.options].

[[source]]
id = "inventory"
path = "raw/inventory.csv"
collector = "table_csv"
collected_at = {today}
max_age_days = 90
description = "Host inventory"

[source.options]
subject = "name"                     # the column that names each row's thing
kind = "host"                        # host, service, database, team, ... (default "item")
date_column = "checked"              # when each row was last confirmed (optional)
edges = {{ owner = "owned_by" }}       # columns that name another thing: owned_by,
                                     # depends_on, runs_on or documented_by
# fields = {{ ip = "ip_address" }}     # keep only these columns, renamed; default keeps every column

[[source]]
id = "teams"
path = "raw/teams.csv"
collector = "table_csv"
collected_at = {today}
description = "Team list"

[source.options]
subject = "team"
kind = "team"
fields = {{ channel = "chat_channel", pager = "pager_rotation" }}

[[source]]
id = "runbooks"
path = "raw/runbooks"
collector = "runbooks_md"
collected_at = {today}
description = "Runbooks"
'''

INVENTORY_CSV = """\
name,ip_address,os,rack,owner,checked
example-web-01,10.0.0.11,Ubuntu 24.04,R1,example-team,{today}
example-db-01,10.0.0.21,Debian 12,R2,example-team,{today}
"""

TEAMS_CSV = """\
team,channel,pager
example-team,#example-team,example-oncall
"""

RUNBOOK_MD = """\
---
title: Restart the web server
applies_to: example-web-01
last_reviewed: {today}
---
# Restart the web server

Replace this file with your own runbooks. Each heading starts a searchable section,
and any known system named in the text (such as example-db-01) is linked to it.

## Steps

1. Log in to example-web-01.
2. Restart the web service and check that it can reach example-db-01.
"""

GITIGNORE = ".kb/\n"


def init(folder: Path, today: str) -> list[Path]:
    """Write the starter files into folder. Refuses to touch a folder that already has files."""
    if folder.exists() and any(folder.iterdir()):
        raise FileExistsError(f"{folder} is not empty; pick a new folder")
    files = {
        "sources.toml": SOURCES_TOML.format(folder=folder.as_posix(), today=today),
        "raw/inventory.csv": INVENTORY_CSV.format(today=today),
        "raw/teams.csv": TEAMS_CSV,
        "raw/runbooks/restart-web.md": RUNBOOK_MD.format(today=today),
        ".gitignore": GITIGNORE,
    }
    written = []
    for rel, text in files.items():
        path = folder / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        written.append(path)
    return written
