# infra-kb: scope, limits and what has not been tested

Moved out of the README so it can stay short. Nothing here is hidden: this is the full list.

## What still gets through the secret scan

It is pattern matching, not understanding:

- a value on the line after its name (`password:` then the value indented below, or an INI-style name alone on a line)
- a value in prose or an arrow (`the password is ...`, `password -> ...`, `password - ...`), or after a name with only spaces or a tab and no `:` or `=`
- a secret in the cell next to a name in HTML tables, in a JSON array of pairs (`["password", "..."]`), or in a tabular source whose password column has a name with no known word (such as `Kennwort`, `heslo` or `creds`)
- names spelled with look-alike letters from another alphabet (a Cyrillic `а` in `password`), with letters spread apart (`p a s s w o r d`), or with variation selectors
- a name with a digit in place of other letters than `o` (`pa55word`), or glued to a flag (`mysql -p<value>`)
- a short or simple assigned password (under 8 characters or low entropy) outside a secret column, and a value made only of placeholder words, such as `your-password-here` or `changeme123`
- an unquoted value with a comma or semicolon in its first eight characters, unless it mixes upper case, lower case and digits
- a password column that holds an empty value, `n/a`, `none`, `yes`, `no` or similar, which is left as written
- a Markdown or CSV cell that holds a secret next to a name of more than four words or 40 characters

## What the real models got wrong first

The first run with all eight tools found three false alarms in the sample data, each since fixed:

- The privacy model marked "a Kestrel Freight employee" as a person at 0.62. Real names and numbers score 1.00, so the bar is now 0.7.
- GLiNER read the HTTP status `410` in the carrier notice as a server name. Bare numbers are no longer treated as system names.
- The injection guard flagged a Steps section at 0.94 because one step said to move a key to the vault. Telling someone what to do with a credential is close to what an injection looks like. The planted key now sits in a line that only describes the config (0.14), and the flag stays a warning, never a deletion, for cases like this.

## DNS zone files

`dns_zone` reads A records whose name is a single label, with a TTL written as a number or in BIND units (`1H`, `2D`, `1W`, `1H30M`), a trailing comment, or no name at all (the name above is used). A records for the zone itself (`@`), a wildcard or a dotted name (`ns1.corp`), and ones with an invalid address, are not read; `check` lists their line numbers under "Not read". Other record types, `$INCLUDE` and `$GENERATE` are ignored.

## Citations

- A CSV row that runs over several lines is cited at its first line, so a value further down in it is not on that line.
- A Terraform state or agent list written as one long line is cited at line 1.
- In a service catalog each entry has to be its own `[[service]]` or `[[datastore]]` table.

## Hosts and dates

- A short name and one full name (`web-1` and `web-1.corp`) are taken to be the same host, unless one source lists both. `check` shows each match, so a wrong one can be seen.
- A date in the future is never stale. `last_verified = 2062-01-01` passes `check`.

## Injection guard

The guard is part of ML mode. It scores runbook sections (heading and text). Single values, such as a CSV cell or a front matter field, are not scored in either mode, so an agent should treat everything it reads here as data.

## Reranker

The reranker is not always right: for "promote the standby database" it ranks the session-cache Steps first, because that section says "standby" and "database".

