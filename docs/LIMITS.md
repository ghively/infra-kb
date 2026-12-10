# infra-kb: scope, limits and what has not been tested

Moved out of the README so it can stay short. Nothing here is hidden: this is the full list.

## What still gets through the secret scan

What still gets through the secret scan (it is pattern matching, not understanding):

- a value on the line after its name (`password:` then the value indented below, or an INI-style name alone on a line)
- a value in prose or an arrow (`the password is ...`, `password -> ...`, `password - ...`), or after a name with only spaces or a tab and no `:` or `=`
- a secret in the cell next to a name in HTML tables, in a JSON array of pairs (`["password", "..."]`), or in a tabular source whose password column has a name with no known word (such as `Kennwort`, `heslo` or `creds`)
- names spelled with look-alike letters from another alphabet (a Cyrillic `а` in `password`), with letters spread apart (`p a s s w o r d`), or with variation selectors
- a name with a digit in place of other letters than `o` (`pa55word`), or glued to a flag (`mysql -p<value>`)
- a short or simple assigned password (under 8 characters or low entropy) outside a secret column, and a value that reads like a documentation placeholder
- a password column that holds an empty value, `n/a`, `none`, `yes`, `no` or similar, which is left as written
- a Markdown or CSV cell that holds a secret next to a name of more than four words or 40 characters

## What the real models got wrong first

**What the real models got wrong first.** The first run with all eight tools found three false alarms in the sample data, each since fixed:

- The privacy model marked "a Kestrel Freight employee" as a person at 0.62. Real names and numbers score 1.00, so the bar is now 0.7.
- GLiNER read the HTTP status `410` in the carrier notice as a server name. Bare numbers are no longer treated as system names.
- The injection guard flagged a Steps section at 0.94 because one step said to move a key to the vault. Telling someone what to do with a credential is close to what an injection looks like. The planted key now sits in a line that only describes the config (0.14), and the flag stays a warning, never a deletion, for cases like this.

## DNS zone files

`dns_zone` reads A records whose name is a single label, with a TTL written as a number or in BIND units (`1H`, `2D`, `1W`, `1H30M`). Records with a dotted name (`ns1.corp`) or a trailing comment are skipped. On a real public zone file used as a test, 21 record lines were skipped for those two reasons.

## Reranker

The reranker is not always right: for "promote the standby database" it ranks the session-cache Steps first, because that section says "standby" and "database".

