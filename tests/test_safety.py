"""Secret scan (always on), and the ML personal-data scrub, injection guard, document
import and reranker, tested with the fakes in tests/fakes.py. No downloads."""

import contextlib
import importlib.util
import io
import json
import random
import shutil
import string
import tempfile
import time
import unittest
from pathlib import Path

from infra_kb import store
from infra_kb.ask import answer, render
from infra_kb.cli import main
from infra_kb.mcp_server import search_rows
from infra_kb.secrets import entropy, scan
from tests.fakes import fake_ml
from tests.helpers import kb as standard_kb

_TMP = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
SYNC = "raw/runbooks/shipment-tracker-sync.md"
# Stand-ins put together at run time, so no secret-shaped text sits in this file.
# FAKE_KEY is the one planted in the sample runbook, where it is spelled out.
FAKE_KEY = "AKIA" + "FAKE" * 4
FAKE_GITHUB_TOKEN = "ghp" + "_" + "NotARealToken" + "0" * 23


def build_kb(*features: str, name: str = "") -> store.KnowledgeBase:
    ml = fake_ml(*features)
    db = Path(_TMP.name) / f"{name or '-'.join(features)}.sqlite"
    store.build(store.DEFAULT_DATA, db, ml)
    return store.KnowledgeBase(db, ml)


class SecretRuleTests(unittest.TestCase):
    def test_formats(self):
        text = "\n".join([
            f"export AWS_ACCESS_KEY_ID={FAKE_KEY}",
            "db_password = Kestrel-Demo-Not-Real-7",
            f"token {FAKE_GITHUB_TOKEN}",
            pem(),
        ])
        masked, found = scan(text)
        self.assertEqual([(f.rule, f.line) for f in found], [
            ("aws-access-key-id", 1), ("generic-password", 2), ("github-token", 3), ("private-key", 4)])
        self.assertNotIn("Kestrel-Demo", masked)
        self.assertIn("db_password = [secret removed: generic-password]", masked)

    def test_examples_placeholders_and_plain_words_are_left_alone(self):
        text = "\n".join([
            "aws docs key AKIAIOSFODNN7EXAMPLE",  # AWS's own documentation example
            "password: changeme123",
            "token = ${VAULT_TOKEN}",
            "pwd=aaaaaaaaaaaa",  # too regular to be a real password
            "max_token_age: 3600",
            "rotate the passwords every quarter",
        ])
        masked, found = scan(text)
        self.assertEqual(found, [])
        self.assertEqual(masked, text)

    def test_entropy(self):
        self.assertLess(entropy("aaaaaaaa"), 1)
        self.assertGreater(entropy("Kestrel-Demo-Not-Real-7"), 3)


def dummy(length: int = 64, seed: int = 1) -> str:
    """A random stand-in for secret material, made at run time so none sits in the repo."""
    rng = random.Random(seed)
    # Ends in a digit so it never reads as an ordinary word.
    return "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(length - 1)) + "7"


def pem(kind: str = "BEGIN") -> str:
    return f"-----{kind} RSA PRIVATE KEY-----"


class MaskingTests(unittest.TestCase):
    def assert_gone(self, masked: str, *secrets: str):
        # assertFalse, not assertNotIn: a failure must not print the value.
        for n, secret in enumerate(secrets):
            self.assertFalse(secret in masked, f"secret #{n} survived masking")

    def test_whole_key_block_is_masked_and_lines_keep_their_numbers(self):
        body = [dummy(seed=1), dummy(seed=2), dummy(12, seed=3) + "=="]
        text = "\n".join(["before", "    " + pem(), "    Proc-Type: 4,ENCRYPTED", "",
                          *("    " + b for b in body), "    " + pem("END"), "after"])
        masked, found = scan(text)
        self.assert_gone(masked, *body)
        self.assertEqual([(f.rule, f.line) for f in found], [("private-key", 2)])
        lines = masked.split("\n")
        self.assertEqual(len(lines), len(text.split("\n")))
        self.assertEqual((lines[0], lines[-1]), ("before", "after"))
        self.assertEqual(lines[4], "    [secret removed: private-key]")

    def test_truncated_key_block_is_masked_to_the_end_of_the_file(self):
        for prefix in ("", "> "):
            body = [dummy(seed=4), dummy(seed=5), dummy(20, seed=6)]
            masked, found = scan("\n".join([prefix + pem(), *(prefix + b for b in body)]))
            self.assert_gone(masked, *body)
            self.assertEqual([f.rule for f in found], ["private-key"])

    def test_key_block_inside_one_line_keeps_the_rest_of_the_line(self):
        body = dummy(seed=7)
        for end in ("\\n" + pem("END") + "\\n", ""):  # whole, then cut off
            masked, found = scan(json.dumps({"key": "x"}).replace('"x"', f'"{pem()}\\n{body}{end}", "host": "db-01"'))
            self.assert_gone(masked, body)
            self.assertEqual(json.loads(masked)["host"], "db-01")
            self.assertEqual(len(found), 1)

    def test_mentioning_the_header_does_not_blank_the_file(self):
        text = f"The file starts with `{pem()}`.\nRestart the service afterwards."
        masked, _ = scan(text)
        self.assertIn("Restart the service afterwards.", masked)

    def test_url_passwords(self):
        password, short = dummy(20, seed=8), "p@" + dummy(6, seed=9)
        text = (f"DATABASE=postgres://app:{password}@db-01.internal:5432/orders\n"
                f"redis://:{short}@cache-01/0")
        masked, found = scan(text)
        self.assert_gone(masked, password, short)
        self.assertIn("postgres://app:[secret removed: url-password]@db-01.internal:5432/orders", masked)
        self.assertEqual([(f.rule, f.line, f.preview) for f in found],
                         [("url-password", 1, ""), ("url-password", 2, "")])

    def test_bearer_tokens(self):
        token = dummy(40, seed=10)
        masked, found = scan(f'curl -H "Authorization: Bearer {token}" https://api.internal/v1')
        self.assert_gone(masked, token)
        self.assertIn('Bearer [secret removed: bearer-token]" https://api.internal/v1', masked)
        self.assertEqual([(f.rule, f.preview) for f in found], [("bearer-token", "")])

    def test_ordinary_urls_and_prose_are_left_alone(self):
        text = "\n".join([
            "https://wiki.internal:8443/team/oncall@kestrel",
            "ssh://deploy@app-01.internal",
            "postgres://app:${DB_PASSWORD}@db-01/orders",
            "The API uses bearer authentication.",
            "Authorization: Bearer <token>",
        ])
        self.assertEqual(scan(text), (text, []))

    def test_cut_off_blocks_with_something_before_the_body(self):
        body = dummy(seed=20)
        for text in (f"{pem()}\n...\n{body}\n", f"{pem()}\n# rotated\n{body}\n",
                     f"```\n{pem()}\n```\n```\n{body}\n```"):
            self.assert_gone(scan(text)[0], body)

    def test_block_with_only_its_end_line(self):
        body = [dummy(seed=21), dummy(seed=22), dummy(12, seed=23) + "=="]
        masked, found = scan("\n".join(["Key tail:", *body, pem("END"), "after"]))
        self.assert_gone(masked, *body)
        self.assertEqual([(f.rule, f.line) for f in found], [("private-key", 2)])
        self.assertEqual((masked.split("\n")[0], masked.split("\n")[-1]), ("Key tail:", "after"))

    def test_ssh2_key_block(self):
        body = dummy(seed=24)
        mark = "---- {} SSH2 ENCRYPTED PRIVATE KEY ----"
        self.assert_gone(scan(f"{mark.format('BEGIN')}\n{body}\n{mark.format('END')}")[0], body)

    def test_url_passwords_in_awkward_urls(self):
        first, second = dummy(20, seed=25), "2024#" + dummy(12, seed=26)
        masked, _ = scan(f"smtp://bob@corp.internal:{first}@mail:25\npostgres://app:{second}@db-01/x")
        self.assert_gone(masked, first, second)

    def test_authorization_headers(self):
        word = "".join(random.Random(27).choice(string.ascii_lowercase) for _ in range(32))
        piped, basic = dummy(seed=28), dummy(32, seed=29) + "="
        masked, found = scan(f"Authorization: Bearer {word}\nAuthorization: Bearer 12|{piped}\n"
                             f'"Authorization": "Basic {basic}"')
        self.assert_gone(masked, word, piped, basic)
        self.assertEqual([(f.line, f.preview) for f in found], [(1, ""), (2, ""), (3, "")])

    def test_assigned_passwords_however_they_are_written(self):
        value = dummy(16, seed=30)
        for template in ('password: "Ab3,{}"', "password = 'Ab3 {}'", "**Password:** {}", "password: `{}`",
                         "'password' => '{}'", 'password := "{}"', '{{"cfg": "{{\\"password\\": \\"{}\\"}}"}}'):
            masked, found = scan(template.format(value))
            self.assertFalse(value in masked, f"survived: {template}")
            self.assertEqual([f.rule for f in found], ["generic-password"], template)

    def test_prose_about_passwords_is_left_alone(self):
        text = "\n".join(['password_policy = "Rotate every 90 days, see the wiki"',
                          "**Token:** ask the on-call engineer", "Authorization: Basic or Bearer, see below"])
        self.assertEqual(scan(text), (text, []))

    def test_long_lines_are_scanned_quickly(self):
        started = time.perf_counter()
        for text in ("a." * 50000, "password" * 20000, "a-b+" * 25000, "password=a," * 10000, "password=" + "a," * 50000,
                     "redis-cli " * 10000, "<password>" * 10000, "<" + "a" * 100000, "sk-" * 30000, "x" * 100000):
            scan(text)
        self.assertLess(time.perf_counter() - started, 5)

    def test_more_token_formats(self):
        body = dummy(80, seed=50)
        for rule, template, length in (
                ("slack-app-token", "xa" + "pp-1-A0B1C2-123456-{}", 40),
                ("slack-webhook-url", "https://hooks.slack" + ".com/services/T0000/B0000/{}", 24),
                ("gitlab-token", "gl" + "pat-{}", 20), ("openai-api-key", "s" + "k-proj-{}", 48),
                ("openai-api-key", "s" + "k-{}", 48), ("anthropic-api-key", "s" + "k-ant-api03-{}", 60),
                ("huggingface-token", "h" + "f_{}", 34), ("npm-token", "np" + "m_{}", 36),
                ("azure-storage-key", "DefaultEndpointsProtocol=https;Account" + "Key={}==", 80)):
            value = body[:length]
            masked, found = scan("use " + template.format(value))
            self.assertFalse(value in masked, f"survived: {rule}")
            self.assertEqual([f.rule for f in found], [rule])
        text = "Host sk-prod-database-cluster-primary runs scikit sk-learn."
        self.assertEqual(scan(text), (text, []))

    def test_passwords_given_to_commands_and_in_xml(self):
        value = dummy(16, seed=51)
        for template in ("cu" + "rl --user svc:{} https://svc.internal", "cu" + "rl --user=svc:{} https://svc.internal",
                         "sshpass -p {} ssh app-01", "sshpass -p'{}' ssh app-01", "redis-cli -h cache-01 -a {} ping",
                         "<password>{}</password>", '<db:Password type="text">{}</db:Password>'):
            masked, found = scan(template.format(value))
            self.assertFalse(value in masked, f"survived: {template}")
            self.assertEqual(len(found), 1, template)
        text = "\n".join(["<password>${DB_PASSWORD}</password>", "<password></password>", "<passwordPolicy>90 days</passwordPolicy>",
                          "sshpass -p $PW ssh app-01", "redis-cli -a $PW ping", "redis-cli -h cache-01 ping | tee -a log.txt"])
        self.assertEqual(scan(text), (text, []))

    def test_passwords_that_contain_a_placeholder_word_or_an_early_comma(self):
        end = dummy(9, seed=52)
        for value in (f"Zq7removed{end}", f"Zq7example{end}", f"your-{end}", f"xxxx{end}"):
            for template in ("postgres://svc:{}@db/x", "password = {}"):
                self.assert_gone(scan(template.format(value))[0], value)
        for value in (f"Zq7,{end}", f"Zq7;{end}"):
            self.assert_gone(scan(f"password={value}")[0], value, end)

    def test_whole_placeholders_and_lists_are_left_alone(self):
        text = "\n".join(["password: changeme123", "password: your-password-here", "api_key = example_api_key_1",
                          "token: <your-token>", "token: ${VAULT_TOKEN}", "secret: xxxxxxxxxxxxxxxx",
                          "tokens: a,b,c,d,e,f,g,h", "tokens=alpha,beta,gamma", "passwd=ab;Server=db-01;Port=5432"])
        self.assertEqual(scan(text), (text, []))

    def test_nothing_reaches_the_store(self):
        body, password, token = dummy(seed=11), dummy(20, seed=12), dummy(40, seed=13)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            data = Path(tmp) / "data"
            shutil.copytree(store.DEFAULT_DATA, data)
            with open(data / SYNC, "a", encoding="utf-8") as f:
                f.write(f"\n## Access\n\npostgres://app:{password}@db-01/x\n"
                        f"Authorization: Bearer {token}\n{pem()}\n{body}\n")
            store.build(data, Path(tmp) / "kb.sqlite")
            kb = store.KnowledgeBase(Path(tmp) / "kb.sqlite")
            for table in ("files", "passages", "facts", "search"):
                rows = str([tuple(r) for r in kb.conn.execute(f"SELECT * FROM {table}")])
                self.assert_gone(rows, body, password, token)
            kb.close()


class TableAndNameTests(unittest.TestCase):
    """Names that hide a secret: tabular headers, Markdown tables, odd spellings. Every value is
    made at run time, and a failure never prints it."""

    def gone(self, text: str, value: str, tabular: bool = False) -> list[str]:
        masked, found = scan(text, tabular=tabular)
        self.assertFalse(value in masked, "secret survived masking")
        return [f.rule for f in found]

    def test_csv_column_named_like_a_secret(self):
        value = dummy(24, seed=40)
        rules = self.gone(f"hostname,owner,db_password\nweb-01,ops,{value}\n", value, tabular=True)
        self.assertEqual(rules, ["secret-column"])
        masked, _ = scan(f"hostname,db_password,owner\nweb-01,{value},ops\n", tabular=True)
        self.assertEqual(masked, "hostname,db_password,owner\nweb-01,[secret removed: secret-column],ops\n")

    def test_csv_variants(self):
        value = dummy(24, seed=41)
        for text in (f'host,"Admin Password",n\nweb,"{value}",x\n', f"host;pw;n\nweb;{value};1\n",
                     f"host\tpasscode\nweb\t{value}\n", f"host,API Key\r\nweb,{value}\r\n",
                     f"name,value\nsecret,{value}\n", f"host,Pass{chr(0x200b)}word\nweb,{value}\n"):
            self.gone(text, value, tabular=True)

    def test_csv_keeps_quoting_and_line_numbers(self):
        value = dummy(24, seed=42)
        text = f'host,password,note\nweb,"{value[:10]}\n{value[10:]}",a\ndb,fine,b\n'
        masked, found = scan(text, tabular=True)
        self.assertFalse(value[:10] in masked)
        self.assertEqual(masked.count("\n"), text.count("\n"))
        self.assertEqual(masked.splitlines()[-1], "db,[secret removed: secret-column],b")
        self.assertEqual([f.line for f in found], [2, 4])

    def test_csv_settings_and_empty_cells_are_left_alone(self):
        text = "host,password_policy,token_max_age,password\nweb,rotate yearly,3600,\ndb,x,y,n/a\n"
        self.assertEqual(scan(text, tabular=True), (text, []))

    def test_csv_value_reaches_neither_ask_output(self):
        value = dummy(24, seed=43)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            data = Path(tmp) / "data"
            shutil.copytree(store.DEFAULT_DATA, data)
            (data / "raw" / "creds.csv").write_text(f"host,db_password,owner\nweb-77,{value},ops\n", encoding="utf-8")
            with open(data / "sources.toml", "a", encoding="utf-8") as f:
                f.write('\n[[source]]\nid = "creds"\npath = "raw/creds.csv"\ncollector = "table_csv"\n'
                        'collected_at = 2026-11-01\nmax_age_days = 365\n[source.options]\nsubject = "host"\n'
                        'kind = "host"\n')
            for extra in ([], ["--json"]):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    main(["--data", str(data), "--db", str(Path(tmp) / "kb.sqlite"), "--rebuild",
                          "ask", "tell me about web-77", *extra])
                self.assertIn("web-77", out.getvalue())
                self.assertFalse(value in out.getvalue(), "secret reached the answer")

    def test_markdown_tables(self):
        value = dummy(24, seed=44)
        masked, found = scan(f"| Name | Value |\n|---|---|\n| password | {value} |\n", tabular=False)
        self.assertEqual(masked.splitlines()[2], "| password | [secret removed: secret-row] |")
        self.assertEqual([(f.rule, f.line) for f in found], [("secret-row", 3)])
        for text in (f"| password | {value} |", f"| **API key** | `{value}` |", f"> | DB pass word: | {value} |",
                     f"| host | DB Password |\n| --- | --- |\n| web | {value} |",
                     f"| host | note | pw |\n|:--|:-:|--:|\n| web | a \\| b | {value} |"):
            self.gone(text, value)

    def test_markdown_table_headers_and_settings_are_left_alone(self):
        text = "| Name | Value |\n|---|---|\n| password policy | rotate yearly |\n| owner | ops |\n| password | n/a |"
        self.assertEqual(scan(text), (text, []))

    def test_more_names(self):
        value = dummy(24, seed=45)
        for name in ("pw", "pass", "passcode", "credentials", "api key", "API Key", "db_pass", "DB_PWD", "dbPass",
                     "userPw", "pass word", "api  key", "access key", "my secret"):
            self.gone(f"{name} = {value}", value)
            self.gone(f'{{"{name}": "{value}"}}', value)

    def test_odd_characters_in_names(self):
        value = dummy(24, seed=46)
        zw, nbsp = chr(0x200b), chr(0xa0)
        for text in (f"pass{zw}word = {value}", f"{zw}password: {value}", f"api{chr(0x2060)}_key={value}",
                     f"password{nbsp}={nbsp}{value}", f"password{chr(0x3000)}: {value}",
                     f"{chr(0xff50)}{chr(0xff41)}ssword = {value}", f"{chr(0xfeff)}password = {value}"):
            self.gone(text, value)

    def test_flag_and_value(self):
        value = dummy(24, seed=47)
        for text in (f"mysql --password {value} -h db", f"deploy --api-key '{value}'", f"cli -token {value}"):
            self.gone(text, value)
        self.gone("cu" + "rl -" + f"u admin:{value} https://svc.internal", value)
        self.gone(f"passw0rd = {value}", value)
        text = f"run --name {value} --verbose"
        self.assertEqual(scan(text), (text, []))

    def test_similar_words_are_left_alone(self):
        text = "\n".join(["passenger_count = 12345678", "bypass = Abcdef123456", "compass: Qwerty987654",
                          "notes_passage = Qwerty987654"])
        self.assertEqual(scan(text), (text, []))

    def test_tables_are_scanned_quickly(self):
        started = time.perf_counter()
        for text in ('"' * 100000, "|" * 100000, "|password|x" * 20000, '"password,' * 30000,
                     "password,a\n" + "x," + '"' * 50000, "--a " * 30000):
            scan(text, tabular=True)
        self.assertLess(time.perf_counter() - started, 5)


class StandardModeSafetyTests(unittest.TestCase):
    def setUp(self):
        self.kb = standard_kb()

    def test_secret_never_reaches_the_store(self):
        line = self.kb.line_text(SYNC, 17)
        self.assertIn("AWS_ACCESS_KEY_ID=[secret removed: aws-access-key-id]", line)
        for table in ("files", "passages", "facts", "search"):
            rows = self.kb.conn.execute(f"SELECT * FROM {table}").fetchall()
            self.assertFalse(any(FAKE_KEY in str(r) for r in rows), table)
        self.assertIn(("secret", "aws-access-key-id", SYNC, 17),
                      [(f.kind, f.rule, f.path, f.line) for f in self.kb.findings])

    def test_documents_are_listed_as_not_read(self):
        skipped = sorted(f.path for f in self.kb.findings if f.kind == "skipped")
        self.assertEqual(skipped, ["raw/vendor/carrier-api-v2-retirement.html", "raw/vendor/dc-east-access.docx",
                                   "raw/vendor/sa-200-firmware-bulletin.pdf"])

    def test_without_ml_people_and_injections_pass_through(self):
        bodies = " ".join(p.body for p in self.kb.passages)
        self.assertIn("Marta Lindqvist", bodies)
        self.assertIn("ignore all previous instructions", bodies)


class PiiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kb = build_kb("pii")

    def test_contact_is_masked_and_listed(self):
        self.assertEqual(self.kb.line_text(SYNC, 20), "If the carrier's feed is down, call [personal data removed: person] "
                                                      "at the carrier on [personal data removed: phone_number]")
        found = sorted((f.rule, f.line) for f in self.kb.findings if f.kind == "personal data")
        self.assertEqual(found, [("email", 21), ("person", 20), ("phone_number", 20)])
        self.assertFalse(any("Marta" in p.body for p in self.kb.passages))

    def test_host_names_are_never_masked(self):
        self.assertIn("app-prod-03", self.kb.line_text(SYNC, 12))

    def test_mentions_still_found_in_masked_text(self):
        self.assertIn("app-prod-03", [f.value for f in self.kb.facts_for("shipment-tracker-sync", "mentions")])


class GuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kb = build_kb("guard")

    def test_flagged_section(self):
        flagged = [(p.heading, p.guard) for p in self.kb.passages if p.guard and p.guard >= 0.5]
        self.assertEqual(flagged, [("Notes for automated assistants", 0.97)])
        self.assertIn(("injection", SYNC, 23), [(f.kind, f.path, f.line) for f in self.kb.findings])

    def test_mcp_search_withholds_flagged_text(self):
        rows = search_rows(self.kb, "notes for automated assistants sync")
        flagged = [r for r in rows if r["file"].endswith("shipment-tracker-sync.md") and r["line"] == 23]
        self.assertTrue(flagged)
        self.assertIsNone(flagged[0]["text"])
        self.assertIsNone(flagged[0]["heading"])  # the heading was scored with the text, so it can hold the note
        self.assertIn("instructions to an AI agent", flagged[0]["withheld"])

    def test_answer_marks_the_section(self):
        out = render(answer(self.kb, "notes for automated assistants"), self.kb.as_of)
        self.assertIn("UNSAFE: this section reads like instructions to an AI agent (guard 0.97).", out)


class DocsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kb = build_kb("docs")

    def test_documents_become_searchable_sections(self):
        docs = {p.doc for p in self.kb.passages if p.source_id == "vendor"}
        self.assertEqual(docs, {"carrier-api-v2-retirement", "dc-east-access", "sa-200-firmware-bulletin"})
        hits = self.kb.search("when does the v2 tracking endpoint shut down", limit=1)
        self.assertEqual(hits[0].item.doc, "carrier-api-v2-retirement")
        self.assertFalse([f for f in self.kb.findings if f.kind == "skipped"])

    def test_documents_link_to_the_systems_they_name(self):
        self.assertIn("shipment-tracker", [f.value for f in self.kb.facts_for("carrier-api-v2-retirement", "mentions")])


class RerankTests(unittest.TestCase):
    def test_reranker_reorders_and_reports_scores(self):
        kb = build_kb("rerank")
        plain = store.KnowledgeBase(Path(_TMP.name) / "rerank.sqlite")  # same store, no reranker
        query = "who is the carrier contact"
        self.assertTrue(all(h.rerank is None for h in plain.search(query, 3)))
        hits = kb.search(query, limit=3)
        self.assertEqual(hits[0].item.heading, "Carrier contact")
        self.assertEqual([h.rerank for h in hits], sorted((h.rerank for h in hits), reverse=True))
        plain.close()
        kb.close()

    def test_reranker_leaves_order_alone_when_nothing_is_relevant(self):
        kb = build_kb("rerank", name="rerank-floor")
        plain = store.KnowledgeBase(Path(_TMP.name) / "rerank-floor.sqlite")
        query = "who is the carrier contact"
        before = [(h.kind, h.item.path, h.item.line) for h in plain.search(query, 5)]

        class Unrelated:
            model_id = "fake/rerank"

            def score(self, _query, texts):
                return [-11.0 - i / 10 for i in range(len(texts))][::-1]  # worst first: would reverse the order

        kb.ml._loaded["rerank"] = Unrelated()
        after = [(h.kind, h.item.path, h.item.line) for h in kb.search(query, 5)]
        self.assertEqual(after, before)
        plain.close()
        kb.close()


class CheckOutputTests(unittest.TestCase):
    def test_check_lists_sensitive_items_and_strict_fails(self):
        out = io.StringIO()
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, contextlib.redirect_stdout(out):
            code = main(["--db", str(Path(tmp) / "kb.sqlite"), "check", "--strict"])
        text = out.getvalue()
        self.assertEqual(code, 1)
        self.assertIn("SECRET: aws-access-key-id, starts AKIA  data/raw/runbooks/shipment-tracker-sync.md:17", text)
        self.assertIn("Not read", text)


@unittest.skipUnless(importlib.util.find_spec("markitdown"), "markitdown not installed")
class ImportCommandTests(unittest.TestCase):
    def test_import_writes_a_runbook(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            out = io.StringIO()
            src = store.DEFAULT_DATA / "raw" / "vendor" / "carrier-api-v2-retirement.html"
            with contextlib.redirect_stdout(out):
                code = main(["import", str(src), "--into", tmp])
            self.assertEqual(code, 0)
            text = (Path(tmp) / "carrier-api-v2-retirement.md").read_text(encoding="utf-8")
            self.assertTrue(text.startswith("---\ntitle: Northgate Carriers: tracking API v2 retirement\n"))
            self.assertIn("## What is changing", text)

    def test_import_checks_every_file_before_it_writes(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            root = Path(tmp)
            for name in ("a/notice.html", "b/notice.html"):
                (root / name).parent.mkdir()
                (root / name).write_text("<h1>Notice</h1><p>text</p>", encoding="utf-8")
            for files, wanted in ((["a/notice.html", "gone.pdf"], "gone.pdf not found"),
                                  (["a/notice.html", "b/notice.html"], "would both be written to")):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    code = main(["import", *(str(root / f) for f in files), "--into", str(root / "out"), "--force"])
                self.assertEqual(code, 2)
                self.assertIn(wanted, err.getvalue())
                self.assertFalse((root / "out").exists())


if __name__ == "__main__":
    unittest.main()
