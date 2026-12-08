"""Document import: MarkItDown turns PDF, Word, PowerPoint and web pages into Markdown,
so vendor bulletins and old procedure documents become searchable runbook sections.

Line numbers in citations count lines of the converted text. To see that text, or to
keep it as an editable runbook, convert the file once with `python -m infra_kb import`.
"""

from __future__ import annotations

from pathlib import Path

EXTENSIONS = (".pdf", ".docx", ".pptx", ".html", ".htm")


class DocConverter:
    model_id = "microsoft/markitdown"

    def __init__(self):
        from markitdown import MarkItDown

        self.converter = MarkItDown(enable_plugins=False)

    def convert(self, path: Path) -> str:
        return self.converter.convert(str(path)).text_content.strip() + "\n"
