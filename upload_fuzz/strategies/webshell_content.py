# -*- coding: utf-8 -*-
"""WebShell 内容注入策略"""

from .base import FuzzStrategy
from ..utils.helpers import extract_filename_parts, safe_regex_search
from ..utils.constants import BACKEND_LANGUAGES, WEBSHELL_TEMPLATES, MAGIC_BYTES


class WebShellContentStrategy(FuzzStrategy):
    name = "webshell_content"
    description = "WebShell content injection"
    category = "webshell_content"

    def generate(self, template, filename, extension, content_type):
        if not self.config.include_webshell:
            return

        _, _, filename_match = extract_filename_parts(template)
        if not filename_match:
            return

        base_name = filename.rsplit('.', 1)[0] if '.' in filename else filename

        content_match = safe_regex_search(
            r'(Content-Type:[^\r\n]*(?:\r\n|\n){2})(.*?)(?:\r\n--|\n--|\Z)',
            template,
            default=None
        )

        if not content_match:
            return

        content_header = content_match.group(1)
        original_content = content_match.group(2)

        for lang in self.config.target_languages:
            if lang not in WEBSHELL_TEMPLATES:
                continue

            ext = BACKEND_LANGUAGES[lang][0]

            modified = self._replace_filename(template, filename_match,
                                             "{}.{}".format(base_name, ext))

            for webshell in WEBSHELL_TEMPLATES[lang]:
                if original_content:
                    payload = modified.replace(original_content, webshell)
                else:
                    payload = modified.replace(content_header, content_header + webshell)

                yield payload

                for magic_name, magic_bytes in MAGIC_BYTES.items():
                    prefixed_shell = magic_bytes + webshell
                    if original_content:
                        payload = modified.replace(original_content, prefixed_shell)
                    else:
                        payload = modified.replace(content_header, content_header + prefixed_shell)
                    yield payload
