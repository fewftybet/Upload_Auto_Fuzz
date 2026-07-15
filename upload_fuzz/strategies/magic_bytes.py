# -*- coding: utf-8 -*-
"""Magic Bytes 绕过策略"""

from .base import FuzzStrategy
from ..utils.helpers import extract_filename_parts, safe_regex_search
from ..utils.constants import BACKEND_LANGUAGES, MAGIC_BYTES


class MagicBytesStrategy(FuzzStrategy):
    name = "magic_bytes"
    description = "File magic bytes spoofing"
    category = "magic_bytes"

    def generate(self, template, filename, extension, content_type):
        _, _, filename_match = extract_filename_parts(template)
        if not filename_match:
            return

        base_name = filename.rsplit('.', 1)[0] if '.' in filename else filename

        content_match = safe_regex_search(r'Content-Type:[^\r\n]*(?:\r\n|\n){2}', template)
        if not content_match:
            return

        content_marker = content_match.group(0)

        for lang in self.config.target_languages:
            ext = BACKEND_LANGUAGES[lang][0]

            modified = self._replace_filename(template, filename_match,
                                             "{}.{}".format(base_name, ext))

            for magic_name, magic_bytes in MAGIC_BYTES.items():
                payload = modified.replace(content_marker,
                                          content_marker + magic_bytes)
                yield payload
