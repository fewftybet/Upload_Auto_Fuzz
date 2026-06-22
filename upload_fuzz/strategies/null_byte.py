# -*- coding: utf-8 -*-
"""空字节注入策略"""

from .base import FuzzStrategy
from ..utils.helpers import extract_filename_parts
from ..utils.constants import BACKEND_LANGUAGES


class NullByteStrategy(FuzzStrategy):
    name = "null_byte"
    description = "Null byte injection techniques"
    category = "null_byte"

    NULL_VARIANTS = [
        '%00', '\\0', '\\x00', '\x00',
        '%2500',
        '%u0000',
    ]

    def generate(self, template, filename, extension, content_type):
        _, _, filename_match = extract_filename_parts(template)
        if not filename_match:
            return

        base_name = filename.rsplit('.', 1)[0] if '.' in filename else filename

        for lang in self.config.target_languages:
            ext = BACKEND_LANGUAGES[lang][0]

            for null in self.NULL_VARIANTS:
                patterns = [
                    '{}.{}{}.jpg'.format(base_name, ext, null),
                    '{}.{}{}jpg'.format(base_name, ext, null),
                    '{}{}.{}'.format(base_name, null, ext),
                ]

                for pattern in patterns:
                    yield self._replace_filename(template, filename_match, pattern)
