# -*- coding: utf-8 -*-
"""特殊字符注入策略"""

from .base import FuzzStrategy
from ..utils.helpers import extract_filename_parts
from ..utils.constants import BACKEND_LANGUAGES


class SpecialCharacterStrategy(FuzzStrategy):
    name = "special_chars"
    description = "Special character injection"
    category = "special_chars"

    SPECIAL_CHARS = [
        ' ', '\t', '\n', '\r',
        '/', '\\', ':', '*', '?', '"', '<', '>', '|',
        ';', '&', '$', '`', "'", '#', '@', '!', '^',
    ]

    def generate(self, template, filename, extension, content_type):
        _, _, filename_match = extract_filename_parts(template)
        if not filename_match:
            return

        base_name = filename.rsplit('.', 1)[0] if '.' in filename else filename

        for lang in self.config.target_languages:
            ext = BACKEND_LANGUAGES[lang][0]

            for char in self.SPECIAL_CHARS:
                pattern1 = '{}{}.{}'.format(base_name, char, ext)
                yield self._replace_filename(template, filename_match, pattern1)

                pattern2 = '{}.{}{}'.format(base_name, ext, char)
                yield self._replace_filename(template, filename_match, pattern2)

                if len(ext) >= 2:
                    mid = len(ext) // 2
                    pattern3 = '{}.{}{}{}'.format(base_name, ext[:mid], char, ext[mid:])
                    yield self._replace_filename(template, filename_match, pattern3)

                pattern4 = '{}{}.{}'.format(base_name, char, ext)
                yield self._replace_filename(template, filename_match, pattern4)

            yield self._replace_filename(template, filename_match, '{}. {}'.format(base_name, ext))

            yield self._replace_filename(template, filename_match, '{}...{}'.format(base_name, ext))
            yield self._replace_filename(template, filename_match, '{}.....{}'.format(base_name, ext))
