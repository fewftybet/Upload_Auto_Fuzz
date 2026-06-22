# -*- coding: utf-8 -*-
"""大小写变换策略"""

from .base import FuzzStrategy
from ..utils.helpers import extract_filename_parts
from ..utils.constants import BACKEND_LANGUAGES


class CaseVariationStrategy(FuzzStrategy):
    name = "case_variation"
    description = "Extension case variation bypass"
    category = "case_variation"

    def generate(self, template, filename, extension, content_type):
        _, _, filename_match = extract_filename_parts(template)
        if not filename_match:
            return

        base_name = filename.rsplit('.', 1)[0] if '.' in filename else filename

        for lang in self.config.target_languages:
            ext = BACKEND_LANGUAGES[lang][0]

            variations = self._generate_case_variations(ext)

            for var in variations:
                yield self._replace_filename(template, filename_match,
                                            '{}.{}'.format(base_name, var))

    def _generate_case_variations(self, ext):
        if len(ext) > 5:
            return [ext.upper(), ext.lower(), ext.capitalize()]

        variations = set()

        variations.add(ext.upper())
        variations.add(ext.lower())
        variations.add(ext.capitalize())

        if len(ext) >= 2:
            variations.add(ext[0].upper() + ext[1:].lower())
            variations.add(ext[0].lower() + ext[1:].upper())
            variations.add(ext[:-1].lower() + ext[-1].upper())

        if len(ext) >= 3:
            alt1 = ''.join(c.upper() if i % 2 == 0 else c.lower()
                         for i, c in enumerate(ext))
            alt2 = ''.join(c.lower() if i % 2 == 0 else c.upper()
                         for i, c in enumerate(ext))
            variations.add(alt1)
            variations.add(alt2)

        return list(variations)
