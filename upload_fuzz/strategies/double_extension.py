# -*- coding: utf-8 -*-
"""双扩展名绕过策略"""

from .base import FuzzStrategy
from ..utils.helpers import extract_filename_parts
from ..utils.constants import BACKEND_LANGUAGES


class DoubleExtensionStrategy(FuzzStrategy):
    name = "double_extension"
    description = "Double/multiple extension bypass"
    category = "double_extension"

    ALLOWED_EXTENSIONS = ['jpg', 'jpeg', 'png', 'gif', 'bmp', 'txt', 'pdf', 'doc']

    def generate(self, template, filename, extension, content_type):
        _, _, filename_match = extract_filename_parts(template)
        if not filename_match:
            return

        base_name = filename.rsplit('.', 1)[0] if '.' in filename else filename

        for lang in self.config.target_languages:
            ext = BACKEND_LANGUAGES[lang][0]

            for allowed in self.ALLOWED_EXTENSIONS:
                yield self._replace_filename(template, filename_match,
                                            '{}.{}.{}'.format(base_name, ext, allowed))

                yield self._replace_filename(template, filename_match,
                                            '{}.{}.{}'.format(base_name, allowed, ext))

                yield self._replace_filename(template, filename_match,
                                            '{}.{}.{}.{}'.format(base_name, allowed, ext, allowed))
