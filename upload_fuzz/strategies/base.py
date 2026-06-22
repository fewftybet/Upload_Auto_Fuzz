# -*- coding: utf-8 -*-
"""策略基类模块"""

from abc import ABCMeta, abstractmethod

from ..core.config import FuzzConfig
from ..utils.constants import BACKEND_LANGUAGES


class FuzzStrategy(object):
    __metaclass__ = ABCMeta

    name = "base"
    description = "Base fuzzing strategy"
    category = "general"

    def __init__(self, config=None):
        self.config = config or FuzzConfig()

    @abstractmethod
    def generate(self, template, filename, extension, content_type):
        pass

    def _replace_filename(self, template, old_filename_match, new_filename):
        new_match = 'filename="{}"'.format(new_filename)
        return template.replace(old_filename_match, new_match)

    def _replace_content_type(self, template, old_ct, new_ct):
        return template.replace(
            'Content-Type: {}'.format(old_ct),
            'Content-Type: {}'.format(new_ct)
        )

    def _get_target_extensions(self):
        extensions = []
        for lang in self.config.target_languages:
            if lang in BACKEND_LANGUAGES:
                extensions.extend(BACKEND_LANGUAGES[lang])
        return list(set(extensions))
