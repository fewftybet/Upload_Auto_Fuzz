# -*- coding: utf-8 -*-
"""Fuzz 配置模块"""

from ..core.logger import Logger


class FuzzConfig(object):
    """Configuration for fuzz testing."""

    _instance = None

    # Default enabled strategies
    DEFAULT_STRATEGIES = {
        'suffix': True,
        'content_disposition': True,
        'content_type': True,
        'windows_features': True,
        'linux_features': True,
        'magic_bytes': True,
        'null_byte': True,
        'double_extension': True,
        'case_variation': True,
        'special_chars': True,
        'encoding': True,
        'waf_bypass': True,
        'webshell_content': True,
        'config_files': True,
        'save_path': True,
    }

    def __init__(self):
        self.target_languages = ['php', 'asp', 'aspx', 'jsp']
        self.max_payloads = 2000
        self.include_webshell = True
        self.enabled_strategies = dict(self.DEFAULT_STRATEGIES)

    @classmethod
    def reset(cls):
        """Reset singleton for clean re-initialization."""
        cls._instance = None

    def is_strategy_enabled(self, category):
        """Check if a strategy category is enabled."""
        return self.enabled_strategies.get(category, True)

    def enable_strategy(self, name, enabled=True):
        """Enable or disable a strategy by name."""
        self.enabled_strategies[name] = enabled
        Logger.debug("策略 {}: {}".format(name, '已启用' if enabled else '已禁用'))
