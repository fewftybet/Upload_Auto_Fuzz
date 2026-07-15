# -*- coding: utf-8 -*-
"""Payload 工厂模块"""

from ..core.logger import Logger
from ..core.config import FuzzConfig
from ..utils.helpers import extract_filename_parts, extract_content_type, compute_payload_hash
from ..strategies import (
    SuffixBypassStrategy,
    ContentDispositionStrategy,
    ContentTypeStrategy,
    WindowsFeaturesStrategy,
    LinuxFeaturesStrategy,
    MagicBytesStrategy,
    NullByteStrategy,
    EncodingStrategy,
    WAFBypassStrategy,
    ConfigFileStrategy,
    WebShellContentStrategy,
    SpecialCharacterStrategy,
    CaseVariationStrategy,
    DoubleExtensionStrategy,
    SaveNameBypassStrategy,
    SavePathBypassStrategy,
)


class PayloadFactory(object):
    def __init__(self, config=None):
        self.config = config or FuzzConfig()
        self._strategies = {}
        self._register_default_strategies()

    def _register_default_strategies(self):
        default_strategies = [
            SuffixBypassStrategy,
            ContentDispositionStrategy,
            ContentTypeStrategy,
            WindowsFeaturesStrategy,
            LinuxFeaturesStrategy,
            MagicBytesStrategy,
            NullByteStrategy,
            EncodingStrategy,
            WAFBypassStrategy,
            ConfigFileStrategy,
            WebShellContentStrategy,
            SpecialCharacterStrategy,
            CaseVariationStrategy,
            DoubleExtensionStrategy,
            SaveNameBypassStrategy,
            SavePathBypassStrategy,
        ]

        for strategy_class in default_strategies:
            self.register_strategy(strategy_class)

    def register_strategy(self, strategy_class):
        strategy = strategy_class(self.config)
        self._strategies[strategy.name] = strategy
        Logger.debug("已注册策略: {}".format(strategy.name))

    def unregister_strategy(self, name):
        if name in self._strategies:
            del self._strategies[name]

    def get_strategy(self, name):
        return self._strategies.get(name)

    def list_strategies(self):
        return [(s.name, s.description) for s in self._strategies.values()]

    def generate_payloads(self, template):
        filename, extension, _ = extract_filename_parts(template)
        content_type = extract_content_type(template)

        if not filename:
            Logger.error("无法从模板中提取文件名")
            return [(template, 'unknown')]

        Logger.info("正在为 {} (扩展名: {}) 生成 payload".format(filename, extension))

        seen_hashes = set()
        payloads = []  # list of (payload_text, strategy_name)

        for name, strategy in self._strategies.items():
            if not self.config.is_strategy_enabled(strategy.category):
                Logger.debug("跳过已禁用策略: {}".format(name))
                continue

            try:
                for payload in strategy.generate(template, filename, extension, content_type):
                    if payload is None:
                        continue

                    payload_hash = compute_payload_hash(payload)
                    if payload_hash in seen_hashes:
                        continue

                    seen_hashes.add(payload_hash)
                    payloads.append((payload, name))

                    if len(payloads) >= self.config.max_payloads:
                        Logger.warn("已达到 payload 数量上限: {}".format(self.config.max_payloads))
                        return payloads

            except Exception as e:
                Logger.error("策略 {} 执行失败: {}".format(name, str(e)))
                continue

        Logger.info("已生成 {} 个去重 payload".format(len(payloads)))
        return payloads
