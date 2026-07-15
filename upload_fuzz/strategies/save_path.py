# -*- coding: utf-8 -*-
"""save_path GET 参数绕过策略 - 针对 Pass-11"""

from .base import FuzzStrategy
from ..utils.helpers import extract_filename_parts


class SavePathBypassStrategy(FuzzStrategy):
    name = "save_path"
    description = "save_path GET parameter bypass for Pass-11"
    category = "save_path"

    def generate(self, template, filename, extension, content_type):
        _, _, filename_match = extract_filename_parts(template)
        if not filename_match:
            return

        base_name = filename.rsplit('.', 1)[0] if '.' in filename else filename

        # Pass-11: save_path GET 参数控制保存目录
        # 只需生成原始 multipart（文件名使用正常扩展名）
        # save_path 由请求行 URL 的 GET 参数控制
        for ext in ['jpg', 'png', 'gif']:
            yield self._replace_filename(template, filename_match,
                                        '{}.{}'.format(base_name, ext))
