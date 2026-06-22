# -*- coding: utf-8 -*-
"""工具函数模块"""

import re
import hashlib
import base64

from .constants import MAX_FILENAME_LENGTH


def safe_url_decode(encoded_str):
    """Safely URL-decode a string, handling double encoding."""
    try:
        import urllib.parse
        decoded = urllib.parse.unquote(encoded_str)
        if decoded != encoded_str:
            return decoded
        return encoded_str
    except Exception:
        return encoded_str


def compute_payload_hash(payload):
    """Compute a hash of a payload for deduplication."""
    return hashlib.md5(payload.encode('utf-8', errors='replace')).hexdigest()


def safe_regex_search(pattern, text, default=None):
    """Safely perform a regex search with error handling."""
    try:
        match = re.search(pattern, text, re.DOTALL)
        return match if match else default
    except re.error as e:
        from ..core.logger import Logger
        Logger.error("正则表达式错误: {}".format(str(e)))
        return default


def extract_filename_parts(template):
    """
    Extract filename, extension, and the filename match object from a template.

    Returns:
        Tuple of (filename, extension, filename_match_string)
        where filename_match_string is the full matched text like 'filename="test.php"'
    """
    patterns = [
        r'filename="([^"]+)"',
        r"filename='([^']+)'",
        r'filename=([^\s;]+)',
    ]

    for pattern in patterns:
        match = re.search(pattern, template)
        if match:
            filename = match.group(1)
            if '.' in filename:
                extension = filename.rsplit('.', 1)[-1]
            else:
                extension = ''
            return filename, extension, match.group(0)

    return None, None, None


def extract_content_type(template):
    """Extract Content-Type from a multipart template."""
    match = re.search(r'Content-Type:\s*([^\r\n]+)', template, re.IGNORECASE)
    if match:
        return match.group(1).strip()
    return None
