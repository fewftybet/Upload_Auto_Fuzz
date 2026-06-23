# -*- coding: utf-8 -*-
"""响应分析模块"""

import re

# Keywords that may indicate successful upload (without page固有内容)
SUCCESS_KEYWORDS = [
    'uploadsuccess', 'file_save', 'uploaded successfully',
    '文件上传成功', '上传成功', '保存成功',
    'upload ok', 'file uploaded',
    'uploaded_file', 'file_path',
]

# Patterns that strongly indicate successful upload (in response body)
SUCCESS_PATTERNS = [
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


class ResponseAnalyzer(object):
    """响应分析器，支持基线对比机制。"""

    def __init__(self):
        self.baseline_text = None
        self.baseline_upload_paths = set()
        self._baseline_set = False

    def set_baseline(self, response_text):
        """设置基线响应文本（用于对比排除页面固有内容）。"""
        self.baseline_text = response_text.lower()
        # 提取基线中已有的 upload 路径
        self.baseline_upload_paths = set(self._extract_upload_paths(response_text))
        self._baseline_set = True

    def _extract_upload_paths(self, text):
        """从响应文本中提取所有 upload/ 相关路径。"""
        patterns = [
            r'["\']([^"\']*upload/[^"\']+)["\']',
            r'src\s*=\s*["\']([^"\']*upload/[^"\']+)["\']',
            r'href\s*=\s*["\']([^"\']*upload/[^"\']+)["\']',
        ]
        paths = set()
        for pattern in patterns:
            for match in re.findall(pattern, text, re.IGNORECASE):
                paths.add(match.lower())
        return paths

    def analyze_response(self, response, payload_index):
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

        body = response.text
        body_lower = body.lower()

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

        # Check for new upload paths not in baseline
        if self._baseline_set:
            current_paths = set(self._extract_upload_paths(body))
            new_paths = current_paths - self.baseline_upload_paths
            # Filter out common navigation/menu upload paths (like /upload/ in nav)
            real_new_paths = [p for p in new_paths if '../upload/' in p or 'upload/' in p]
            if real_new_paths:
                return {
                    'index': payload_index,
                    'status': 'OK',
                    'status_code': response.status_code,
                    'length': len(response.content),
                    'indication': 'LIKELY_SUCCESS',
                    'success_reason': 'new upload path: {}'.format(', '.join(real_new_paths[:3])),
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


# Backward compatibility
_default_analyzer = ResponseAnalyzer()
analyze_response = _default_analyzer.analyze_response
