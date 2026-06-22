# -*- coding: utf-8 -*-
"""响应分析模块"""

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
