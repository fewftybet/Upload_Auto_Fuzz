# -*- coding: utf-8 -*-
"""HTTP 请求解析模块"""

import re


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
