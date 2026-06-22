# -*- coding: utf-8 -*-
"""HTTP 请求发送模块"""

import sys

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
