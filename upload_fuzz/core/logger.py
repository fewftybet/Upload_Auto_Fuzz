# -*- coding: utf-8 -*-
"""日志输出模块"""


class Logger(object):
    """Simple colored logger for terminal output."""

    COLORS = {
        'info': '\033[36m',     # Cyan
        'warn': '\033[33m',     # Yellow
        'error': '\033[31m',    # Red
        'debug': '\033[90m',    # Gray
        'reset': '\033[0m',
    }

    verbose = False

    @classmethod
    def info(cls, msg):
        print("{color}[*]{reset} {msg}".format(
            color=cls.COLORS['info'], reset=cls.COLORS['reset'], msg=msg))

    @classmethod
    def warn(cls, msg):
        print("{color}[!]{reset} {msg}".format(
            color=cls.COLORS['warn'], reset=cls.COLORS['reset'], msg=msg))

    @classmethod
    def error(cls, msg):
        print("{color}[x]{reset} {msg}".format(
            color=cls.COLORS['error'], reset=cls.COLORS['reset'], msg=msg))

    @classmethod
    def debug(cls, msg):
        if cls.verbose:
            print("{color}[-]{reset} {msg}".format(
                color=cls.COLORS['debug'], reset=cls.COLORS['reset'], msg=msg))
