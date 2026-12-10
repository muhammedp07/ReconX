"""Logging setup and ASCII banner."""

import logging
import sys


def setup_logger(name: str = "reconx") -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logger.setLevel(logging.DEBUG)
    handler = logging.StreamHandler(sys.stdout)
    handler.setLevel(logging.DEBUG)

    class ColorFormatter(logging.Formatter):
        COLORS = {
            logging.DEBUG:   "\033[90m",   # dark grey
            logging.INFO:    "\033[0m",    # default
            logging.WARNING: "\033[93m",   # yellow
            logging.ERROR:   "\033[91m",   # red
        }
        RESET = "\033[0m"

        def format(self, record):
            color = self.COLORS.get(record.levelno, self.RESET)
            msg = super().format(record)
            return f"{color}{msg}{self.RESET}"

    handler.setFormatter(ColorFormatter("%(message)s"))
    logger.addHandler(handler)
    return logger


def print_banner():
    banner = r"""
    ██████╗ ███████╗ ██████╗ ██████╗ ███╗   ██╗██╗  ██╗
    ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗  ██║╚██╗██╔╝
    ██████╔╝█████╗  ██║     ██║   ██║██╔██╗ ██║ ╚███╔╝ 
    ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗██║ ██╔██╗ 
    ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚████║██╔╝ ██╗
    ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═══╝╚═╝  ╚═╝
    Automated Recon Framework  |  github.com/muhammedp07
    """
    print("\033[36m" + banner + "\033[0m")
