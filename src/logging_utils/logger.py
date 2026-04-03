"""
Structured logging setup.

Supports two formats:
  ``json`` — machine-readable JSON lines (production default)
  ``text`` — human-readable colourised output (development)

PEP 8 compliant. No external dependencies.
"""

from __future__ import annotations

import json
import logging
import sys
import time


class _JSONFormatter(logging.Formatter):
    """Emit one JSON object per log record."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict = {
            "timestamp": time.strftime(
                "%Y-%m-%dT%H:%M:%SZ", time.gmtime(record.created)
            ),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        # Merge structured ``extra`` fields passed by the caller
        for key, value in record.__dict__.items():
            if key not in logging.LogRecord.__dict__ and not key.startswith("_"):
                payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


class _TextFormatter(logging.Formatter):
    """Colourised human-readable formatter for development."""

    _RESET = "\033[0m"
    _COLOURS = {
        "DEBUG": "\033[36m",    # cyan
        "INFO": "\033[32m",     # green
        "WARNING": "\033[33m",  # yellow
        "ERROR": "\033[31m",    # red
        "CRITICAL": "\033[35m", # magenta
    }

    def format(self, record: logging.LogRecord) -> str:
        colour = self._COLOURS.get(record.levelname, "")
        reset = self._RESET
        ts = time.strftime("%H:%M:%S", time.localtime(record.created))
        msg = record.getMessage()

        # Append extra structured fields
        extras = {
            k: v
            for k, v in record.__dict__.items()
            if k not in logging.LogRecord.__dict__ and not k.startswith("_")
        }
        extra_str = "  " + "  ".join(f"{k}={v}" for k, v in extras.items()) if extras else ""

        line = f"{colour}{ts} [{record.levelname:<8}]{reset} {msg}{extra_str}"
        if record.exc_info:
            line += "\n" + self.formatException(record.exc_info)
        return line


def setup_logging(level: str = "INFO", fmt: str = "json") -> logging.Logger:
    """
    Configure the root ``pyproxy`` logger and return it.

    :param level: ``DEBUG`` | ``INFO`` | ``WARNING`` | ``ERROR``
    :param fmt:   ``json`` | ``text``
    """
    handler = logging.StreamHandler(sys.stdout)

    if fmt.lower() == "text":
        handler.setFormatter(_TextFormatter())
    else:
        handler.setFormatter(_JSONFormatter())

    numeric_level = getattr(logging, level.upper(), logging.INFO)

    logger = logging.getLogger("pyproxy")
    logger.setLevel(numeric_level)
    logger.addHandler(handler)
    logger.propagate = False

    return logger
