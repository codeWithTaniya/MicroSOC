"""Reusable logging configuration for the MicroSOC project."""

import logging

from config.settings import LOGS_DIR


def get_logger(name: str) -> logging.Logger:
    """Create and return a logger that writes to the terminal and logs/microsoc.log."""
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)

    # Avoid adding duplicate handlers if this logger was already configured
    if logger.handlers:
        return logger

    # Ensure the logs directory exists before creating the log file
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    log_file = LOGS_DIR / "microsoc.log"

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    # Send logs to the terminal (console)
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(formatter)

    # Save logs to logs/microsoc.log
    file_handler = logging.FileHandler(log_file, encoding="utf-8")
    file_handler.setFormatter(formatter)

    logger.addHandler(console_handler)
    logger.addHandler(file_handler)
    logger.propagate = False

    return logger
