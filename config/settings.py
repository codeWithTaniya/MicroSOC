"""Central configuration settings for the MicroSOC project."""

from pathlib import Path

# Name of the project
PROJECT_NAME = "MicroSOC"

# Root directory of the project (two levels up from config/settings.py)
PROJECT_ROOT = Path(__file__).resolve().parent.parent

# Data directories
DATA_DIR = PROJECT_ROOT / "data"
RAW_DATA_DIR = DATA_DIR / "raw"
PROCESSED_DATA_DIR = DATA_DIR / "processed"
MODELS_DIR = DATA_DIR / "models"

# Logs directory
LOGS_DIR = PROJECT_ROOT / "logs"

# SQLite database file path
DATABASE_PATH = DATA_DIR / "microsoc.db"
