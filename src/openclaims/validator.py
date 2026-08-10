import os
from .exceptions import (
    FileMissingError,
    InvalidFileExtensionError,
    FileNotReadableError,
)


def validate_pdf_path(file_path: str) -> None:
    if not os.path.exists(file_path):
        raise FileMissingError(f"File does not exist: {file_path}")

    if not file_path.lower().endswith(".pdf"):
        raise InvalidFileExtensionError(f"File must have a .pdf extension: {file_path}")

    if not os.access(file_path, os.R_OK):
        raise FileNotReadableError(f"File is not readable: {file_path}")
