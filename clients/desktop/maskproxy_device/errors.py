"""Stable public errors. Never include imported configuration or provider output."""


class ClientError(Exception):
    """A safe English message and machine-readable code for the caller."""

    def __init__(self, code, message):
        self.code = code
        super().__init__(message)
