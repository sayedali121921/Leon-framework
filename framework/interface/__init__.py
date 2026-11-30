"""Shared client code for the GUI, terminal UI, and command line."""

from .api_client import APIUnavailable, APIClient
from .connection import APIConnection, load_connection

__all__ = ["APIConnection", "APIUnavailable", "APIClient", "load_connection"]
