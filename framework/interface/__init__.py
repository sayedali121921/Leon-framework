"""Shared client code for the GUI, terminal UI, and command line."""

from .client import APIUnavailable, InterfaceClient
from .connection import APIConnection, load_connection

__all__ = ["APIConnection", "APIUnavailable", "InterfaceClient", "load_connection"]
