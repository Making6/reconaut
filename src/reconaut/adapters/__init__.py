"""Adapters: uniform, async wrappers around external reconnaissance tools.

Each adapter knows how to detect its binary, build a safe argument list, run it
and parse the output into typed models. Adapters never use a shell, so untrusted
input cannot trigger command injection.
"""
