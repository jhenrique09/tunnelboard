"""Minimal PyInstaller entry point for the packaged desktop application."""

from tunnelboard.desktop import main


if __name__ == "__main__":
    raise SystemExit(main())
