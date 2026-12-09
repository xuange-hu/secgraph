"""Allow ``python -m secgraph`` alongside the console script."""

from secgraph.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
