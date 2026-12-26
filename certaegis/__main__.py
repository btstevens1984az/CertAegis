"""Allow `python -m certaegis`."""

from certaegis.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
