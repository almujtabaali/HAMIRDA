"""HAMIRDA entrypoint."""

import sys

from ui.app import ReconApp


def main() -> None:
    target = sys.argv[1] if len(sys.argv) > 1 else ""
    ReconApp(target).run()


if __name__ == "__main__":
    main()
