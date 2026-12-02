#!/usr/bin/env python3
"""
Einstiegspunkt der gebauten pyhole-App.

  pyhole.app (Doppelklick)        -> Programmfenster (pyhole_gui.py)
  …/pyhole --engine [Optionen]    -> DNS-Filter-Engine (pyhole.py), so startet
                                     der Hintergrunddienst die App

Gebaut wird mit ./build.sh – siehe dort.
"""
import sys


def main() -> None:
    if len(sys.argv) > 1 and sys.argv[1] == "--engine":
        del sys.argv[1]
        import pyhole
        sys.exit(pyhole.main())
    import pyhole_gui
    pyhole_gui.main()


if __name__ == "__main__":
    main()
