#!/usr/bin/env bash
# ---------------------------------------------------------------------------
# Baut pyhole als eigenständige App – ohne dass auf dem Zielrechner Python
# installiert sein muss.
#
#   macOS:  dist/pyhole.app  und  dist/pyhole.dmg
#   Linux:  dist/pyhole/     (Ordner mit Programm + pyhole.desktop)
#
# Aufruf im Ordner mit pyhole.py, pyhole_gui.py, pyhole_app.py, make_icon.py:
#   ./build.sh
#
# Anderes Python verwenden (muss Tkinter enthalten):
#   PYTHON=/Library/Frameworks/Python.framework/Versions/3.13/bin/python3 ./build.sh
# ---------------------------------------------------------------------------
set -euo pipefail
cd "$(dirname "$0")"

PYTHON="${PYTHON:-python3}"
VENV=".build-venv"

echo "==> Prüfe Python"
"$PYTHON" - <<'EOF'
import sys
if sys.version_info < (3, 9):
    sys.exit("Python 3.9 oder neuer nötig")
try:
    import tkinter
    tkinter.Tcl()
except Exception as e:
    sys.exit(f"Tkinter fehlt ({e}). macOS mit Homebrew: brew install python-tk")
print(f"   Python {sys.version.split()[0]}, Tk {tkinter.TkVersion}")
EOF

for f in pyhole.py pyhole_gui.py pyhole_app.py make_icon.py; do
    [ -f "$f" ] || { echo "Fehlt: $f"; exit 1; }
done

echo "==> Build-Umgebung ($VENV)"
[ -d "$VENV" ] || "$PYTHON" -m venv "$VENV"
# shellcheck disable=SC1091
. "$VENV/bin/activate"
python -m pip install --quiet --upgrade pip
python -m pip install --quiet --upgrade pyinstaller pillow

echo "==> Icon"
python make_icon.py

echo "==> PyInstaller"
rm -rf build dist
COMMON=(--noconfirm --clean --name pyhole --windowed
        --hidden-import pyhole --hidden-import pyhole_gui
        --icon pyhole.png)

if [ "$(uname)" = "Darwin" ]; then
    pyinstaller "${COMMON[@]}" --osx-bundle-identifier de.pyhole.app pyhole_app.py

    APP="dist/pyhole.app"
    PLIST="$APP/Contents/Info.plist"
    /usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString 1.0" "$PLIST" 2>/dev/null \
        || /usr/libexec/PlistBuddy -c "Add :CFBundleShortVersionString string 1.0" "$PLIST"
    /usr/libexec/PlistBuddy -c "Add :LSMinimumSystemVersion string 11.0" "$PLIST" 2>/dev/null || true

    echo "==> Signieren (ad hoc, für den eigenen Mac)"
    codesign --force --deep --sign - "$APP"
    codesign --verify --deep "$APP" && echo "   Signatur ok"

    echo "==> DMG"
    rm -f dist/pyhole.dmg
    STAGE="$(mktemp -d)"
    cp -R "$APP" "$STAGE/"
    ln -s /Applications "$STAGE/Programme"
    hdiutil create -quiet -volname "pyhole" -srcfolder "$STAGE" -ov -format UDZO dist/pyhole.dmg
    rm -rf "$STAGE"

    echo
    echo "Fertig:"
    echo "  dist/pyhole.app   – in den Programme-Ordner ziehen und starten"
    echo "  dist/pyhole.dmg   – zum Weitergeben"
else
    pyinstaller "${COMMON[@]}" pyhole_app.py
    cp pyhole.png dist/pyhole/
    cat > dist/pyhole/pyhole.desktop <<EOF
[Desktop Entry]
Type=Application
Name=pyhole
Comment=DNS-Filter
Exec=/opt/pyhole-app/pyhole
Icon=/opt/pyhole-app/pyhole.png
Categories=Network;Security;
EOF
    echo
    echo "Fertig: dist/pyhole/"
    echo "Installieren:"
    echo "  sudo cp -r dist/pyhole /opt/pyhole-app"
    echo "  cp /opt/pyhole-app/pyhole.desktop ~/.local/share/applications/"
fi
