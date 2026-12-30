"""The distributed PyInstaller executable always uses installed-mode admission."""
from app import main

if __name__ == "__main__":
    raise SystemExit(main(installed=True))
