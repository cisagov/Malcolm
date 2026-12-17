#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""The GUI installer's window and taskbar icon: the Malcolm or Hedgehog icon for the run profile.

Each profile's icon comes from its favicon.ico (every size in it): docs/images/favicon/favicon.ico
for Malcolm and docs/images/hedgehog/logo/favicon.ico for Hedgehog, or the copies the packagers
put in installer/ui/gui/assets (malcolm-favicon.ico, hedgehog-favicon.ico). Without them, the
icon is made from the profile's logo. With none of those files, the icon is left alone (the
window manager shows its generic one); nothing fails.
"""

import os
import sys
import tempfile
from pathlib import Path
from typing import List, Optional

from scripts.malcolm_constants import PROFILE_HEDGEHOG

ICON_SIZES = (16, 24, 32, 48, 64, 128)

# profile -> (favicon.ico under the Malcolm directory, its name in the packaged assets directory)
_FAVICONS = {
    "malcolm": (Path("docs") / "images" / "favicon" / "favicon.ico", "malcolm-favicon.ico"),
    PROFILE_HEDGEHOG: (Path("docs") / "images" / "hedgehog" / "logo" / "favicon.ico", "hedgehog-favicon.ico"),
}


def favicon_path(profile: Optional[str], malcolm_dir: Path, assets_dir: Path) -> Optional[Path]:
    """The profile's favicon.ico, from the repo's docs or the packaged assets (None if neither)."""
    in_repo, asset_name = _FAVICONS[PROFILE_HEDGEHOG if profile == PROFILE_HEDGEHOG else "malcolm"]
    for candidate in (malcolm_dir / in_repo, assets_dir / asset_name):
        if candidate.is_file():
            return candidate
    return None


def ico_images(path: Path) -> list:
    """Every image in an .ico file, smallest first."""
    from PIL import Image

    with Image.open(path) as ico:
        return [ico.ico.getimage(size).convert("RGBA") for size in sorted(ico.ico.sizes())]


def square_icon(image, size: int):
    """image scaled to fit a size x size square, centered on a transparent background."""
    from PIL import Image

    source = image.convert("RGBA")
    scale = min(size / source.width, size / source.height)
    scaled = source.resize((max(1, round(source.width * scale)), max(1, round(source.height * scale))), Image.LANCZOS)
    canvas = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    canvas.paste(scaled, ((size - scaled.width) // 2, (size - scaled.height) // 2), scaled)
    return canvas


def icon_images_from(profile: Optional[str], malcolm_dir: Path, assets_dir: Path, load_logos) -> list:
    """PIL images of the icon for profile, smallest first ([] if there's nothing to make it from).
    load_logos() returns the (Malcolm, Hedgehog) logo images (None for one that's missing), and is
    only called when the profile's favicon.ico isn't usable."""
    ico_path = favicon_path(profile, malcolm_dir, assets_dir)
    if ico_path:
        try:
            images = ico_images(ico_path)
            if images:
                return images
        except Exception:
            pass  # unreadable: fall back to the logo
    malcolm_logo, hedgehog_logo = load_logos()
    logo = hedgehog_logo if profile == PROFILE_HEDGEHOG else malcolm_logo
    if logo is None:
        return []
    return [square_icon(logo, size) for size in ICON_SIZES]


def icon_images(profile: Optional[str]) -> list:
    """PIL images of the icon for profile, smallest first."""
    from scripts.installer.ui.gui.splash import profile_images

    return icon_images_from(
        profile,
        profile_images._malcolm_dir(),
        profile_images._ASSETS_DIR,
        lambda: profile_images.load_profile_images(placeholder=False),  # no gray square for an icon
    )


def apply_window_icon(root, profile: Optional[str]) -> None:
    """Set the icon of root and of every window created after it (dialogs) for profile."""
    try:
        images = icon_images(profile)
        if not images:
            from scripts.installer.utils.logger_utils import InstallerLogger

            InstallerLogger.debug("No icon images found; leaving the window icon as is")
            return
        from PIL import ImageTk

        photos = [ImageTk.PhotoImage(image, master=root) for image in images]
        root.iconphoto(True, *photos)
        root._installer_icon_photos = photos  # Tk doesn't keep a reference; Python must
        if sys.platform.startswith("win"):
            # CustomTkinter puts its own icon on Windows windows unless iconbitmap() was called
            ico_path = os.path.join(tempfile.gettempdir(), f"malcolm-installer-{profile or 'malcolm'}.ico")
            largest = max(images, key=lambda image: image.width)
            largest.save(ico_path, format="ICO", sizes=[(s, s) for s in ICON_SIZES if s <= largest.width])
            root.iconbitmap(default=ico_path)
    except Exception as e:
        from scripts.installer.utils.logger_utils import InstallerLogger

        InstallerLogger.debug(f"Could not set the window icon: {e}")
