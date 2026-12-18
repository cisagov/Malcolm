#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2026 Battelle Energy Alliance, LLC.  All rights reserved.

"""The Malcolm and Hedgehog logos, for the splash screen and the main window header."""

from pathlib import Path
from typing import List, Optional, Tuple

import customtkinter
from PIL import Image

from scripts.malcolm_constants import PROFILE_HEDGEHOG
from scripts.malcolm_utils import get_main_script_dir
from scripts.installer.utils.logger_utils import InstallerLogger
from scripts.installer.ui.gui.splash import HEADER_IMAGE_SIZE


def _malcolm_dir() -> Path:
    """The Malcolm directory whose docs/images has the logos and icons.

    Two candidates: the parent of the running script's directory (right for scripts/install.py),
    and the directory this file is in, five levels up (scripts/installer/ui/gui/splash -> the
    Malcolm root), which is right whatever the running program is (pytest, a packaged
    installer's install.py next to its installer/ directory, ...). The first with docs/images
    wins; with neither, the first, and the images come from installer/ui/gui/assets if anywhere.
    """
    candidates = []
    base_dir = get_main_script_dir()
    if base_dir:
        candidates.append(Path(base_dir).resolve().parent)
    candidates.append(Path(__file__).resolve().parents[5])
    for candidate in candidates:
        if (candidate / "docs" / "images").is_dir():
            return candidate
    return candidates[0]


# copies of the logos that scripts/malcolm_appliance_packager.sh puts beside the GUI code, for a
#   packaged installer that has no docs/ directory next to it
_ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"


def _load_first_available(paths: List[Path], placeholder: bool = True) -> Optional[Image.Image]:
    for path in paths:
        if path.exists():
            try:
                return Image.open(path)
            except Exception as e:
                InstallerLogger.debug(f"Could not load image from {path}: {e}")
    if not placeholder:
        InstallerLogger.debug(f"No image found in {paths}")
        return None
    InstallerLogger.warning(f"No image found in {paths}, using placeholder")
    return Image.new("RGBA", (200, 200), (128, 128, 128, 255))


def load_profile_images(placeholder: bool = True) -> Tuple[Optional[Image.Image], Optional[Image.Image]]:
    """(Malcolm logo, Hedgehog logo) as PIL images. A logo that can't be found is a gray
    placeholder square (with a warning), or None (quietly) without placeholder."""
    malcolm_dir = _malcolm_dir()
    malcolm_image = _load_first_available(
        [
            malcolm_dir / "docs/images/icon/icon.png",
            malcolm_dir / "docs/images/icon/icon_dark.png",
            _ASSETS_DIR / "icon.png",
            _ASSETS_DIR / "icon_dark.png",
        ],
        placeholder,
    )
    hedgehog_image = _load_first_available(
        [
            malcolm_dir / "docs/images/hedgehog/logo/hedgehog-color-large.png",
            malcolm_dir / "docs/images/hedgehog/logo/hedgehog-color.png",
            _ASSETS_DIR / "hedgehog-color-large.png",
            _ASSETS_DIR / "hedgehog-color.png",
        ],
        placeholder,
    )
    return malcolm_image, hedgehog_image


def profile_header_image(profile: str) -> Optional[customtkinter.CTkImage]:
    """The small header logo for profile (what the splash animation ends on), or None if it can't be made."""
    from scripts.installer.ui.gui.splash.image_animator import ImageAnimator

    try:
        malcolm_image, hedgehog_image = load_profile_images()
        source = hedgehog_image if profile == PROFILE_HEDGEHOG else malcolm_image
        return ImageAnimator(source, display_size=HEADER_IMAGE_SIZE).create_ctk_image(
            opacity=1.0, preserve_transparency=True
        )
    except Exception as e:
        InstallerLogger.debug(f"Could not create header image for {profile}: {e}")
        return None
