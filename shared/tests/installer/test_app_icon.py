#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""The GUI's window icon: Malcolm's favicons when available, else made from the profile's logo."""

import pytest

Image = pytest.importorskip("PIL.Image")

from scripts.installer.ui.gui.app_icon import (  # noqa: E402
    ICON_SIZES,
    favicon_path,
    icon_images_from,
    square_icon,
)
from scripts.malcolm_constants import PROFILE_HEDGEHOG, PROFILE_MALCOLM  # noqa: E402

MALCOLM_ICO = ("docs", "images", "favicon", "favicon.ico")
HEDGEHOG_ICO = ("docs", "images", "hedgehog", "logo", "favicon.ico")


def _ico(path, sizes=(16, 32, 48), color=(120, 60, 160, 255)):
    path.parent.mkdir(parents=True, exist_ok=True)
    Image.new("RGBA", (max(sizes), max(sizes)), color).save(path, sizes=[(s, s) for s in sizes])


def _logos():
    return Image.new("RGBA", (300, 300), (255, 200, 0, 255)), Image.new("RGBA", (400, 250), (120, 60, 160, 255))


def _no_logos():
    pytest.fail("the logos shouldn't be needed")


@pytest.mark.parametrize("profile, parts, asset", [
    (PROFILE_MALCOLM, MALCOLM_ICO, "malcolm-favicon.ico"),
    (PROFILE_HEDGEHOG, HEDGEHOG_ICO, "hedgehog-favicon.ico"),
])
def test_favicon_comes_from_docs_then_the_packaged_assets(tmp_path, profile, parts, asset):
    malcolm_dir, assets = tmp_path / "Malcolm", tmp_path / "assets"
    _ico(assets / asset)
    assert favicon_path(profile, malcolm_dir, assets) == assets / asset
    _ico(malcolm_dir.joinpath(*parts))
    assert favicon_path(profile, malcolm_dir, assets) == malcolm_dir.joinpath(*parts)


@pytest.mark.parametrize("profile, parts", [(PROFILE_MALCOLM, MALCOLM_ICO), (PROFILE_HEDGEHOG, HEDGEHOG_ICO)])
def test_each_profile_uses_every_size_in_its_favicon_ico(tmp_path, profile, parts):
    _ico((tmp_path / "Malcolm").joinpath(*parts), sizes=(16, 32, 48, 64))
    images = icon_images_from(profile, tmp_path / "Malcolm", tmp_path / "assets", _no_logos)
    assert [image.size for image in images] == [(16, 16), (32, 32), (48, 48), (64, 64)]


def test_profiles_dont_use_each_others_favicon(tmp_path):
    _ico((tmp_path / "Malcolm").joinpath(*MALCOLM_ICO), color=(255, 200, 0, 255))
    images = icon_images_from(PROFILE_HEDGEHOG, tmp_path / "Malcolm", tmp_path / "assets", _logos)
    assert len(images) == len(ICON_SIZES)  # made from the Hedgehog logo instead
    assert images[-1].getpixel((64, 64))[:3] == (120, 60, 160)


@pytest.mark.parametrize("profile", [PROFILE_MALCOLM, PROFILE_HEDGEHOG])
def test_without_a_favicon_the_icon_is_made_from_the_logo(tmp_path, profile):
    images = icon_images_from(profile, tmp_path / "nowhere", tmp_path / "assets", _logos)
    assert [image.size for image in images] == [(s, s) for s in ICON_SIZES]
    expected = (120, 60, 160) if profile == PROFILE_HEDGEHOG else (255, 200, 0)
    assert images[-1].getpixel((64, 64))[:3] == expected


def test_unreadable_favicon_falls_back_to_the_logo(tmp_path):
    bad = tmp_path / "assets" / "malcolm-favicon.ico"
    bad.parent.mkdir(parents=True)
    bad.write_bytes(b"not an icon")
    images = icon_images_from(PROFILE_MALCOLM, tmp_path / "nowhere", tmp_path / "assets", _logos)
    assert len(images) == len(ICON_SIZES)


def test_square_icon_centers_a_wide_logo():
    icon = square_icon(Image.new("RGBA", (200, 100), (0, 0, 255, 255)), 32)
    assert icon.size == (32, 32)
    assert icon.getpixel((0, 0))[3] == 0  # padding is transparent
    assert icon.getpixel((16, 16))[3] == 255


def test_nothing_to_make_an_icon_from(tmp_path):
    assert icon_images_from(PROFILE_MALCOLM, tmp_path / "nowhere", tmp_path / "assets", lambda: (None, None)) == []


def test_window_icon_left_alone_without_any_image_files(monkeypatch):
    from scripts.installer.ui.gui import app_icon

    class Root:
        calls = []

        def iconphoto(self, *args):
            self.calls.append(("iconphoto", args))

        def iconbitmap(self, *args, **kwargs):
            self.calls.append(("iconbitmap", args, kwargs))

    monkeypatch.setattr(app_icon, "icon_images", lambda profile: [])
    root = Root()
    app_icon.apply_window_icon(root, PROFILE_MALCOLM)  # doesn't raise
    assert root.calls == []


def test_window_icon_errors_dont_escape(monkeypatch):
    from scripts.installer.ui.gui import app_icon

    def broken(profile):
        raise OSError("disk on fire")

    monkeypatch.setattr(app_icon, "icon_images", broken)
    app_icon.apply_window_icon(object(), PROFILE_MALCOLM)  # logged at debug level, not raised
