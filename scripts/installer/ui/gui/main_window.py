#!/usr/bin/env python3
# -*- coding: utf-8 -*-

# Copyright (c) 2025 Battelle Energy Alliance, LLC.  All rights reserved.

"""Main window for the Malcolm GUI installer with tab-based interface."""

from typing import TYPE_CHECKING, Optional
import customtkinter

from scripts.malcolm_constants import PROFILE_MALCOLM, PROFILE_HEDGEHOG
from scripts.installer.utils.logger_utils import InstallerLogger
from scripts.installer.ui.gui.components.styles import (
    LAYOUT_FRAME,
    ERROR_TEXT_COLOR,
    INFO_PANEL_BG,
    PANEL_CORNER_RADIUS,
)
from scripts.installer.ui.gui.tabs.base_tab import BaseTab
from scripts.installer.ui.gui.components.validation_state import mark_error_border, restore_border
from scripts.installer.ui.gui.components.search_panel import SearchPanel
from scripts.installer.configs.constants.configuration_item_keys import KEY_CONFIG_ITEM_MALCOLM_PROFILE
from scripts.installer.configs.constants.menu_item_keys import KEY_MENU_ITEM_RUNTIME_SETTINGS
from scripts.installer.ui.gui.app_icon import apply_window_icon
from scripts.installer.ui.gui.model_binding import observe_while_alive, widget_alive
from scripts.installer.ui.gui.value_format import format_entry_text, progress_status_text
from scripts.installer.configs.constants.enums import BACK_TO_SETTINGS_LABEL, SummaryChoice
from scripts.installer.ui.gui.window_placement import place_window, present_dialog

if TYPE_CHECKING:
    from scripts.installer.core.malcolm_config import MalcolmConfig
    from scripts.installer.core.install_context import InstallContext


# Profile-specific accent colors
ACCENT_COLORS = {
    PROFILE_MALCOLM: {
        "primary": "#EEDD77",      # Gold
        "hover": "#D4C45A",        # Darker gold for hover
        "text": "#1a1a1a",         # Dark text for contrast
    },
    PROFILE_HEDGEHOG: {
        "primary": "#C6B9DB",      # Light purple
        "hover": "#A99BC4",        # Darker purple for hover
        "text": "#1a1a1a",         # Dark text for contrast
    },
}


# what each run profile is, for the switch confirmation (from the Run Profile question)
PROFILE_DESCRIPTIONS = {
    PROFILE_MALCOLM: "the full Malcolm suite",
    PROFILE_HEDGEHOG: "capture-only",
}


def profile_display_name(profile: Optional[str]) -> str:
    return "Hedgehog" if profile == PROFILE_HEDGEHOG else "Malcolm"


def describe_value(value) -> str:
    """A setting's value for the "changed by the switch" list."""
    if isinstance(value, bool):
        return "on" if value else "off"
    text = format_entry_text(value)
    return text if text else "(blank)"


class MainWindow:
    """Main tabbed window for Malcolm configuration."""

    def __init__(
        self,
        malcolm_config: "MalcolmConfig",
        install_context: "InstallContext",
        main_menu_keys: list[str],
        debug_mode: bool = False,
        root: Optional[customtkinter.CTk] = None,
        selected_profile: Optional[str] = None,
        header_image: Optional[customtkinter.CTkImage] = None,
        build_only: bool = False,
    ):
        """Initialize the main window with tabs.

        Args:
            malcolm_config: MalcolmConfig instance containing all configuration
            install_context: InstallContext instance for installation decisions
            main_menu_keys: List of main menu configuration keys to display as tabs
            debug_mode: Whether to enable debug menu options
            root: Optional existing CTk root window
            selected_profile: Profile selected in the splash screen (malcolm or hedgehog); defaults
                              to the configuration's current Run Profile
            header_image: CTkImage for the header; defaults to the profile's logo
            build_only: If True, build UI widgets but don't display them yet.
                        Call display() later to make them visible.
        """
        self.malcolm_config = malcolm_config
        self.install_context = install_context
        self.main_menu_keys = main_menu_keys
        self.debug_mode = debug_mode
        self.result = False
        self.phase = "config"  # "config" | "install" | "summary"
        self.config_dir: Optional[str] = None
        self.is_dry_run: bool = False
        self.tabs = {}  # menu_key -> BaseTab
        self.tab_labels = {}  # menu_key -> tab_label (for switching tabs)
        self.key_to_tab = {}  # config_key -> menu_key (for finding which tab has a field)
        # tabs are built when first needed (see _ensure_tab_built): menu_key -> (tab frame, BaseTab
        # options, "Loading…" placeholder) for each tab not started yet, and menu_key -> BaseTab for
        # tabs started but not finished (rendered a slice at a time by _build_tabs_step)
        self._pending_tabs: dict = {}
        self._partial_tabs: dict = {}
        self._background_build_id: Optional[str] = None
        # menu_key -> the settings under that tab, and the pending check for tabs whose left-out
        # settings changed (see _check_omissions)
        self._tab_settings: dict = {}
        self._omission_check_id: Optional[str] = None

        self.selected_profile = (
            selected_profile or malcolm_config.get_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE) or PROFILE_MALCOLM
        )
        self.accent_colors = ACCENT_COLORS.get(self.selected_profile, ACCENT_COLORS[PROFILE_MALCOLM])
        if header_image is None:
            from scripts.installer.ui.gui.splash.profile_images import profile_header_image

            header_image = profile_header_image(self.selected_profile)
        self.header_image = header_image
        self._build_only = build_only
        self._values_before_profile_switch: Optional[dict] = None
        self._main_frame: Optional[customtkinter.CTkFrame] = None
        self._logo_label: Optional[customtkinter.CTkLabel] = None
        self._button_bar: Optional[customtkinter.CTkFrame] = None
        self._search_panel: Optional[SearchPanel] = None

        self.root = root or customtkinter.CTk()
        self.root.title(f"{profile_display_name(self.selected_profile)} Installer Configuration")
        apply_window_icon(self.root, self.selected_profile)
        self.root.geometry("900x700")
        self.root.minsize(720, 600)

        self._build_ui()

    def _build_ui(self):
        """Build the main UI with header, tabs, and button bar."""
        self._main_frame = customtkinter.CTkFrame(self.root)
        if not self._build_only:
            self._main_frame.pack(fill="both", expand=True, padx=10, pady=10)

        # Header bar with profile image and info
        self._create_header(self._main_frame)

        self.tab_view = customtkinter.CTkTabview(
            self._main_frame,
            segmented_button_selected_color=self.accent_colors["primary"],
            segmented_button_selected_hover_color=self.accent_colors["hover"],
            text_color=(self.accent_colors["text"], "#ffffff"),
            command=self._on_tab_selected,
        )
        self.tab_view.pack(fill="both", expand=True, padx=10, pady=10)

        self._create_tabs()
        self._create_button_bar(self._main_frame)
        self._create_search_panel(self._main_frame)
        self.root.bind_all("<Control-f>", lambda _e: self._focus_search_entry())
        if not self._build_only:
            self._schedule_background_tab_build()

    def display(self) -> None:
        """Make the pre-built window visible.

        Call this after building with build_only=True to show the UI. The tabs not built yet start
        building in the background.
        """
        if self._build_only and self._main_frame:
            self._main_frame.pack(fill="both", expand=True, padx=10, pady=10)
            self._build_only = False
            self._schedule_background_tab_build()

    def set_header_image(self, header_image: customtkinter.CTkImage) -> None:
        """Set or update the header image after construction.

        Args:
            header_image: CTkImage to display in the header
        """
        self.header_image = header_image
        if self._logo_label:
            self._logo_label.configure(image=header_image)

    def _create_header(self, parent):
        """Create header bar with profile image and appearance toggle.

        Args:
            parent: The parent frame to attach the header to
        """
        header_frame = customtkinter.CTkFrame(parent, height=80, **LAYOUT_FRAME)
        header_frame.pack(fill="x", padx=10, pady=(5, 0))
        header_frame.pack_propagate(False)

        # Profile image on left (always pack to reserve position, even if no image yet)
        self._logo_label = customtkinter.CTkLabel(
            header_frame,
            image=self.header_image if self.header_image else None,
            text="",
        )
        self._logo_label.pack(side="left", padx=(10, 15))

        # Appearance toggle on right (packed before the text, so a long subtitle can't push it off)
        appearance_frame = customtkinter.CTkFrame(header_frame, **LAYOUT_FRAME)
        appearance_frame.pack(side="right", padx=10)

        appearance_label = customtkinter.CTkLabel(
            appearance_frame,
            text="Appearance",
            font=("Helvetica", 12),
            text_color="gray",
        )
        appearance_label.pack(side="left", padx=(0, 10))

        appearance_switch = customtkinter.CTkSwitch(
            appearance_frame,
            text="Light/Dark",
            command=self._toggle_appearance_mode,
            fg_color=self.accent_colors["primary"],
            progress_color=self.accent_colors["hover"],
            button_hover_color=self.accent_colors["hover"],
        )
        appearance_switch.pack(side="left")
        appearance_switch.select() if self._is_dark_mode() else appearance_switch.deselect()

        # Profile name and subtitle
        text_frame = customtkinter.CTkFrame(header_frame, **LAYOUT_FRAME)
        text_frame.pack(side="left", fill="both", expand=True, padx=5)

        title_label = customtkinter.CTkLabel(
            text_frame,
            text=self._header_title(),
            font=("Helvetica", 18, "bold"),
            anchor="w",
        )
        title_label.pack(anchor="w", pady=(15, 0))
        self._title_label = title_label

        subtitle_label = customtkinter.CTkLabel(
            text_frame,
            text=getattr(self.malcolm_config, "context_note", None) or "Network Traffic Analysis Tool Suite",
            font=("Helvetica", 12),
            text_color="gray",
            anchor="w",
            justify="left",
            wraplength=560,
        )
        subtitle_label.pack(anchor="w")
        self._subtitle_label = subtitle_label

    def _header_title(self) -> str:
        kind = "Authentication" if getattr(self.malcolm_config, "auth_only", False) else "Configuration"
        return f"{profile_display_name(self.selected_profile)} {kind}"

    def _is_dark_mode(self) -> bool:
        """Return True if the current appearance mode is dark."""
        try:
            mode = customtkinter.get_appearance_mode()
            return mode.lower() == "dark" if mode else False
        except AttributeError:
            return False
        except Exception as e:
            InstallerLogger.debug(f"Could not determine appearance mode: {e}")
            return False

    def _toggle_appearance_mode(self):
        """Toggle between light and dark appearance modes, and remember the choice for next time."""
        from scripts.installer.ui.gui.gui_preferences import save_appearance_mode

        target = "light" if self._is_dark_mode() else "dark"
        customtkinter.set_appearance_mode(target)
        if not save_appearance_mode(target):
            InstallerLogger.debug("Could not save the GUI appearance preference")

    def _create_tabs(self):
        """Create tabs for all MenuItems in main_menu_keys.

        Run Profile isn't a tab of its own: it's shown at the top of the Runtime tab, and changing
        it asks first and then rebuilds the window (see _confirm_profile_change). Tabs that aren't
        visible for the selected profile are skipped.
        """
        # Add configuration tabs (no Welcome tab - replaced by header)
        for menu_key in self.main_menu_keys:
            if menu_key == KEY_CONFIG_ITEM_MALCOLM_PROFILE:
                continue

            # Skip menu items that are not visible for this profile
            if not self.malcolm_config.is_menu_item_visible(menu_key):
                continue

            menu_item = self.malcolm_config.get_menu_item(menu_key)
            config_item = self.malcolm_config.get_item(menu_key)

            if menu_item:
                tab_label = menu_item.label
            elif config_item:
                tab_label = config_item.label
            else:
                InstallerLogger.warning(f"Menu/config item not found for key: {menu_key}")
                continue

            tab_frame = self.tab_view.add(tab_label)
            self.tab_labels[menu_key] = tab_label

            placeholder = customtkinter.CTkLabel(tab_frame, text="Loading…", text_color="gray")
            placeholder.pack(pady=40)
            self._pending_tabs[menu_key] = (tab_frame, self._tab_options(menu_key), placeholder)

        # which tab each setting is on, from the menu tree, so search and validation can find a
        # setting's tab before that tab is built
        self.key_to_tab.update(self._map_settings_to_tabs(list(self.tab_labels)))

        # A tab leaves out settings that belong to the other profile, judged with the values set
        #   when it's built (see BaseTab._should_omit_item_for_profile). A later change can make
        #   one of them apply (choosing remote OpenSearch brings its URL), or make a shown one stop
        #   applying, so the tab is rebuilt when what it leaves out changes.
        self._tab_settings = {}
        for config_key, menu_key in self.key_to_tab.items():
            if config_key != KEY_CONFIG_ITEM_MALCOLM_PROFILE:
                self._tab_settings.setdefault(menu_key, []).append(config_key)
        all_settings = [key for keys in self._tab_settings.values() for key in keys]
        for input_key in sorted(BaseTab.omission_inputs(all_settings)):
            observe_while_alive(
                self.malcolm_config, input_key, self._main_frame, lambda _value: self._schedule_omission_check()
            )

        # start the tab that's showing: render enough to fill the window before it appears, and
        # the rest of it first thing once it's displayed (the tab that's showing always goes first)
        first_tab = next(iter(self._pending_tabs), None)
        if first_tab:
            base_tab = self._start_tab(first_tab)
            if base_tab is not None and base_tab.render_some(self._FIRST_TAB_SECONDS):
                self._finish_tab(first_tab, base_tab)

    def _tab_options(self, menu_key: str) -> dict:
        """BaseTab options for a tab: Run Profile goes at the top of Runtime, and asks first."""
        if menu_key == KEY_MENU_ITEM_RUNTIME_SETTINGS:
            return {
                "leading_keys": [KEY_CONFIG_ITEM_MALCOLM_PROFILE],
                "confirm_changes": {KEY_CONFIG_ITEM_MALCOLM_PROFILE: self._confirm_profile_change},
            }
        return {}

    def _schedule_omission_check(self) -> None:
        """Check the built tabs once the change that triggered this (and its cascades) is done."""
        if self._omission_check_id is None:
            try:
                self._omission_check_id = self.root.after(1, self._check_omissions)
            except Exception:
                self._omission_check_id = None

    def _check_omissions(self) -> None:
        """Rebuild each built tab whose left-out settings differ from when it was built."""
        self._omission_check_id = None
        if (self.phase != "config") or not widget_alive(self._main_frame):
            return
        for menu_key, base_tab in list(self.tabs.items()) + list(self._partial_tabs.items()):
            if base_tab.omitted_keys(self._tab_settings.get(menu_key, ())) != base_tab.omitted_at_start:
                self._rebuild_tab(menu_key)

    def _rebuild_tab(self, menu_key: str) -> None:
        """Build a tab's contents again from the current values, keeping its scroll position.

        The new contents are built in a frame that isn't shown yet, so the old ones stay on screen
        until the new ones replace them in one step.
        """
        base_tab = self.tabs.pop(menu_key, None) or self._partial_tabs.pop(menu_key, None)
        if base_tab is None:
            return
        # text typed but not committed yet would go with the old entries
        for container in list(base_tab.widgets.values()):
            commit = getattr(getattr(container, "_input_widget", None), "_installer_commit", None)
            if callable(commit) and widget_alive(container):
                commit()
        canvas = getattr(base_tab._scrollable_frame, "_parent_canvas", None)
        try:
            scroll = canvas.yview()[0] if canvas is not None else 0.0
        except Exception:
            scroll = 0.0
        # the tab's own frame (or the holder from the last rebuild, kept from piling up)
        tab_frame = base_tab.parent_frame
        if getattr(tab_frame, "_installer_rebuild_holder", False):
            tab_frame = tab_frame.master
        old_contents = tab_frame.winfo_children()
        # same background as the tab, which BaseTab reads from the frame it's built in
        holder = customtkinter.CTkFrame(
            tab_frame, fg_color=tab_frame.cget("fg_color"), corner_radius=0, border_width=0
        )
        holder._installer_rebuild_holder = True
        self._pending_tabs[menu_key] = (holder, self._tab_options(menu_key), None)
        new_tab = self._ensure_tab_built(menu_key)
        holder.pack(fill="both", expand=True)
        for child in old_contents:
            child.destroy()
        canvas = getattr(getattr(new_tab, "_scrollable_frame", None), "_parent_canvas", None)
        if canvas is not None and scroll:
            try:
                self.root.update_idletasks()
                canvas.yview_moveto(scroll)
            except Exception:
                pass

    def _map_settings_to_tabs(self, tab_keys: list) -> dict:
        """config_key -> the menu_key of the tab it's under (Run Profile is on the Runtime tab)."""
        mapping = {}
        if KEY_MENU_ITEM_RUNTIME_SETTINGS in tab_keys:
            mapping[KEY_CONFIG_ITEM_MALCOLM_PROFILE] = KEY_MENU_ITEM_RUNTIME_SETTINGS
        for key in self.malcolm_config.get_all_config_items():
            current, seen = key, set()
            while current and current not in seen:
                if current in tab_keys:
                    mapping.setdefault(key, current)
                    break
                seen.add(current)
                node = self.malcolm_config.get_item(current) or self.malcolm_config.get_menu_item(current)
                current = getattr(node, "ui_parent", None)
        return mapping

    def _start_tab(self, menu_key: str) -> Optional[BaseTab]:
        """Create a pending tab's BaseTab without rendering its settings yet."""
        pending = self._pending_tabs.pop(menu_key, None)
        if pending is None:
            return self._partial_tabs.get(menu_key) or self.tabs.get(menu_key)
        tab_frame, tab_options, placeholder = pending
        if not widget_alive(tab_frame):
            return None
        try:
            placeholder.destroy()
        except Exception:
            pass
        base_tab = BaseTab(
            tab_frame, self.malcolm_config, menu_key, accent_colors=self.accent_colors, incremental=True, **tab_options
        )
        base_tab.omitted_at_start = base_tab.omitted_keys(self._tab_settings.get(menu_key, ()))
        self._partial_tabs[menu_key] = base_tab
        return base_tab

    def _finish_tab(self, menu_key: str, base_tab: BaseTab) -> None:
        self._partial_tabs.pop(menu_key, None)
        self.tabs[menu_key] = base_tab
        for config_key in base_tab.rendered_items:
            self.key_to_tab[config_key] = menu_key

    def _ensure_tab_built(self, menu_key: str) -> Optional[BaseTab]:
        """Build a configuration tab's contents now, all at once, if they aren't already. Returns the tab."""
        if menu_key in self.tabs:
            return self.tabs[menu_key]
        base_tab = self._start_tab(menu_key)
        if base_tab is None:
            return None
        base_tab.finish_rendering()
        self._finish_tab(menu_key, base_tab)
        return base_tab

    def _selected_menu_key(self) -> Optional[str]:
        try:
            label = self.tab_view.get()
        except Exception:
            return None
        return next((key for key, tab_label in self.tab_labels.items() if tab_label == label), None)

    def _on_tab_selected(self) -> None:
        """A tab was clicked: if it isn't built, it goes first, rendering in slices so it fills in
        while the window stays responsive."""
        if self._selected_menu_key() in self._pending_tabs or self._selected_menu_key() in self._partial_tabs:
            self._schedule_background_tab_build(delay_ms=1)

    def _schedule_background_tab_build(self, delay_ms: int = 300) -> None:
        """Keep building unfinished tabs a time slice at a time, handling events in between."""
        if self._background_build_id is not None:
            try:
                self.root.after_cancel(self._background_build_id)
            except Exception:
                pass
            self._background_build_id = None
        if self._pending_tabs or self._partial_tabs:
            self._background_build_id = self.root.after(delay_ms, self._build_tabs_step)

    # how long each slice of background tab building may run before the window handles events
    _BUILD_SLICE_SECONDS = 0.04
    # how much of the first tab to render before the window appears (enough to fill it)
    _FIRST_TAB_SECONDS = 0.3

    def _build_tabs_step(self) -> None:
        """Render one time slice of the tab that's showing, if it's unfinished, else of the next one."""
        self._background_build_id = None
        if (self.phase != "config") or not widget_alive(self._main_frame):
            return
        selected = self._selected_menu_key()
        if selected in self._partial_tabs or selected in self._pending_tabs:
            menu_key = selected
        elif self._partial_tabs:
            menu_key = next(iter(self._partial_tabs))
        elif self._pending_tabs:
            menu_key = next(iter(self._pending_tabs))
        else:
            return
        base_tab = self._start_tab(menu_key)
        if base_tab is not None and base_tab.render_some(self._BUILD_SLICE_SECONDS):
            self._finish_tab(menu_key, base_tab)
        self._schedule_background_tab_build(delay_ms=1)

    def _confirm_profile_change(self, old_profile, new_profile) -> bool:
        """Asked by the Run Profile dropdown before it changes the profile.

        On yes, the dropdown sets the new profile (the dependency rules adjust what depends on it)
        and the window rebuilds once that's done, since tabs omit the other profile's settings.
        """
        from scripts.installer.ui.gui.components.dialog import show_confirmation_dialog

        old_name, new_name = profile_display_name(old_profile), profile_display_name(new_profile)
        confirmed = show_confirmation_dialog(
            self.root,
            (
                f"Switch the run profile from {old_name} to {new_name}?\n\n"
                f"{new_name} is {PROFILE_DESCRIPTIONS.get(new_profile, new_profile)}. The settings shown will "
                f"change, and some settings may be adjusted to suit {new_name}. You'll see a list of "
                "anything that changes."
            ),
            title="Change Run Profile",
            width=520,
            height=240,
            ok_text=f"Switch to {new_name}",
            cancel_text="Cancel",
            accent_colors=self.accent_colors,
        )
        if confirmed:
            self._values_before_profile_switch = {
                key: self.malcolm_config.get_value(key) for key in self.malcolm_config.get_all_config_items()
            }
            # after the dropdown has set the value and the dependency rules have run; rebuilding
            # sooner would destroy the dropdown mid-callback. A timer, not after_idle: widgets
            # flush idle tasks (update_idletasks) while the new value cascades, which would run
            # an idle callback in the middle of set_value
            self.root.after(1, self._apply_profile_change)
        return confirmed

    def profile_switch_changes(self) -> list:
        """(label, old, new) for each setting the last profile switch changed, other than Run Profile."""
        before = self._values_before_profile_switch or {}
        changes = []
        for key, old_value in before.items():
            if key == KEY_CONFIG_ITEM_MALCOLM_PROFILE:
                continue
            new_value = self.malcolm_config.get_value(key)
            if new_value != old_value:
                item = self.malcolm_config.get_item(key)
                changes.append(
                    (
                        item.label if item else key,
                        self.malcolm_config.loggable_value(key, old_value),
                        self.malcolm_config.loggable_value(key, new_value),
                    )
                )
        return sorted(changes, key=lambda change: change[0].lower())

    def _apply_profile_change(self) -> None:
        """Rebuild the window for the profile now set, then say what the switch changed."""
        from scripts.installer.ui.gui.components.dialog import show_message_dialog
        from scripts.installer.ui.gui.splash.profile_images import profile_header_image

        profile = self.malcolm_config.get_value(KEY_CONFIG_ITEM_MALCOLM_PROFILE)
        changes = self.profile_switch_changes()
        self._values_before_profile_switch = None

        self.selected_profile = profile
        self.accent_colors = ACCENT_COLORS.get(profile, ACCENT_COLORS[PROFILE_MALCOLM])
        self.header_image = profile_header_image(profile)
        self.root.title(f"{profile_display_name(profile)} Installer Configuration")
        apply_window_icon(self.root, profile)

        try:
            self._main_frame.destroy()
        except Exception:
            pass
        self.tabs.clear()
        self.tab_labels.clear()
        self.key_to_tab.clear()
        self._pending_tabs.clear()
        self._partial_tabs.clear()
        self._build_only = False
        self._build_ui()
        self._switch_to_tab(KEY_MENU_ITEM_RUNTIME_SETTINGS)
        InstallerLogger.info(f"Run profile changed to {profile}")

        if changes:
            lines = "\n".join(f"{label}: {describe_value(old)} → {describe_value(new)}" for label, old, new in changes)
            show_message_dialog(
                self.root,
                f"Switching to {profile_display_name(profile)} changed:\n\n{lines}",
                title="Settings Changed",
                width=520,
                height=min(160 + 24 * len(changes), 560),
            )

    def _create_button_bar(self, parent):
        """Create bottom bar: [Exit] [-- Search Entry --] [Save & Continue].

        Args:
            parent: The parent frame to attach the button bar to
        """
        button_frame = customtkinter.CTkFrame(parent, **LAYOUT_FRAME)
        button_frame.pack(side="bottom", fill="x", padx=10, pady=10)
        self._button_bar = button_frame

        exit_button = customtkinter.CTkButton(
            button_frame,
            text="Exit",
            command=self._on_exit,
            width=100,
            fg_color=self.accent_colors["primary"],
            hover_color=self.accent_colors["hover"],
            text_color=self.accent_colors["text"],
        )
        exit_button.pack(side="left", padx=(0, 10))
        self._exit_button = exit_button

        save_button = customtkinter.CTkButton(
            button_frame,
            text="Save & Continue",
            command=self._on_save,
            width=180,
            fg_color=self.accent_colors["primary"],
            hover_color=self.accent_colors["hover"],
            text_color=self.accent_colors["text"],
        )
        save_button.pack(side="right", padx=(10, 0))
        self._save_button = save_button

        # only on the review screen (see _set_back_visible): back to the settings, changes kept
        self._back_button = customtkinter.CTkButton(
            button_frame,
            text=BACK_TO_SETTINGS_LABEL,
            command=self._on_back_to_settings,
            width=160,
            fg_color=self.accent_colors["primary"],
            hover_color=self.accent_colors["hover"],
            text_color=self.accent_colors["text"],
        )

        self._search_entry = customtkinter.CTkEntry(
            button_frame,
            placeholder_text="Search settings and sections (Ctrl+F)",
        )
        self._search_entry.pack(side="left", fill="x", expand=True, padx=5)
        self._search_entry.bind("<KeyRelease>", self._on_search_type)
        self._search_entry.bind("<Down>", self._on_search_down)
        self._search_entry.bind("<Up>", self._on_search_up)
        self._search_entry.bind("<Return>", self._on_search_enter)
        self._search_entry.bind("<Escape>", self._on_search_escape)
        self._search_entry.bind("<FocusIn>", self._on_search_focus_in)

    def _on_save(self):
        """Handle Save & Continue for the current phase.

        Config phase validates MalcolmConfig first. Install and summary phases
        simply mark success and exit the mainloop so the next phase can load.
        """
        if self.phase == "progress":
            # Close, once the long-running step has finished (the button is disabled until then)
            self.result = True
            self._shutdown()
            return
        if self.phase == "config":
            from scripts.installer.core.validation import validate_required

            self._clear_error_highlighting()
            # what's typed but can't be set (e.g., password entries that don't match) comes first:
            #   saving would otherwise go on with the old value
            issues = self._pending_entry_issues() + validate_required(self.malcolm_config)
            if issues:
                self._highlight_invalid_fields(issues)
                self._show_validation_issues_dialog(issues)
                return

        self.result = True
        self._shutdown()

    def _pending_entry_issues(self) -> list:
        """ValidationIssues for settings whose entries hold something that can't be set yet."""
        from scripts.installer.core.validation import ValidationIssue

        issues = []
        built = {id(tab): tab for tab in list(self.tabs.values()) + list(self._partial_tabs.values())}
        for tab in built.values():
            for key, container in list(tab.widgets.items()):
                problem_of = getattr(getattr(container, "_input_widget", None), "_installer_pending_problem", None)
                if callable(problem_of) and (message := problem_of()):
                    item = self.malcolm_config.get_item(key)
                    issues.append(ValidationIssue(key=key, label=item.label if item else key, message=message))
        return issues

    def _show_validation_issues_dialog(self, issues):
        """Show all validation issues in scrollable dialog with jump-to-field buttons.

        Args:
            issues: List of ValidationIssue objects
        """
        dialog = customtkinter.CTkToplevel(self.root)
        dialog.title("Configuration Issues")
        dialog.geometry("650x450")
        present_dialog(dialog, self.root)

        place_window(dialog, 650, 450, over=self.root)

        # Header
        header = customtkinter.CTkLabel(
            dialog,
            text="Please fix the following issues before continuing:",
            font=("", 14, "bold"),
        )
        header.pack(pady=(15, 10), padx=20)

        # Scrollable issue list
        scroll_frame = customtkinter.CTkScrollableFrame(dialog, fg_color="transparent")
        scroll_frame.pack(fill="both", expand=True, padx=15, pady=10)

        for idx, issue in enumerate(issues):
            # Each issue is a row with details and "Go to field" button
            row = customtkinter.CTkFrame(
                scroll_frame,
                fg_color=INFO_PANEL_BG,
                corner_radius=PANEL_CORNER_RADIUS,
            )
            row.pack(fill="x", pady=4, padx=5)

            # Left side: issue details
            details_frame = customtkinter.CTkFrame(row, **LAYOUT_FRAME)
            details_frame.pack(side="left", fill="both", expand=True, padx=10, pady=8)

            # Issue label (bold)
            label = customtkinter.CTkLabel(
                details_frame,
                text=f"{idx + 1}. {issue.label}",
                font=("", 12, "bold"),
                anchor="w",
            )
            label.pack(anchor="w")

            # Issue message (red)
            message = customtkinter.CTkLabel(
                details_frame,
                text=issue.message,
                text_color=ERROR_TEXT_COLOR,
                anchor="w",
            )
            message.pack(anchor="w", padx=(15, 0))

            # Right side: "Go to field" button
            def make_jump_callback(key):
                return lambda: self._jump_to_field(dialog, key)

            go_button = customtkinter.CTkButton(
                row,
                text="Go to field",
                command=make_jump_callback(issue.key),
                width=100,
                height=28,
                fg_color=self.accent_colors["primary"],
                hover_color=self.accent_colors["hover"],
                text_color=self.accent_colors["text"],
            )
            go_button.pack(side="right", padx=10, pady=8)

        # Close button
        close_button = customtkinter.CTkButton(
            dialog,
            text="Close",
            command=dialog.destroy,
            width=120,
            fg_color=self.accent_colors["primary"],
            hover_color=self.accent_colors["hover"],
            text_color=self.accent_colors["text"],
        )
        close_button.pack(pady=15)

    def _jump_to_field(self, dialog, key: str):
        """Jump to the tab containing the field, scroll it into view, and focus it.

        Args:
            dialog: The validation issues dialog to close
            key: The configuration item key to jump to
        """
        # Close the dialog
        dialog.destroy()

        # Find which tab contains this key
        menu_key = self.key_to_tab.get(key)
        if not menu_key:
            InstallerLogger.warning(f"Could not find tab for key: {key}")
            return

        tab_label = self.tab_labels.get(menu_key)
        if not tab_label:
            InstallerLogger.warning(f"Could not find tab label for menu_key: {menu_key}")
            return

        # Switch to that tab (building it if needed)
        self._switch_to_tab(menu_key)

        # Find the widget container
        tab = self.tabs.get(menu_key)
        if not tab:
            return

        container = tab.widgets.get(key)
        if not container:
            return

        # Scroll the widget into view
        self._scroll_widget_into_view(container)

        # Focus the actual input widget (not the container)
        input_widget = getattr(container, '_input_widget', None)
        if input_widget:
            try:
                input_widget.focus_set()
            except Exception:
                pass  # Some widgets don't support focus
        else:
            # Fallback: try focusing the container
            try:
                container.focus_set()
            except Exception:
                pass

    def _scroll_widget_into_view(self, widget):
        """Scroll a widget into view within its scrollable parent.

        Args:
            widget: The widget to scroll into view
        """
        # Find the CTkScrollableFrame parent
        parent = widget.master
        while parent:
            if hasattr(parent, '_parent_canvas'):
                # Found the scrollable frame
                canvas = parent._parent_canvas
                try:
                    widget.update_idletasks()
                    canvas.update_idletasks()

                    # Get widget position relative to canvas
                    widget_y = widget.winfo_y()
                    widget_height = widget.winfo_height()
                    canvas_height = canvas.winfo_height()

                    # Get current scroll position
                    scroll_top = canvas.canvasy(0)
                    scroll_bottom = scroll_top + canvas_height

                    # Check if widget is outside visible area
                    if widget_y < scroll_top:
                        # Widget is above visible area - scroll up
                        canvas.yview_moveto(widget_y / canvas.bbox("all")[3])
                    elif widget_y + widget_height > scroll_bottom:
                        # Widget is below visible area - scroll down
                        target_top = widget_y + widget_height - canvas_height
                        canvas.yview_moveto(target_top / canvas.bbox("all")[3])
                except Exception:
                    pass  # Scrolling failed, widget may still be partially visible
                break
            parent = getattr(parent, 'master', None)

    def _highlight_invalid_fields(self, issues):
        """Add red borders to all invalid fields.

        Args:
            issues: List of ValidationIssue objects
        """
        for issue in issues:
            # Find the widget for this key
            menu_key = self.key_to_tab.get(issue.key)
            if not menu_key:
                continue

            tab = self._ensure_tab_built(menu_key)
            if not tab:
                continue

            widget = tab.widgets.get(issue.key)
            if widget:
                # the setting's panel (or, without one, its own frame) is outlined so every setting
                #   shows the error, including a dropdown, which draws no border of its own
                outline = tab.panel_map.get(issue.key) or widget
                mark_error_border(outline)
                self._apply_error_style_recursive(widget)
                # cleared as soon as the setting is set successfully (see _handle_set_value)
                if (input_widget := getattr(widget, "_input_widget", None)) is not None:
                    input_widget._installer_on_fixed = lambda w=widget, o=outline: self._clear_setting_error_style(w, o)

    def _apply_error_style_recursive(self, widget):
        """Turn the borders a setting's widgets draw red. Widgets that draw no border (labels,
        layout frames) don't get one.

        Args:
            widget: The widget to style
        """
        mark_error_border(widget, only_if_drawn=True)

        # Also try children (for container widgets)
        try:
            for child in widget.winfo_children():
                self._apply_error_style_recursive(child)
        except (AttributeError, Exception):
            pass

    def _clear_error_highlighting(self):
        """Clear red border styling from all widgets across all tabs.

        Called before re-validation to reset visual state.
        """
        for tab in self.tabs.values():
            for key, widget in tab.widgets.items():
                self._clear_setting_error_style(widget, tab.panel_map.get(key))

    def _clear_setting_error_style(self, widget, outline=None):
        """Put back the borders of one setting that _highlight_invalid_fields turned red."""
        if outline is not None:
            restore_border(outline)
        self._clear_error_style_recursive(widget)

    def _clear_error_style_recursive(self, widget):
        """Put back the borders _apply_error_style_recursive turned red, as each widget had them.
        Widgets it didn't mark are left as they are.

        Args:
            widget: The widget to clear styling from
        """
        restore_border(widget)

        # Also try children (for container widgets)
        try:
            for child in widget.winfo_children():
                self._clear_error_style_recursive(child)
        except (AttributeError, Exception):
            pass

    def _create_search_panel(self, parent):
        """Create the bottom-docked search panel (initially hidden).

        Args:
            parent: The parent frame to attach the search panel to
        """
        self._search_panel = SearchPanel(
            parent,
            malcolm_config=self.malcolm_config,
            on_jump=self._jump_to_item,
            accent_colors=self.accent_colors,
        )

    def _focus_search_entry(self):
        """Focus the search entry; select existing text for easy replacement."""
        if not hasattr(self, "_search_entry"):
            return
        self._search_entry.focus_set()
        if self._search_entry.get():
            self._search_entry.select_range(0, "end")
            # Show results for existing term (if any) without forcing re-query
            self._search_panel.set_term(self._search_entry.get())

    def _on_search_type(self, event=None):
        if event is not None and event.keysym in ("Down", "Up", "Return", "Escape"):
            return
        if self._search_panel is not None:
            self._search_panel.set_term(self._search_entry.get())

    def _on_search_down(self, _event=None):
        if self._search_panel is not None:
            self._search_panel.move_selection(1)
        return "break"

    def _on_search_up(self, _event=None):
        if self._search_panel is not None:
            self._search_panel.move_selection(-1)
        return "break"

    def _on_search_enter(self, _event=None):
        if self._search_panel is not None and self._search_panel.has_results():
            self._search_panel.activate_selection()
        return "break"

    def _on_search_escape(self, _event=None):
        if self._search_panel is not None:
            self._search_panel.hide()
        # Return focus to the main frame so arrow keys don't keep targeting the entry
        if self._main_frame is not None:
            self._main_frame.focus_set()
        return "break"

    def _on_search_focus_in(self, _event=None):
        if self._search_panel is not None and self._search_entry.get().strip():
            self._search_panel.set_term(self._search_entry.get())

    def _jump_to_item(self, key: str) -> None:
        """Switch to the tab containing the given key, scroll it into view, and pulse it.

        Accepts both ConfigItem keys and MenuItem keys. For MenuItem keys, the tab
        itself (or the tab containing the submenu) is selected; for ConfigItem keys,
        the owning tab is selected and the target widget is scrolled and pulsed.
        """
        menu_item = self.malcolm_config.get_menu_item(key)
        if menu_item is not None:
            tab_key = self._resolve_tab_for_menu_item(key)
            if tab_key is None:
                InstallerLogger.debug(f"Search jump: no tab found for menu key '{key}'")
                return
            self._switch_to_tab(tab_key)
            return

        tab_key = self.key_to_tab.get(key)
        if tab_key is None:
            InstallerLogger.debug(f"Search jump: no tab found for config key '{key}'")
            return
        self._switch_to_tab(tab_key)
        base_tab = self.tabs.get(tab_key)
        if base_tab is not None:
            base_tab.scroll_to_item(key)
            base_tab.pulse_item(key)

    def _resolve_tab_for_menu_item(self, menu_key: str) -> Optional[str]:
        """Walk up the MenuItem hierarchy until we find a key that owns a tab."""
        current_key = menu_key
        visited: set = set()
        while current_key and current_key not in visited:
            visited.add(current_key)
            if current_key in self.tab_labels:
                return current_key
            parent_menu = self.malcolm_config.get_menu_item(current_key)
            if parent_menu is None:
                return None
            current_key = parent_menu.ui_parent
        return None

    def _switch_to_tab(self, menu_key: str) -> None:
        tab_label = self.tab_labels.get(menu_key)
        if tab_label:
            self._ensure_tab_built(menu_key)
            self.tab_view.set(tab_label)

    def _on_exit(self):
        """Handle Exit button click."""
        from scripts.installer.ui.gui.components.dialog import show_confirmation_dialog

        if show_confirmation_dialog(
            self.root,
            "Are you sure you want to exit? Any unsaved changes will be lost.",
            title="Confirm Exit",
            ok_text="Yes",
            cancel_text="No",
            accent_colors=self.accent_colors,
        ):
            self.result = False
            self._shutdown()

    def _discard_tab_view(self) -> None:
        """Take the current tab view off the window and destroy it.

        It's unpacked first, so it can't stay on screen even if destroy() fails partway. tkinter
        destroys a widget's children one at a time through their Python destroy() methods, so
        one CustomTkinter widget raising stops it there, leaving the rest of the tree (and the
        view itself) alive; that's what left the review screen showing above the settings after
        Back to Settings, with the error swallowed. If it fails, the whole Tk widget tree is
        destroyed with one Tk command instead.
        """
        old = getattr(self, "tab_view", None)
        if old is None:
            return
        try:
            old.pack_forget()
        except Exception:
            pass
        try:
            old.destroy()
        except Exception as e:
            InstallerLogger.debug(f"CTkTabview.destroy() failed ({e!r}); destroying its Tk widgets directly")
            try:
                old.tk.call("destroy", old._w)
            except Exception:
                pass

    def _rebuild_tab_view(self) -> None:
        """Destroy and recreate the CTkTabview to guarantee a clean slate."""
        try:
            for after_id in self.root.tk.call("after", "info") or ():
                try:
                    self.root.after_cancel(after_id)
                except Exception:
                    pass
        except Exception:
            pass
        self._discard_tab_view()
        self.tabs.clear()
        self.tab_labels.clear()
        self.key_to_tab.clear()
        self._pending_tabs.clear()
        self._partial_tabs.clear()
        self._background_build_id = None  # cancelled with the other after callbacks above
        self._omission_check_id = None
        self.tab_view = customtkinter.CTkTabview(
            self._main_frame,
            segmented_button_selected_color=self.accent_colors["primary"],
            segmented_button_selected_hover_color=self.accent_colors["hover"],
            text_color=(self.accent_colors["text"], "#ffffff"),
            command=self._on_tab_selected,
        )
        self.tab_view.pack(fill="both", expand=True, padx=10, pady=10, before=self._button_bar)

    def _set_search_visible(self, visible: bool) -> None:
        """Show or hide the bottom-bar search entry and close any open panel."""
        entry = getattr(self, "_search_entry", None)
        if entry is None:
            return
        if visible:
            entry.pack(side="left", fill="x", expand=True, padx=5)
        else:
            try:
                entry.pack_forget()
            except Exception:
                pass
            if self._search_panel is not None:
                self._search_panel.hide()

    def _set_back_visible(self, visible: bool) -> None:
        """Show or hide the review screen's Back to Settings button (just left of Save)."""
        button = getattr(self, "_back_button", None)
        if button is None:
            return
        try:
            if visible:
                button.pack(side="right", padx=(10, 0), after=self._save_button)
            else:
                button.pack_forget()
        except Exception:
            pass

    def _on_back_to_settings(self) -> None:
        """Leave the review screen for the configuration settings, keeping every change."""
        self.result = SummaryChoice.BACK
        self._shutdown()

    def _set_save_text(self, text: str) -> None:
        if getattr(self, "_save_button", None) is not None:
            try:
                self._save_button.configure(text=text)
            except Exception:
                pass

    def load_config_phase(self, main_menu_keys: Optional[list] = None) -> None:
        """Swap tab view back to configuration tabs (used on validation re-entry)."""
        if main_menu_keys is not None:
            self.main_menu_keys = main_menu_keys
        if getattr(self, "_subtitle_label", None) is not None:
            self._subtitle_label.configure(
                text=getattr(self.malcolm_config, "context_note", None) or "Network Traffic Analysis Tool Suite"
            )
        if getattr(self, "_title_label", None) is not None:
            self._title_label.configure(text=self._header_title())
        self.phase = "config"
        self.result = False
        self._rebuild_tab_view()
        self._create_tabs()
        self._schedule_background_tab_build()
        self._set_search_visible(True)
        self._set_back_visible(False)
        self._set_save_text("Save & Continue")

    def load_install_phase(self, install_context: "InstallContext") -> None:
        """Swap tab view to the installation-options tab rendered via BaseTab."""
        self.install_context = install_context
        self.phase = "install"
        self.result = False
        self._rebuild_tab_view()
        self._set_search_visible(False)
        self._set_back_visible(False)
        self._set_save_text("Continue")
        tab_frame = self.tab_view.add("Installation Options")
        self.tab_labels["__install__"] = "Installation Options"
        install_tab = BaseTab(
            tab_frame,
            install_context,
            menu_item_key=None,
            accent_colors=self.accent_colors,
            hide_invisible=True,
        )
        self.tabs["__install__"] = install_tab
        self._build_install_extras(tab_frame, install_context)

    def _build_install_extras(self, parent, install_context: "InstallContext") -> None:
        """Append the small 'Additional Options' footer under the install tab."""
        extras = customtkinter.CTkFrame(parent, corner_radius=8)
        extras.pack(fill="x", padx=20, pady=(0, 10), side="bottom")

        customtkinter.CTkLabel(
            extras,
            text="Additional Options",
            font=("Helvetica", 12, "bold"),
        ).pack(anchor="w", padx=15, pady=(10, 5))

        config_only_var = customtkinter.BooleanVar(value=install_context.config_only)
        customtkinter.CTkCheckBox(
            extras,
            text="Configuration Only (skip installation, just save configuration)",
            variable=config_only_var,
            command=lambda: setattr(install_context, 'config_only', config_only_var.get()),
        ).pack(anchor="w", padx=15, pady=(5, 10))

    def load_summary_phase(
        self,
        malcolm_config: "MalcolmConfig",
        config_dir: str,
        install_context: "InstallContext",
        is_dry_run: bool = False,
    ) -> None:
        """Swap tab view to the read-only summary tab."""
        from scripts.installer.ui.gui.dialogs.summary_dialog import build_summary_content

        self.malcolm_config = malcolm_config
        self.install_context = install_context
        self.config_dir = config_dir
        self.is_dry_run = is_dry_run
        self.phase = "summary"
        self.result = False
        self._rebuild_tab_view()
        self._set_search_visible(False)
        self._set_back_visible(True)
        if is_dry_run:
            save_text = "Close"
        elif install_context.config_only:
            save_text = "Save Configuration"
        else:
            save_text = "Proceed with Installation"
        self._set_save_text(save_text)
        tab_frame = self.tab_view.add("Review")
        self.tab_labels["__summary__"] = "Review"
        content = customtkinter.CTkFrame(tab_frame, **LAYOUT_FRAME)
        content.pack(fill="both", expand=True, padx=10, pady=10)
        build_summary_content(content, malcolm_config, config_dir, install_context, is_dry_run)
        try:
            self.tab_view.set("Review")
            self.root.update_idletasks()
        except Exception:
            pass

    # ------------------------------------------------------------------ progress phase

    def load_progress_phase(self, title: str, description: str = "") -> None:
        """Show a long-running step (the installation) as it runs: a moving progress bar, the
        latest status, the elapsed time and the step's log. Exit and closing the window are
        disabled until progress_finish(), which turns the main button into Close."""
        self.phase = "progress"
        self.result = False
        self._rebuild_tab_view()
        self._set_search_visible(False)
        self._set_back_visible(False)

        tab_frame = self.tab_view.add(title)
        content = customtkinter.CTkFrame(tab_frame, **LAYOUT_FRAME)
        content.pack(fill="both", expand=True, padx=10, pady=10)

        if description:
            customtkinter.CTkLabel(content, text=description, wraplength=760, justify="left", anchor="w").pack(
                fill="x", pady=(0, 10)
            )
        status_row = customtkinter.CTkFrame(content, **LAYOUT_FRAME)
        status_row.pack(fill="x", pady=(0, 6))
        self._progress_status = customtkinter.CTkLabel(status_row, text="Starting…", anchor="w")
        self._progress_status.pack(side="left", fill="x", expand=True)
        self._progress_elapsed = customtkinter.CTkLabel(status_row, text="", anchor="e", text_color="gray")
        self._progress_elapsed.pack(side="right")

        self._progress_bar = customtkinter.CTkProgressBar(
            content, mode="indeterminate", progress_color=self.accent_colors["primary"]
        )
        self._progress_bar.pack(fill="x", pady=(0, 10))
        self._progress_bar.start()

        self._progress_log = customtkinter.CTkTextbox(content, wrap="word", font=("Courier", 11))
        self._progress_log.pack(fill="both", expand=True)
        self._progress_log.configure(state="disabled")

        self.tab_view.set(title)
        self._set_save_text("Installing…")
        for button in (self._save_button, getattr(self, "_exit_button", None)):
            if button is not None:
                button.configure(state="disabled")
        # closing the window mid-installation would leave it half done
        self.root.protocol("WM_DELETE_WINDOW", lambda: None)

    # log labels whose messages make a good one-line status (warnings and errors stay in the log,
    #   and anything the user must read is also shown as a dialog)
    _STATUS_LABELS = ("info", "START", "SUCCESS", "SKIP")

    def progress_append(self, entries) -> None:
        """Add (label, message) log entries to the progress log, and show the latest progress
        message (an info/START/SUCCESS/SKIP entry, first line only) as the status."""
        if not entries or not widget_alive(getattr(self, "_progress_log", None)):
            return
        self._progress_log.configure(state="normal")
        for label, message in entries:
            self._progress_log.insert("end", f"({label}) {message}\n")
        self._progress_log.see("end")
        self._progress_log.configure(state="disabled")
        status = progress_status_text(entries, self._STATUS_LABELS)
        if status:
            self._progress_status.configure(text=status)

    def progress_elapsed(self, seconds: float) -> None:
        if widget_alive(getattr(self, "_progress_elapsed", None)):
            minutes, secs = divmod(int(seconds), 60)
            self._progress_elapsed.configure(text=f"{minutes}:{secs:02d}")

    def progress_finish(self, success: bool, message: str) -> None:
        """Stop the progress bar, show how it ended, and make the main button Close."""
        if widget_alive(getattr(self, "_progress_bar", None)):
            self._progress_bar.stop()
            self._progress_bar.configure(mode="determinate")
            self._progress_bar.set(1.0 if success else 0.0)
        if widget_alive(getattr(self, "_progress_status", None)):
            if success:
                self._progress_status.configure(text=message)
            else:
                self._progress_status.configure(text=message, text_color=ERROR_TEXT_COLOR)
        self._set_save_text("Close")
        self._save_button.configure(state="normal")
        self.root.protocol("WM_DELETE_WINDOW", self._on_save)

    def _shutdown(self) -> None:
        """Schedule final teardown after CTk animations settle."""
        self.root.after(150, self._finalize_shutdown)

    def _finalize_shutdown(self) -> None:
        """Exit the mainloop; widgets stay alive for subsequent phases."""
        try:
            self.root.quit()
        except Exception:
            pass

    def run(self) -> bool:
        """Run the main window event loop.

        Returns:
            True if user saved and continued, False if user exited
        """
        self.root.mainloop()
        return self.result
