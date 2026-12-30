"""Small Windows dialogs for an installed user's first launch and removal."""
from __future__ import annotations

import ctypes as ct
from ctypes import wintypes as w
from pathlib import Path


class _Button(ct.Structure):
    _pack_ = 1
    _fields_ = [("id", ct.c_int), ("text", w.LPCWSTR)]


# The Windows SDK declares the task-dialog ABI with one-byte packing.
class _TaskDialog(ct.Structure):
    _pack_ = 1
    _fields_ = [
        ("size", w.UINT), ("parent", w.HWND), ("instance", w.HINSTANCE),
        ("flags", ct.c_int), ("common", ct.c_int), ("title", w.LPCWSTR),
        ("icon", ct.c_void_p), ("instruction", w.LPCWSTR), ("content", w.LPCWSTR),
        ("count", w.UINT), ("buttons", ct.POINTER(_Button)), ("default", ct.c_int),
        ("radio_count", w.UINT), ("radios", ct.POINTER(_Button)), ("default_radio", ct.c_int),
        ("verification", w.LPCWSTR), ("expanded", w.LPCWSTR), ("expand", w.LPCWSTR),
        ("collapse", w.LPCWSTR), ("footer_icon", ct.c_void_p), ("footer", w.LPCWSTR),
        ("callback", ct.c_void_p), ("data", ct.c_ssize_t), ("width", w.UINT),
    ]


def choose(title: str, instruction: str, content: str, labels: dict[str, str],
           default: str | None = None) -> str | None:
    """Return only the explicitly pressed command. Escape and the close box cancel."""
    options = {1001 + i: key for i, key in enumerate(labels)}
    buttons = (_Button * len(options))(*(_Button(i, labels[key]) for i, key in options.items()))
    dialog = _TaskDialog()
    dialog.size = ct.sizeof(dialog)
    dialog.title, dialog.instruction, dialog.content = title, instruction, content
    dialog.flags = 0x8 | 0x10  # Allow cancel, show vertically stacked command links.
    dialog.common = 0x8  # TDCBF_CANCEL_BUTTON
    dialog.buttons, dialog.count = buttons, len(options)
    dialog.default = next((i for i, key in options.items() if key == default), 2)
    selected = ct.c_int()
    api = ct.WinDLL("comctl32").TaskDialogIndirect
    api.argtypes = (ct.POINTER(_TaskDialog), ct.POINTER(ct.c_int), ct.POINTER(ct.c_int), ct.POINTER(w.BOOL))
    api.restype = ct.c_long
    if api(ct.byref(dialog), ct.byref(selected), None, None) != 0:
        raise RuntimeError("설치 선택 창을 열 수 없습니다.")
    return options.get(selected.value)


def choose_legacy_folder() -> Path | None:
    """Select the previous extracted ZIP directory, without creating or modifying it."""
    class BrowseInfo(ct.Structure):
        _fields_ = [
            ("owner", w.HWND), ("root", ct.c_void_p), ("display", w.LPWSTR),
            ("title", w.LPCWSTR), ("flags", w.UINT), ("callback", ct.c_void_p),
            ("lparam", w.LPARAM), ("image", ct.c_int),
        ]

    shell, ole = ct.WinDLL("shell32"), ct.WinDLL("ole32")
    shell.SHBrowseForFolderW.argtypes = (ct.POINTER(BrowseInfo),)
    shell.SHBrowseForFolderW.restype = ct.c_void_p
    shell.SHGetPathFromIDListW.argtypes = (ct.c_void_p, w.LPWSTR)
    shell.SHGetPathFromIDListW.restype = w.BOOL
    ole.CoTaskMemFree.argtypes = (ct.c_void_p,)
    ole.CoTaskMemFree.restype = None
    if ole.CoInitializeEx(None, 2) not in (0, 1):
        raise RuntimeError("폴더 선택 창을 열 수 없습니다.")
    item = None
    try:
        info = BrowseInfo()
        info.title = "기존 Netcheck Center의 config와 data가 있는 폴더를 선택하세요."
        info.flags = 0x01 | 0x40 | 0x200  # directories only, modern tree, no new-folder button
        item = shell.SHBrowseForFolderW(ct.byref(info))
        if not item:
            return None
        buf = ct.create_unicode_buffer(260)
        if not shell.SHGetPathFromIDListW(item, buf) or not buf.value:
            raise RuntimeError("선택한 폴더의 전체 경로를 확인할 수 없습니다.")
        return Path(buf.value)
    finally:
        if item:
            ole.CoTaskMemFree(item)
        ole.CoUninitialize()
