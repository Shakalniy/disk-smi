#!/usr/bin/env python3
"""
disk-smi v2.1.0 — быстрый анализатор накопителей, менеджер полного удаления программ,
детектор битых файлов, аудит фрагментации NTFS и умная оптимизация (TRIM/дефрагментация).
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import ctypes
from ctypes import wintypes
from datetime import datetime
import glob
import heapq
import json
import ntpath
import os
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
import zipfile
from typing import Dict, List, Optional, Set, Tuple

import psutil
from rich import box
from rich.console import Console
from rich.markup import escape as r_escape
from rich.panel import Panel
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.table import Table
from rich.text import Text
from rich.tree import Tree

if os.name == "nt":
    import winreg
else:
    winreg = None

__version__ = "2.1.0"

# Настройка UTF-8 в консоли Windows
if os.name == "nt":
    try:
        ctypes.windll.kernel32.SetConsoleOutputCP(65001)
        ctypes.windll.kernel32.SetConsoleCP(65001)
    except Exception:
        pass
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

console = Console()

# Атрибуты файлов Windows (NTFS / OneDrive)
FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
FILE_ATTRIBUTE_RECALL_ON_OPEN = 0x00040000
FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS = 0x00400000
CLOUD_ONLY_MASK = FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN

# Системные файлы подкачки / гибернации в корне диска
SYSTEM_SWAP_FILES: Set[str] = {
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
    "dumpstack.log.tmp",
}

# Категории файлов по расширениям
FILE_CATEGORIES: Dict[str, Set[str]] = {
    "Модели ИИ / ML": {
        ".gguf", ".ggml", ".safetensors", ".basalt", ".exl2", ".exl3",
        ".ckpt", ".pt", ".pth", ".onnx", ".bin", ".weights", ".h5",
        ".tflite", ".mlmodel", ".engine", ".trt", ".plan", ".lora",
    },
    "Образы и VM": {
        ".iso", ".vhd", ".vhdx", ".vmdk", ".vdi", ".qcow2", ".img",
        ".wim", ".esd", ".ova", ".ovf", ".raw", ".dmg",
    },
    "Видео": {
        ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".webm", ".m4v", ".ts", ".mpg", ".mpeg",
    },
    "Игры / Ассеты": {
        ".pak", ".vpk", ".bsa", ".ba2", ".forge", ".rpf", ".uasset", ".umap",
        ".unity3d", ".assets", ".wad", ".gcf", ".ucas", ".utoc", ".binka", ".bk2",
    },
    "Архивы / Пакеты": {
        ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".zst",
        ".cab", ".msi", ".msix", ".appx", ".nupkg", ".whl", ".apk", ".aab", ".deb", ".rpm",
    },
    "Программы / Библиотеки": {
        ".exe", ".dll", ".sys", ".so", ".pyd", ".jar", ".pdb", ".lib",
        ".a", ".obj", ".rlib", ".ocx", ".drv", ".asar", ".node", ".wasm",
    },
    "Код / Разработка": {
        ".py", ".pyc", ".js", ".ts", ".tsx", ".jsx", ".c", ".cpp", ".h", ".hpp",
        ".cs", ".java", ".go", ".rs", ".dart", ".kt", ".swift", ".html", ".css",
        ".json", ".yaml", ".yml", ".toml", ".xml", ".ipch", ".pch", ".pack",
    },
    "Изображения": {
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tiff", ".tif",
        ".psd", ".cr2", ".nef", ".heic", ".svg", ".ico", ".dds", ".tga", ".exr",
    },
    "Аудио": {
        ".mp3", ".flac", ".wav", ".aac", ".ogg", ".m4a", ".wma", ".opus", ".aiff", ".wem", ".bnk",
    },
    "Документы / БД": {
        ".pdf", ".docx", ".doc", ".xlsx", ".xls", ".pptx", ".ppt", ".txt", ".md",
        ".csv", ".parquet", ".arrow", ".sqlite", ".sqlite3", ".db", ".mdf", ".ldf",
    },
    "Логи / Кэши / Временные": {
        ".log", ".etl", ".evtx", ".dmp", ".tmp", ".temp", ".cache", ".bak", ".old", ".chk",
    },
}

EXT_TO_CATEGORY: Dict[str, str] = {}
for _cat, _exts in FILE_CATEGORIES.items():
    for _e in _exts:
        EXT_TO_CATEGORY[_e] = _cat

# Расширения недокачанных / обрывочных файлов
PARTIAL_DOWNLOAD_EXTS: Set[str] = {
    ".part", ".crdownload", ".opdownload", ".download", ".!ut", ".!qb", ".bc!",
    ".partial", ".filepart", ".dlm", ".tmpdownload", ".incomplete",
    ".downloading", ".unfinished", ".unconfirmed",
}

# Расширения для глубокой проверки заголовков / усечения
INTEGRITY_CHECK_EXTS: Set[str] = {
    ".safetensors", ".gguf", ".zip", ".7z", ".rar",
}

# Расширения, которые не бывают полностью заполнены нулями (признак прерванной предаллокации)
NON_ZERO_MEDIA_EXTS: Set[str] = {
    ".gguf", ".safetensors", ".basalt", ".mp4", ".mkv", ".avi", ".mov",
    ".zip", ".rar", ".7z", ".iso", ".exe", ".msi", ".pak",
}

MULTIPART_RAR_RE = re.compile(r"^(?P<base>.+?)\.part(?P<num>\d+)\.rar$", re.IGNORECASE)
MULTIPART_NUM_RE = re.compile(r"^(?P<base>.+?)\.(?P<num>\d{3})$", re.IGNORECASE)

# Защищенные корневые папки, которые ЗАПРЕЩЕНО удалять как папку приложения
FORBIDDEN_DELETE_NAMES: Set[str] = {
    "windows", "system32", "syswow64", "program files", "program files (x86)",
    "programdata", "users", "appdata", "local", "locallow", "roaming",
    "common files", "microsoft", "desktop", "documents", "downloads",
    "pictures", "videos", "music", "temp", "tmp", "perflogs", "recovery",
    "$recycle.bin", "system volume information", "boot", "efi",
    "custom_scripts", "windowsapps", "packages",
}

# Обобщенные слова-исключения при поиске связанных папок программ
GENERIC_APP_TOKENS: Set[str] = {
    "microsoft", "windows", "system", "common", "shared", "runtime", "redistributable",
    "update", "updater", "installer", "setup", "driver", "drivers", "tools", "tool",
    "utility", "utilities", "application", "applications", "program", "programs",
    "software", "client", "server", "service", "services", "helper", "launcher",
    "edition", "version", "desktop", "studio", "express", "community", "professional",
    "enterprise", "standard", "home", "personal", "free", "pro", "plus", "lite",
    "windowsapps", "packages", "temp", "cache", "data", "files", "local", "roaming",
    "google", "adobe", "intel", "nvidia", "amd", "apple", "oracle", "python",
    "visual", "office", "sdk", "framework", "core", "net", "x64", "x86", "win64",
    "win32", "bit", "64-bit", "32-bit", "inc", "corp", "llc", "ltd", "gmbh",
}


# ============================================================================
# Форматирование и утилиты
# ============================================================================

def fmt_size(num_bytes: float) -> str:
    if num_bytes < 0:
        num_bytes = 0
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if abs(num_bytes) < 1024.0 or unit == "PB":
            if unit in ("B", "KB"):
                return f"{num_bytes:,.0f} {unit}"
            return f"{num_bytes:,.2f} {unit}"
        num_bytes /= 1024.0
    return f"{num_bytes:.2f} PB"


def fmt_date(ts: float) -> str:
    if not ts or ts <= 0:
        return "-"
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d")
    except (OSError, ValueError, OverflowError):
        return "-"


def usage_bar(used: float, total: float, width: int = 16) -> str:
    if total <= 0:
        return ""
    pct = min(max(used / total, 0.0), 1.0)
    filled = int(pct * width)
    color = "green" if pct < 0.7 else ("yellow" if pct < 0.88 else "red")
    return f"[{color}]{'█' * filled}{'░' * (width - filled)}[/{color}] {pct * 100:5.1f}%"


def is_admin() -> bool:
    if os.name != "nt":
        return os.geteuid() == 0
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def get_volume_label(drive_root: str) -> str:
    if os.name != "nt":
        return ""
    try:
        buf = ctypes.create_unicode_buffer(261)
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p(drive_root),
            buf,
            len(buf),
            None,
            None,
            None,
            None,
            0,
        )
        return buf.value if ok else ""
    except Exception:
        return ""


def is_safe_to_delete_dir(path: str) -> bool:
    """Строгая проверка: запрещает удалять корни дисков, системные и пользовательские корневые папки."""
    if not path:
        return False
    # Нормализуем по правилам Windows-путей (корректно обрабатывает и '/' и '\')
    norm = ntpath.normpath(path)
    _, tail = ntpath.splitdrive(norm)
    parts = [p for p in re.split(r"[\\/]+", tail) if p]
    if len(parts) < 2:
        return False
    last = parts[-1].lower()
    if last in FORBIDDEN_DELETE_NAMES:
        return False
    # Запрещаем все внутри C:\Windows (или %WINDIR%)
    if parts[0].lower() == "windows":
        return False
    windir = os.environ.get("WINDIR", "")
    if windir:
        w_norm = ntpath.normcase(ntpath.normpath(windir))
        p_norm = ntpath.normcase(norm)
        if p_norm == w_norm or p_norm.startswith(w_norm + "\\"):
            return False
    # Запрещаем прямое удаление C:\Users\<user> или C:\Users\<user>\AppData\<Local|Roaming|LocalLow>
    if len(parts) == 2 and parts[0].lower() == "users":
        return False
    if len(parts) <= 4 and parts[0].lower() == "users" and parts[2].lower() == "appdata":
        if len(parts) == 3 or parts[3].lower() in ("local", "roaming", "locallow"):
            return False
    return True


def _is_reparse_or_link(entry: os.DirEntry) -> bool:
    try:
        if entry.is_symlink():
            return True
        if os.name == "nt":
            st = entry.stat(follow_symlinks=False)
            attrs = getattr(st, "st_file_attributes", 0)
            if attrs & FILE_ATTRIBUTE_REPARSE_POINT:
                return True
    except OSError:
        return True
    return False


def _file_local_stat(entry: os.DirEntry) -> Tuple[int, int, float]:
    """Возвращает (local_bytes, cloud_bytes, mtime)."""
    try:
        st = entry.stat(follow_symlinks=False)
        size = st.st_size
        mtime = st.st_mtime
        if os.name == "nt":
            attrs = getattr(st, "st_file_attributes", 0)
            if attrs & CLOUD_ONLY_MASK:
                return 0, size, mtime
        return size, 0, mtime
    except OSError:
        return 0, 0, 0.0


def _stat_locked_file_via_scandir(path: str) -> Optional[int]:
    parent = os.path.dirname(path)
    target = os.path.basename(path).lower()
    if not parent or not target:
        return None
    try:
        with os.scandir(parent) as it:
            for entry in it:
                if entry.name.lower() == target:
                    st = entry.stat(follow_symlinks=False)
                    return st.st_size
    except OSError:
        pass
    return None


def classify_file(name: str, ext_lower: str) -> str:
    if name.lower() in SYSTEM_SWAP_FILES:
        return "Системные (pagefile/hiberfil)"
    return EXT_TO_CATEGORY.get(ext_lower, "Прочее")


def dir_size_quick(path: str, min_age_hours: float = 0.0) -> Tuple[int, int]:
    """Быстро подсчитывает (bytes, file_count) в папке или файле."""
    if not path:
        return 0, 0
    cutoff = (time.time() - min_age_hours * 3600.0) if min_age_hours > 0 else 0.0

    if not os.path.isdir(path):
        try:
            st = os.stat(path)
            if cutoff and st.st_mtime > cutoff:
                return 0, 0
            return st.st_size, 1
        except OSError:
            sz = _stat_locked_file_via_scandir(path)
            if sz is not None and sz > 0:
                return sz, 1
            return 0, 0

    total = 0
    count = 0
    stack = [path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if not _is_reparse_or_link(entry):
                                stack.append(entry.path)
                        else:
                            st = entry.stat(follow_symlinks=False)
                            if os.name == "nt" and (getattr(st, "st_file_attributes", 0) & CLOUD_ONLY_MASK):
                                continue
                            if cutoff and st.st_mtime > cutoff:
                                continue
                            total += st.st_size
                            count += 1
                    except OSError:
                        pass
        except OSError:
            pass
    return total, count



# ============================================================================
# Win32 Storage & Fragmentation API (тип накопителя + FSCTL_GET_RETRIEVAL_POINTERS)
# ============================================================================

GENERIC_READ = 0x80000000
FILE_READ_ATTRIBUTES = 0x00000080
FILE_SHARE_ALL = 0x00000001 | 0x00000002 | 0x00000004
OPEN_EXISTING = 3
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000

IOCTL_STORAGE_QUERY_PROPERTY = 0x002D1400
FSCTL_GET_RETRIEVAL_POINTERS = 0x00090073

ERROR_HANDLE_EOF = 38
ERROR_MORE_DATA = 234

DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3
DRIVE_REMOTE = 4
DRIVE_CDROM = 5
DRIVE_RAMDISK = 6

BUS_TYPE_USB = 7
BUS_TYPE_SATA = 11
BUS_TYPE_SD = 12
BUS_TYPE_MMC = 13
BUS_TYPE_VIRTUAL = 14
BUS_TYPE_FILE_VIRTUAL = 15
BUS_TYPE_NVME = 17

INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value


def _init_kernel32():
    if os.name != "nt":
        return None
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)

    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    k32.CreateFileW.restype = wintypes.HANDLE

    k32.DeviceIoControl.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    k32.DeviceIoControl.restype = wintypes.BOOL

    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    k32.GetDriveTypeW.argtypes = [wintypes.LPCWSTR]
    k32.GetDriveTypeW.restype = wintypes.UINT

    k32.GetOEMCP.argtypes = []
    k32.GetOEMCP.restype = wintypes.UINT
    return k32


_K32 = _init_kernel32()


def _detect_drive_media_win32(mount: str) -> Tuple[str, str]:
    """
    Определяет (media_kind, display_label) через Win32 API без запуска PowerShell.
    media_kind: 'ssd' | 'hdd' | 'usb' | 'network' | 'unknown'
    """
    if not _K32:
        return "unknown", "Неизвестно"

    root = mount if mount.endswith("\\") else mount + "\\"
    dtype = _K32.GetDriveTypeW(root)
    if dtype == DRIVE_REMOVABLE:
        return "usb", "USB / Flash"
    if dtype == DRIVE_REMOTE:
        return "network", "Сетевой"
    if dtype == DRIVE_RAMDISK:
        return "ssd", "RAM-диск"

    drive_letter = mount.rstrip("\\")
    if len(drive_letter) != 2 or drive_letter[1] != ":":
        return "unknown", "Неизвестно"

    dev_path = f"\\\\.\\{drive_letter}"
    handle = _K32.CreateFileW(
        dev_path,
        0,  # Метаданные устройства доступны даже без прав чтения секторов
        FILE_SHARE_ALL,
        None,
        OPEN_EXISTING,
        0,
        None,
    )
    if handle is None or handle == INVALID_HANDLE_VALUE:
        return "unknown", "Неизвестно"

    bus_type = 0
    seek_penalty: Optional[bool] = None
    try:
        # 1. StorageDeviceProperty (BusType: NVMe / USB / SATA / ...)
        q_dev = struct.pack("<III", 0, 0, 0)
        out_dev = ctypes.create_string_buffer(1024)
        ret_bytes = wintypes.DWORD(0)
        if _K32.DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            q_dev,
            len(q_dev),
            out_dev,
            len(out_dev),
            ctypes.byref(ret_bytes),
            None,
        ) and ret_bytes.value >= 32:
            bus_type = struct.unpack_from("<I", out_dev.raw, 28)[0]

        # 2. StorageDeviceSeekPenaltyProperty (IncursSeekPenalty: False=SSD, True=HDD)
        q_sp = struct.pack("<III", 7, 0, 0)
        out_sp = ctypes.create_string_buffer(32)
        ret_sp = wintypes.DWORD(0)
        if _K32.DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            q_sp,
            len(q_sp),
            out_sp,
            len(out_sp),
            ctypes.byref(ret_sp),
            None,
        ) and ret_sp.value >= 9:
            seek_penalty = bool(out_sp.raw[8])
    finally:
        _K32.CloseHandle(handle)

    if bus_type == BUS_TYPE_NVME:
        return "ssd", "NVMe SSD"
    if bus_type in (BUS_TYPE_USB, BUS_TYPE_SD, BUS_TYPE_MMC):
        return "usb", "USB / Flash"
    if seek_penalty is False:
        return "ssd", "SATA SSD" if bus_type == BUS_TYPE_SATA else "SSD"
    if seek_penalty is True:
        return "hdd", "HDD"
    if bus_type in (BUS_TYPE_VIRTUAL, BUS_TYPE_FILE_VIRTUAL):
        return "ssd", "Виртуальный"
    return "unknown", "Неизвестно"


def _detect_drive_media_ps_fallback(letters: List[str]) -> Dict[str, Tuple[str, str]]:
    """Резервный пакетный запрос через PowerShell Storage CIM (если Win32 IOCTL не определил)."""
    result: Dict[str, Tuple[str, str]] = {}
    if os.name != "nt" or not letters:
        return result
    ps_cmd = (
        "$out = @();"
        "Get-Partition | Where-Object { $_.DriveLetter } | ForEach-Object {"
        "  $dl = [string]$_.DriveLetter;"
        "  $d = Get-Disk -Number $_.DiskNumber -ErrorAction SilentlyContinue;"
        "  $pd = Get-PhysicalDisk -ErrorAction SilentlyContinue | Where-Object { $_.DeviceId -eq [string]$_.DiskNumber } | Select-Object -First 1;"
        "  if (-not $pd -and $d) { $pd = Get-PhysicalDisk -ErrorAction SilentlyContinue | Where-Object { [string]$_.DeviceId -eq [string]$d.Number } | Select-Object -First 1 };"
        "  $mt = if ($pd) { [string]$pd.MediaType } else { '' };"
        "  $bt = if ($d) { [string]$d.BusType } elseif ($pd) { [string]$pd.BusType } else { '' };"
        "  $out += [PSCustomObject]@{ Letter=$dl; MediaType=$mt; BusType=$bt };"
        "};"
        "$out | ConvertTo-Json -Compress"
    )
    try:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=6,
            creationflags=creationflags,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return result
        data = json.loads(proc.stdout.strip())
        if isinstance(data, dict):
            data = [data]
        for row in data:
            dl = str(row.get("Letter", "")).upper()
            if dl not in letters:
                continue
            mt = str(row.get("MediaType", "")).upper()
            bt = str(row.get("BusType", "")).upper()
            if bt == "NVME":
                result[dl] = ("ssd", "NVMe SSD")
            elif bt in ("USB", "SD", "MMC"):
                result[dl] = ("usb", "USB / Flash")
            elif mt == "SSD":
                result[dl] = ("ssd", f"{bt} SSD" if bt and bt != "UNKNOWN" else "SSD")
            elif mt == "HDD":
                result[dl] = ("hdd", "HDD")
    except Exception:
        pass
    return result


def _parse_retrieval_pointers(
    raw_buf: bytes,
    bytes_returned: int,
    prev_vcn: int,
    prev_end_lcn: Optional[int],
) -> Tuple[int, int, Optional[int], int]:
    """
    Парсит буфер RETRIEVAL_POINTERS_BUFFER.
    Возвращает (new_fragments_count, next_starting_vcn, updated_prev_end_lcn, extents_in_chunk).
    """
    if bytes_returned < 16:
        return 0, prev_vcn, prev_end_lcn, 0
    extent_count = struct.unpack_from("<I", raw_buf, 0)[0]
    starting_vcn = struct.unpack_from("<q", raw_buf, 8)[0]
    max_possible = (bytes_returned - 16) // 16
    count = min(extent_count, max_possible)
    if count <= 0:
        return 0, starting_vcn, prev_end_lcn, 0

    frags = 0
    cur_vcn = starting_vcn
    end_lcn = prev_end_lcn
    offset = 16

    for _ in range(count):
        next_vcn, lcn = struct.unpack_from("<qq", raw_buf, offset)
        offset += 16
        run_len = max(0, next_vcn - cur_vcn)
        if lcn != -1 and run_len > 0:
            if end_lcn is None or lcn != end_lcn:
                frags += 1
            end_lcn = lcn + run_len
        else:
            # Разреженная дыра (sparse/unallocated) не считается фрагментом диска
            end_lcn = None
        cur_vcn = next_vcn

    return frags, cur_vcn, end_lcn, count


def get_file_fragment_count(path: str) -> Optional[int]:
    """
    Возвращает количество физических фрагментов (extents) файла в NTFS через FSCTL_GET_RETRIEVAL_POINTERS.
    Только чтение, ничего не записывает на диск. Возвращает None при ошибке доступа/неподдерживаемой ФС.
    """
    if not _K32:
        return None

    handle = _K32.CreateFileW(
        path,
        FILE_READ_ATTRIBUTES,
        FILE_SHARE_ALL,
        None,
        OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS,
        None,
    )
    if handle is None or handle == INVALID_HANDLE_VALUE:
        handle = _K32.CreateFileW(
            path,
            GENERIC_READ,
            FILE_SHARE_ALL,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    if handle is None or handle == INVALID_HANDLE_VALUE:
        return None

    total_frags = 0
    starting_vcn = 0
    prev_end_lcn: Optional[int] = None
    out_buf = ctypes.create_string_buffer(65536)  # 64 KB (~4095 экстентов за один системный вызов)
    bytes_ret = wintypes.DWORD(0)

    try:
        for _ in range(500):
            in_buf = struct.pack("<q", starting_vcn)
            ok = _K32.DeviceIoControl(
                handle,
                FSCTL_GET_RETRIEVAL_POINTERS,
                in_buf,
                len(in_buf),
                out_buf,
                len(out_buf),
                ctypes.byref(bytes_ret),
                None,
            )
            err = 0 if ok else ctypes.get_last_error()

            if ok or err == ERROR_MORE_DATA:
                chunk_frags, next_vcn, prev_end_lcn, cnt = _parse_retrieval_pointers(
                    out_buf.raw, bytes_ret.value, starting_vcn, prev_end_lcn
                )
                total_frags += chunk_frags
                if ok or cnt == 0 or next_vcn <= starting_vcn:
                    break
                starting_vcn = next_vcn
            elif err == ERROR_HANDLE_EOF:
                # Файл целиком поместился в MFT (резидентный) или пустой
                return max(1, total_frags)
            else:
                return None
    finally:
        _K32.CloseHandle(handle)

    return max(1, total_frags) if total_frags > 0 else 1


def _decode_win_console_bytes(raw: bytes) -> str:
    """Корректно декодирует вывод Windows-утилит (defrag.exe) с учетом OEM CP866 / UTF-8."""
    if not raw:
        return ""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass
    if _K32:
        try:
            oem_cp = _K32.GetOEMCP()
            if oem_cp:
                return raw.decode(f"cp{oem_cp}", errors="replace")
        except Exception:
            pass
    for enc in ("cp866", "cp1251", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


# ============================================================================
# Аудит фрагментации крупных файлов (--frag) и умная оптимизация (--optimize)
# ============================================================================

def _frag_severity(frags: int, media_kind: str) -> Tuple[str, str]:
    """Возвращает (label, style) с учетом типа накопителя (SSD vs HDD)."""
    if media_kind == "hdd":
        if frags >= 100:
            return "Сильно фрагм.", "bold red"
        if frags >= 10:
            return "Умеренно", "yellow"
        return "OK", "green"
    # Для SSD/NVMe фрагментация до ~500 кусков практически не влияет на скорость
    if frags >= 1000:
        return "Экстремально", "bold red"
    if frags >= 200:
        return "Повышена", "yellow"
    return "OK (SSD)", "green"


def run_fragmentation_audit(
    target_paths: List[str],
    drives_by_letter: Dict[str, dict],
    min_size_mb: float = 100.0,
    top_n: int = 25,
    workers: int = 12,
) -> None:
    if os.name != "nt":
        console.print("[red]Аудит фрагментации NTFS поддерживается только на Windows.[/red]")
        return

    min_bytes = int(max(min_size_mb, 1.0) * 1024 * 1024)
    large_files: List[Tuple[int, str, str]] = []  # (size, path, media_kind)
    t0 = time.perf_counter()

    with Progress(
        SpinnerColumn(),
        TextColumn("{task.description}"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        tid = progress.add_task("Поиск крупных файлов для проверки фрагментации...", total=None)

        for root in target_paths:
            letter = ntpath.splitdrive(os.path.abspath(root))[0].upper()
            drv_info = drives_by_letter.get(letter, {})
            media_kind = drv_info.get("media_kind", "ssd")
            fstype = str(drv_info.get("fstype", "")).upper()
            if fstype and fstype not in ("NTFS", "REFS"):
                console.print(
                    f"[yellow]Пропуск {r_escape(root)} ({fstype}): аудит экстентов поддерживается только для NTFS.[/yellow]"
                )
                continue

            progress.update(tid, description=f"Поиск файлов >= {min_size_mb:g} MB в {r_escape(root)} ...")
            stack = [os.path.abspath(root)]
            while stack:
                cur = stack.pop()
                try:
                    with os.scandir(cur) as it:
                        for entry in it:
                            try:
                                if entry.is_dir(follow_symlinks=False):
                                    if not _is_reparse_or_link(entry):
                                        stack.append(entry.path)
                                else:
                                    sz, _, _ = _file_local_stat(entry)
                                    if sz >= min_bytes:
                                        large_files.append((sz, entry.path, media_kind))
                            except OSError:
                                pass
                except OSError:
                    pass

        if not large_files:
            console.print(f"[green]Файлов размером >= {min_size_mb:g} MB не найдено.[/green]")
            return

        # Проверяем до 1500 самых крупных файлов в пуле потоков
        large_files.sort(key=lambda x: x[0], reverse=True)
        candidates = large_files[:1500]
        progress.update(tid, description=f"Чтение таблицы фрагментов NTFS ({len(candidates):,} крупных файлов)...")

        checked: List[dict] = []
        denied = 0

        def inspect_one(item: Tuple[int, str, str]):
            sz, fpath, mkind = item
            frags = get_file_fragment_count(fpath)
            return sz, fpath, mkind, frags

        with ThreadPoolExecutor(max_workers=max(2, min(workers, 16))) as pool:
            for sz, fpath, mkind, frags in pool.map(inspect_one, candidates):
                if frags is None:
                    denied += 1
                else:
                    checked.append({
                        "size": sz,
                        "path": fpath,
                        "media_kind": mkind,
                        "frags": frags,
                        "avg_chunk": sz / max(frags, 1),
                    })

    elapsed = time.perf_counter() - t0
    if not checked:
        console.print("[yellow]Не удалось прочитать фрагментацию файлов (возможно, требуются права Администратора).[/yellow]")
        return

    checked.sort(key=lambda x: (x["frags"], x["size"]), reverse=True)
    shown = checked[:top_n]
    heavy_ssd = sum(1 for x in checked if x["media_kind"] != "hdd" and x["frags"] >= 1000)
    heavy_hdd = sum(1 for x in checked if x["media_kind"] == "hdd" and x["frags"] >= 100)
    single_piece = sum(1 for x in checked if x["frags"] == 1)

    t = Table(
        title=(
            f"Аудит фрагментации крупных файлов (>= {min_size_mb:g} MB)  |  "
            f"Проверено: {len(checked):,} за {elapsed:.1f} с  |  Непрерывных (1 кусок): {single_piece:,}"
        ),
        box=box.ROUNDED,
        expand=False,
        header_style="bold cyan",
    )
    t.add_column("Фрагм.", justify="right", style="bold yellow", no_wrap=True)
    t.add_column("Размер", justify="right", style="cyan", no_wrap=True)
    t.add_column("Сред. кусок", justify="right", style="dim", no_wrap=True)
    t.add_column("Статус", justify="center", no_wrap=True)
    t.add_column("Файл", style="white")

    for row in shown:
        st_lbl, st_style = _frag_severity(row["frags"], row["media_kind"])
        t.add_row(
            f"{row['frags']:,}",
            fmt_size(row["size"]),
            fmt_size(row["avg_chunk"]),
            f"[{st_style}]{st_lbl}[/{st_style}]",
            Text(row["path"]),
        )
    console.print(t)

    if heavy_hdd > 0:
        verdict = (
            f"[bold yellow]На HDD обнаружено сильно фрагментированных файлов: {heavy_hdd}.[/bold yellow] "
            f"Рекомендуется запустить [bold]disk-smi --optimize[/bold] для дефрагментации."
        )
    elif heavy_ssd > 0:
        verdict = (
            f"[yellow]На SSD найдено файлов с >1 000 фрагментов: {heavy_ssd}.[/yellow] "
            f"Полная дефрагментация SSD не нужна (износ ресурса), но стоит выполнить TRIM: [bold]disk-smi --optimize[/bold]."
        )
    else:
        verdict = (
            "[bold green]Критической фрагментации не обнаружено.[/bold green] "
            "Для SSD достаточно периодически выполнять TRIM ([bold]disk-smi --optimize[/bold])."
        )
    if denied > 0:
        verdict += f"\n[dim]Не удалось открыть (заняты системой, напр. pagefile/hiberfil): {denied}.[/dim]"
    console.print(Panel(verdict, title="Вывод по фрагментации", border_style="cyan", expand=False))


def plan_drive_optimization(drive: dict) -> dict:
    """Определяет оптимальное безопасное действие для конкретного накопителя."""
    mount = drive["mount"]
    drive_arg = mount.rstrip("\\")
    fs = str(drive.get("fstype", "")).upper()
    kind = drive.get("media_kind", "unknown")

    if kind == "network":
        return {"drive": drive, "arg": drive_arg, "action": "skip", "label": "Пропуск", "cmd": None, "reason": "Сетевой диск"}
    if kind == "usb" or fs in ("FAT", "FAT32", "EXFAT"):
        return {
            "drive": drive,
            "arg": drive_arg,
            "action": "skip",
            "label": "Пропуск (безопасно)",
            "cmd": None,
            "reason": f"{drive.get('media_label', 'USB')} / {fs} — TRIM и дефрагментация не требуются",
        }
    if fs != "NTFS":
        return {"drive": drive, "arg": drive_arg, "action": "skip", "label": "Пропуск", "cmd": None, "reason": f"Неподдерживаемая ФС ({fs})"}

    if kind == "hdd":
        return {
            "drive": drive,
            "arg": drive_arg,
            "action": "defrag",
            "label": "Дефрагментация (HDD)",
            "cmd": ["defrag.exe", drive_arg, "/D", "/U", "/V"],
            "reason": "Склеит фрагментированные файлы для ускорения чтения на HDD",
        }

    # SSD / NVMe (или неопределенный фиксированный NTFS-диск — безопасно делаем только TRIM!)
    reason = "Быстрый TRIM без износа ресурса (восстанавливает скорость записи и SLC-кэш)"
    if kind == "unknown":
        reason = "Тип диска не определен точно — безопасно выполняется только TRIM"
    return {
        "drive": drive,
        "arg": drive_arg,
        "action": "trim",
        "label": "TRIM (ReTrim)",
        "cmd": ["defrag.exe", drive_arg, "/L", "/U", "/V"],
        "reason": reason,
    }


def run_smart_optimize(
    drives: List[dict],
    target_path: Optional[str],
    dry_run: bool,
    auto_yes: bool,
) -> None:
    if os.name != "nt":
        console.print("[red]Оптимизация накопителей поддерживается только на Windows.[/red]")
        return

    selected_drives = drives
    if target_path:
        wanted = ntpath.splitdrive(os.path.abspath(target_path))[0].upper()
        selected_drives = [d for d in drives if d["mount"].rstrip("\\").upper() == wanted]
        if not selected_drives:
            console.print(f"[red]Накопитель не найден: {r_escape(target_path)}[/red]")
            return

    plans = [plan_drive_optimization(d) for d in selected_drives]

    t = Table(
        title="План умной оптимизации накопителей (SSD → TRIM, HDD → Дефрагментация, USB/FAT → Пропуск)",
        box=box.ROUNDED,
        expand=False,
        header_style="bold cyan",
    )
    t.add_column("Диск", style="bold white", no_wrap=True)
    t.add_column("Тип", style="magenta", no_wrap=True)
    t.add_column("ФС", justify="center", no_wrap=True)
    t.add_column("Действие", style="bold", no_wrap=True)
    t.add_column("Пояснение", style="dim")

    for p in plans:
        d = p["drive"]
        act_style = "green" if p["action"] == "trim" else ("yellow" if p["action"] == "defrag" else "dim")
        t.add_row(
            Text(d["mount"]),
            Text(d.get("media_label", "Неизвестно")),
            Text(d["fstype"]),
            f"[{act_style}]{p['label']}[/{act_style}]",
            Text(p["reason"]),
        )
    console.print(t)

    actionable = [p for p in plans if p["action"] in ("trim", "defrag")]
    if not actionable:
        console.print("[green]Нет дисков, требующих оптимизации.[/green]")
        return

    if not is_admin():
        console.print(
            Panel(
                "Для запуска системной оптимизации (TRIM / дефрагментация) требуются права Администратора.\n"
                "Откройте терминал от имени Администратора и повторите команду.",
                title="Требуются права Администратора",
                border_style="red",
                expand=False,
            )
        )
        return

    if dry_run:
        console.print("[cyan]Режим --dry-run: выполняется только анализ состояния томов (без записи на диск)...[/cyan]")
        for p in actionable:
            d = p["drive"]
            with console.status(f"Анализ {p['arg']} (defrag /A)..."):
                proc = subprocess.run(["defrag.exe", p["arg"], "/A", "/V"], capture_output=True)
            out_text = _decode_win_console_bytes(proc.stdout or proc.stderr).strip()
            # Оставляем компактные непустые строки отчета
            lines = [ln.rstrip() for ln in out_text.splitlines() if ln.strip()]
            body = "\n".join(lines[-14:]) if lines else "Нет вывода от defrag.exe"
            console.print(Panel(Text(body), title=f"Анализ {d['mount']} ({d.get('media_label', '')})", border_style="cyan", expand=False))
        return

    if not auto_yes:
        summary_str = ", ".join(f"{p['arg']} ({p['label']})" for p in actionable)
        ans = console.input(f"[bold yellow]Выполнить оптимизацию: {summary_str}? [y/N]: [/bold yellow]").strip().lower()
        if ans not in ("y", "yes", "д", "да"):
            console.print("[dim]Оптимизация отменена.[/dim]")
            return

    for p in actionable:
        d = p["drive"]
        t0 = time.perf_counter()
        with console.status(f"Выполняется {p['label']} для {d['mount']} ..."):
            proc = subprocess.run(p["cmd"], capture_output=True)
        elapsed = time.perf_counter() - t0
        out_text = _decode_win_console_bytes(proc.stdout or proc.stderr).strip()
        lines = [ln.rstrip() for ln in out_text.splitlines() if ln.strip()]
        # Фильтруем повторяющиеся строки прогресса (0%... 10%...)
        clean_lines = [ln for ln in lines if not re.match(r"^.*\d+%.*$", ln) or len(ln) > 35]
        body = "\n".join(clean_lines[-12:] if clean_lines else lines[-8:])
        ok_style = "green" if proc.returncode == 0 else "red"
        status_word = "Готово" if proc.returncode == 0 else f"Код возврата {proc.returncode}"
        console.print(
            Panel(
                Text(body or status_word),
                title=f"[{ok_style}]{status_word}[/{ok_style}]  {d['mount']} — {p['label']} ({elapsed:.1f} с)",
                border_style=ok_style,
                expand=False,
            )
        )


# ============================================================================
# Сводка по накопителям
# ============================================================================

def get_drives_info() -> List[dict]:
    drives: List[dict] = []
    seen: Set[str] = set()
    unknown_letters: List[str] = []

    for part in psutil.disk_partitions(all=False):
        mount = part.mountpoint
        norm = os.path.normcase(mount)
        if norm in seen:
            continue
        if os.name == "nt" and "cdrom" in part.opts.lower():
            continue
        try:
            usage = psutil.disk_usage(mount)
        except (PermissionError, OSError):
            continue
        seen.add(norm)
        mkind, mlabel = _detect_drive_media_win32(mount)
        if mkind == "unknown" and os.name == "nt":
            dl = mount.rstrip("\\").rstrip(":").upper()
            if len(dl) == 1 and dl.isalpha():
                unknown_letters.append(dl)
        drives.append({
            "device": part.device,
            "mount": mount,
            "label": get_volume_label(mount) or "Локальный диск",
            "fstype": part.fstype or "-",
            "media_kind": mkind,
            "media_label": mlabel,
            "total": usage.total,
            "used": usage.used,
            "free": usage.free,
            "percent": usage.percent,
        })

    if unknown_letters:
        fb = _detect_drive_media_ps_fallback(unknown_letters)
        for d in drives:
            dl = d["mount"].rstrip("\\").rstrip(":").upper()
            if d["media_kind"] == "unknown" and dl in fb:
                d["media_kind"], d["media_label"] = fb[dl]

    return drives


def render_drives_table(drives: List[dict]) -> Table:
    admin_tag = "[green]ADMIN[/green]" if is_admin() else "[yellow]USER[/yellow]"
    table = Table(
        title=f"disk-smi v{__version__}  |  Накопители ({len(drives)})  |  Права: {admin_tag}",
        box=box.ROUNDED,
        expand=False,
        header_style="bold cyan",
    )
    table.add_column("Диск", style="bold white", no_wrap=True)
    table.add_column("Тип", style="magenta", no_wrap=True)
    table.add_column("Метка", style="white", no_wrap=True)
    table.add_column("ФС", justify="center", no_wrap=True)
    table.add_column("Всего", justify="right", no_wrap=True)
    table.add_column("Занято", justify="right", style="yellow", no_wrap=True)
    table.add_column("Свободно", justify="right", style="bold green", no_wrap=True)
    table.add_column("Заполнение", justify="left", no_wrap=True)

    for d in drives:
        table.add_row(
            Text(d["mount"]),
            Text(d.get("media_label", "-")),
            Text(d["label"]),
            Text(d["fstype"]),
            fmt_size(d["total"]),
            fmt_size(d["used"]),
            fmt_size(d["free"]),
            usage_bar(d["used"], d["total"]),
        )
    return table


# ============================================================================
# Проверка целостности и поиск битых / недокачанных файлов
# ============================================================================

def _check_all_zero_sample(path: str, size: int) -> bool:
    """Проверяет, заполнен ли крупный файл нулями (признак прерванной предаллокации)."""
    if size < 10 * 1024 * 1024:
        return False
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
            if any(head):
                return False
            f.seek(size // 2)
            mid = f.read(4096)
            if any(mid):
                return False
            f.seek(max(0, size - 4096))
            tail = f.read(4096)
            return not any(tail)
    except OSError:
        return False


def check_file_integrity(path: str, size: int, ext_lower: str) -> Optional[str]:
    """
    Быстрая проверка заголовка/структуры (читает только первые/последние килобайты).
    Возвращает описание проблемы или None, если файл выглядит целым.
    """
    if size <= 0:
        return None

    # 1. Safetensors: 8-байтная длина JSON-заголовка + проверка data_offsets
    if ext_lower == ".safetensors":
        try:
            with open(path, "rb") as f:
                raw_len = f.read(8)
                if len(raw_len) < 8:
                    return "Битый .safetensors (файл короче заголовка)"
                hdr_len = struct.unpack("<Q", raw_len)[0]
                if hdr_len == 0 or hdr_len > 100 * 1024 * 1024 or (8 + hdr_len) > size:
                    return "Битый/обрезанный .safetensors (некорректная длина заголовка)"
                hdr_bytes = f.read(hdr_len)
                meta = json.loads(hdr_bytes.decode("utf-8"))
                max_end = 0
                for k, v in meta.items():
                    if k == "__metadata__" or not isinstance(v, dict):
                        continue
                    offs = v.get("data_offsets")
                    if isinstance(offs, list) and len(offs) == 2 and offs[1] > max_end:
                        max_end = offs[1]
                expected_size = 8 + hdr_len + max_end
                if size < expected_size:
                    pct = size / max(expected_size, 1) * 100.0
                    return f"Недокачанный .safetensors ({pct:.1f}% от {fmt_size(expected_size)})"
        except (OSError, ValueError, KeyError, UnicodeDecodeError):
            return "Поврежденный заголовок .safetensors"
        return None

    # 2. GGUF: сигнатура GGUF + версия (1-3) + проверка на нулевое заполнение
    if ext_lower == ".gguf":
        try:
            with open(path, "rb") as f:
                hdr = f.read(8)
                if len(hdr) < 8 or hdr[:4] != b"GGUF":
                    if _check_all_zero_sample(path, size):
                        return "Пустой/недокачанный .gguf (заполнен нулями)"
                    return "Битый заголовок .gguf (нет сигнатуры GGUF)"
                ver = struct.unpack("<I", hdr[4:8])[0]
                if ver not in (1, 2, 3):
                    return f"Поврежденный .gguf (неизвестная версия {ver})"
        except OSError:
            return None
        return None

    # 3. 7z: заголовок 32 байта хранит точное смещение и размер конечного заголовка
    if ext_lower == ".7z":
        try:
            with open(path, "rb") as f:
                hdr = f.read(32)
                if len(hdr) < 32 or hdr[:6] != b"7z\xbc\xaf\x27\x1c":
                    return "Битый .7z (повреждена сигнатура)"
                next_off, next_sz = struct.unpack("<QQ", hdr[12:28])
                expected_min = 32 + next_off + next_sz
                if next_off > 0 and expected_min > size:
                    pct = size / max(expected_min, 1) * 100.0
                    return f"Обрезанный .7z ({pct:.1f}% от {fmt_size(expected_min)})"
        except OSError:
            return None
        return None

    # 4. ZIP: проверка центральной директории (быстро, без распаковки)
    if ext_lower == ".zip" and size >= 2 * 1024 * 1024:
        try:
            with zipfile.ZipFile(path, "r") as zf:
                _ = zf.infolist()
        except zipfile.BadZipFile:
            return "Битый/недокачанный .zip (нет центральной директории)"
        except OSError:
            return None
        return None

    # 5. RAR: проверка сигнатуры
    if ext_lower == ".rar" and size >= 2 * 1024 * 1024:
        try:
            with open(path, "rb") as f:
                sig = f.read(8)
                if not sig.startswith(b"Rar!\x1a\x07"):
                    return "Битый .rar (неверная сигнатура)"
        except OSError:
            return None
        return None

    # 6. Крупные медиа/образы, полностью заполненные нулями
    if ext_lower in NON_ZERO_MEDIA_EXTS and size >= 50 * 1024 * 1024:
        if _check_all_zero_sample(path, size):
            return "Предаллоцированный пустой файл (заполнен нулями)"

    return None


def analyze_broken_candidates(
    partial_hits: List[dict],
    aria2_controls: List[str],
    multipart_groups: Dict[Tuple[str, str], List[Tuple[int, str, int]]],
    integrity_queue: List[Tuple[int, str, str, float]],
    run_deep_checks: bool = True,
) -> List[dict]:
    """Объединяет все найденные битые/недокачанные файлы в единый отсортированный список."""
    results: List[dict] = []
    seen_paths: Set[str] = set()

    # 1. Пары .aria2 + недокачанный основной файл
    for ctrl_path in aria2_controls:
        payload_path = ctrl_path[:-6]
        ctrl_norm = os.path.normcase(ctrl_path)
        payload_norm = os.path.normcase(payload_path)
        ctrl_sz = 0
        mtime = 0.0
        try:
            st_c = os.stat(ctrl_path)
            ctrl_sz = st_c.st_size
            mtime = st_c.st_mtime
        except OSError:
            pass

        delete_list = [ctrl_path]
        total_sz = ctrl_sz
        display_path = ctrl_path
        reason = "Осиротевший контрольный файл .aria2"

        if os.path.isfile(payload_path):
            try:
                st_p = os.stat(payload_path)
                total_sz += st_p.st_size
                mtime = max(mtime, st_p.st_mtime)
                delete_list.append(payload_path)
                display_path = payload_path
                reason = "Недокачано aria2 (есть .aria2 + незавершенный файл)"
                seen_paths.add(payload_norm)
            except OSError:
                pass

        seen_paths.add(ctrl_norm)
        results.append({
            "path": display_path,
            "delete_paths": delete_list,
            "size": total_sz,
            "mtime": mtime,
            "category": "Недокачано (aria2)",
            "reason": reason,
        })

    # 2. Частичные загрузки (.part, .crdownload, .!qb, .incomplete, крупные .tmp/.chk)
    for item in partial_hits:
        norm = os.path.normcase(item["path"])
        if norm in seen_paths:
            continue
        seen_paths.add(norm)
        results.append(item)

    # 3. Неполные многотомные архивы (.partN.rar, .001/.002)
    for (base_path, _kind), parts in multipart_groups.items():
        if not parts:
            continue
        nums = sorted(p[0] for p in parts)
        missing = []
        if nums[0] > 1:
            missing.append(f"нет #1..#{nums[0] - 1}")
        for a, b in zip(nums, nums[1:]):
            if b > a + 1:
                missing.append(f"пропуск #{a + 1}..#{b - 1}")
        if missing:
            total_sz = sum(p[2] for p in parts)
            if total_sz >= 5 * 1024 * 1024:
                del_paths = [p[1] for p in parts]
                results.append({
                    "path": f"{base_path} ({len(parts)} ч.)",
                    "delete_paths": del_paths,
                    "size": total_sz,
                    "mtime": 0.0,
                    "category": "Неполный многотомник",
                    "reason": f"Не хватает частей ({', '.join(missing[:2])})",
                })

    # 4. Проверка заголовков / усечения (только для самых крупных файлов из очереди)
    if run_deep_checks and integrity_queue:
        integrity_queue.sort(key=lambda x: x[0], reverse=True)
        for sz, fpath, ext_lower, mtime in integrity_queue[:250]:
            norm = os.path.normcase(fpath)
            if norm in seen_paths:
                continue
            issue = check_file_integrity(fpath, sz, ext_lower)
            if issue:
                seen_paths.add(norm)
                results.append({
                    "path": fpath,
                    "delete_paths": [fpath],
                    "size": sz,
                    "mtime": mtime,
                    "category": "Битый / усеченный файл",
                    "reason": issue,
                })

    results.sort(key=lambda x: x["size"], reverse=True)
    for idx, r in enumerate(results, 1):
        r["id"] = idx
    return results


# ============================================================================
# Быстрый многопоточный сканер (v2: дерево до depth 5 + расширения + битые файлы)
# ============================================================================

class ScanResult:
    def __init__(self, root: str):
        self.root = root
        self.total_bytes = 0
        self.cloud_bytes = 0
        self.file_count = 0
        self.dir_count = 0
        self.error_count = 0
        self.elapsed = 0.0
        self.dir_sizes: Dict[Tuple[str, ...], int] = {}
        self.dir_files: Dict[Tuple[str, ...], int] = {}
        self.top_files: List[Tuple[int, str, float]] = []
        self.categories: Dict[str, List[int]] = {}
        self.ext_stats: Dict[str, List[int]] = {}
        self.other_ext_stats: Dict[str, List[int]] = {}
        self.broken_files: List[dict] = []


def fast_scan_path(
    root_path: str,
    max_depth: int = 5,
    top_n: int = 15,
    workers: int = 12,
    show_progress: bool = True,
    check_broken: bool = True,
    deep_integrity: bool = True,
) -> ScanResult:
    root_path = os.path.abspath(root_path)
    res = ScanResult(root_path)
    start_ts = time.perf_counter()
    now_ts = time.time()

    prog_lock = threading.Lock()
    prog_state = {"files": 0, "bytes": 0}

    def inspect_file_for_broken(
        name: str,
        fpath: str,
        ext_lower: str,
        size: int,
        mtime: float,
        partial_hits: List[dict],
        aria2_controls: List[str],
        multipart_groups: Dict[Tuple[str, str], List[Tuple[int, str, int]]],
        integrity_queue: List[Tuple[int, str, str, float]],
    ):
        if ext_lower == ".aria2":
            aria2_controls.append(fpath)
            return

        if ext_lower in PARTIAL_DOWNLOAD_EXTS:
            if size >= 1024 * 1024:
                partial_hits.append({
                    "path": fpath,
                    "delete_paths": [fpath],
                    "size": size,
                    "mtime": mtime,
                    "category": "Недокачанный файл",
                    "reason": f"Частичная загрузка ({ext_lower})",
                })
            return

        if ext_lower in (".tmp", ".chk") and size >= 10 * 1024 * 1024:
            if name.lower() not in SYSTEM_SWAP_FILES and (now_ts - mtime) > 7200:
                partial_hits.append({
                    "path": fpath,
                    "delete_paths": [fpath],
                    "size": size,
                    "mtime": mtime,
                    "category": "Осиротевший временный",
                    "reason": f"Крупный {ext_lower} старше 2 ч.",
                })
            return

        m_rar = MULTIPART_RAR_RE.match(name)
        if m_rar:
            base = os.path.join(os.path.dirname(fpath), m_rar.group("base").lower())
            multipart_groups.setdefault((base, "rar"), []).append((int(m_rar.group("num")), fpath, size))
        else:
            m_num = MULTIPART_NUM_RE.match(name)
            if m_num and size >= 1024 * 1024:
                base = os.path.join(os.path.dirname(fpath), m_num.group("base").lower())
                multipart_groups.setdefault((base, "num"), []).append((int(m_num.group("num")), fpath, size))

        if deep_integrity and size >= 10 * 1024 * 1024:
            if ext_lower in INTEGRITY_CHECK_EXTS or (ext_lower in NON_ZERO_MEDIA_EXTS and size >= 50 * 1024 * 1024):
                integrity_queue.append((size, fpath, ext_lower, mtime))

    def scan_subtree(start_dir: str, start_rel: Tuple[str, ...]):
        local_total = 0
        local_cloud = 0
        local_files = 0
        local_dirs = 0
        local_errors = 0
        local_dir_sizes: Dict[Tuple[str, ...], int] = {}
        local_dir_files: Dict[Tuple[str, ...], int] = {}
        local_heap: List[Tuple[int, str, float]] = []
        local_cats: Dict[str, List[int]] = {}
        local_exts: Dict[str, List[int]] = {}
        local_other_exts: Dict[str, List[int]] = {}
        local_partial: List[dict] = []
        local_aria2: List[str] = []
        local_multi: Dict[Tuple[str, str], List[Tuple[int, str, int]]] = {}
        local_integ: List[Tuple[int, str, str, float]] = []

        stack: List[Tuple[str, Tuple[str, ...]]] = [(start_dir, start_rel)]
        batch_files = 0
        batch_bytes = 0

        while stack:
            cur_dir, rel_parts = stack.pop()
            local_dirs += 1
            cur_dir_bytes = 0
            cur_dir_fcount = 0

            try:
                with os.scandir(cur_dir) as it:
                    for entry in it:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                if not _is_reparse_or_link(entry):
                                    stack.append((entry.path, rel_parts + (entry.name,)))
                            else:
                                size, cloud_sz, mtime = _file_local_stat(entry)
                                local_files += 1
                                cur_dir_fcount += 1
                                batch_files += 1
                                local_cloud += cloud_sz

                                if size > 0:
                                    cur_dir_bytes += size
                                    batch_bytes += size

                                    if len(local_heap) < top_n:
                                        heapq.heappush(local_heap, (size, entry.path, mtime))
                                    elif size > local_heap[0][0]:
                                        heapq.heapreplace(local_heap, (size, entry.path, mtime))

                                    _, ext = os.path.splitext(entry.name)
                                    ext_l = ext.lower() if ext else "<без расш.>"
                                    cat = classify_file(entry.name, ext_l)

                                    b = local_cats.get(cat)
                                    if b is None:
                                        local_cats[cat] = [size, 1]
                                    else:
                                        b[0] += size
                                        b[1] += 1

                                    eb = local_exts.get(ext_l)
                                    if eb is None:
                                        local_exts[ext_l] = [size, 1]
                                    else:
                                        eb[0] += size
                                        eb[1] += 1

                                    if cat == "Прочее":
                                        ob = local_other_exts.get(ext_l)
                                        if ob is None:
                                            local_other_exts[ext_l] = [size, 1]
                                        else:
                                            ob[0] += size
                                            ob[1] += 1

                                    if check_broken:
                                        inspect_file_for_broken(
                                            entry.name, entry.path, ext_l, size, mtime,
                                            local_partial, local_aria2, local_multi, local_integ,
                                        )
                        except OSError:
                            local_errors += 1
            except OSError:
                local_errors += 1

            if cur_dir_bytes > 0 or cur_dir_fcount > 0:
                local_total += cur_dir_bytes
                depth_limit = min(len(rel_parts), max_depth)
                for d in range(1, depth_limit + 1):
                    key = rel_parts[:d]
                    local_dir_sizes[key] = local_dir_sizes.get(key, 0) + cur_dir_bytes
                    local_dir_files[key] = local_dir_files.get(key, 0) + cur_dir_fcount

            if batch_files >= 500:
                with prog_lock:
                    prog_state["files"] += batch_files
                    prog_state["bytes"] += batch_bytes
                batch_files = 0
                batch_bytes = 0

        if batch_files or batch_bytes:
            with prog_lock:
                prog_state["files"] += batch_files
                prog_state["bytes"] += batch_bytes

        return (
            local_total, local_cloud, local_files, local_dirs, local_errors,
            local_dir_sizes, local_dir_files, local_heap, local_cats,
            local_exts, local_other_exts, local_partial, local_aria2, local_multi, local_integ,
        )

    tasks: List[Tuple[str, Tuple[str, ...]]] = []
    root_heap: List[Tuple[int, str, float]] = []
    all_partial: List[dict] = []
    all_aria2: List[str] = []
    all_multi: Dict[Tuple[str, str], List[Tuple[int, str, int]]] = {}
    all_integ: List[Tuple[int, str, str, float]] = []

    def expand_seed(cur_dir: str, rel_parts: Tuple[str, ...], depth: int):
        res.dir_count += 1
        cur_bytes = 0
        cur_fcount = 0
        try:
            with os.scandir(cur_dir) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if _is_reparse_or_link(entry):
                                continue
                            child_rel = rel_parts + (entry.name,)
                            if depth < 2:
                                expand_seed(entry.path, child_rel, depth + 1)
                            else:
                                tasks.append((entry.path, child_rel))
                        else:
                            size, cloud_sz, mtime = _file_local_stat(entry)
                            res.file_count += 1
                            cur_fcount += 1
                            res.cloud_bytes += cloud_sz
                            if size > 0:
                                cur_bytes += size
                                if len(root_heap) < top_n:
                                    heapq.heappush(root_heap, (size, entry.path, mtime))
                                elif size > root_heap[0][0]:
                                    heapq.heapreplace(root_heap, (size, entry.path, mtime))
                                _, ext = os.path.splitext(entry.name)
                                ext_l = ext.lower() if ext else "<без расш.>"
                                cat = classify_file(entry.name, ext_l)

                                b = res.categories.get(cat)
                                if b is None:
                                    res.categories[cat] = [size, 1]
                                else:
                                    b[0] += size
                                    b[1] += 1

                                eb = res.ext_stats.get(ext_l)
                                if eb is None:
                                    res.ext_stats[ext_l] = [size, 1]
                                else:
                                    eb[0] += size
                                    eb[1] += 1

                                if cat == "Прочее":
                                    ob = res.other_ext_stats.get(ext_l)
                                    if ob is None:
                                        res.other_ext_stats[ext_l] = [size, 1]
                                    else:
                                        ob[0] += size
                                        ob[1] += 1

                                if check_broken:
                                    inspect_file_for_broken(
                                        entry.name, entry.path, ext_l, size, mtime,
                                        all_partial, all_aria2, all_multi, all_integ,
                                    )
                    except OSError:
                        res.error_count += 1
        except OSError:
            res.error_count += 1

        if cur_bytes > 0 or cur_fcount > 0:
            res.total_bytes += cur_bytes
            depth_limit = min(len(rel_parts), max_depth)
            for d in range(1, depth_limit + 1):
                key = rel_parts[:d]
                res.dir_sizes[key] = res.dir_sizes.get(key, 0) + cur_bytes
                res.dir_files[key] = res.dir_files.get(key, 0) + cur_fcount

    def _merge_stat_dict(target: Dict[str, List[int]], src: Dict[str, List[int]]):
        for k, (b_val, c_val) in src.items():
            slot = target.get(k)
            if slot is None:
                target[k] = [b_val, c_val]
            else:
                slot[0] += b_val
                slot[1] += c_val

    def run_all(progress=None, task_id=None):
        expand_seed(root_path, (), 0)
        with prog_lock:
            prog_state["files"] += res.file_count
            prog_state["bytes"] += res.total_bytes

        all_heaps = [root_heap]
        if tasks:
            with ThreadPoolExecutor(max_workers=max(1, min(workers, len(tasks)))) as pool:
                futures = [pool.submit(scan_subtree, d_path, rel) for d_path, rel in tasks]
                done_count = 0
                total_tasks = len(futures)
                for fut in as_completed(futures):
                    done_count += 1
                    (
                        l_tot, l_cloud, l_files, l_dirs, l_err,
                        l_dsz, l_df, l_heap, l_cats, l_exts, l_oexts,
                        l_part, l_aria, l_mul, l_int,
                    ) = fut.result()
                    res.total_bytes += l_tot
                    res.cloud_bytes += l_cloud
                    res.file_count += l_files
                    res.dir_count += l_dirs
                    res.error_count += l_err
                    for k, v in l_dsz.items():
                        res.dir_sizes[k] = res.dir_sizes.get(k, 0) + v
                    for k, v in l_df.items():
                        res.dir_files[k] = res.dir_files.get(k, 0) + v
                    all_heaps.append(l_heap)
                    _merge_stat_dict(res.categories, l_cats)
                    _merge_stat_dict(res.ext_stats, l_exts)
                    _merge_stat_dict(res.other_ext_stats, l_oexts)
                    all_partial.extend(l_part)
                    all_aria2.extend(l_aria)
                    for mk, mv in l_mul.items():
                        all_multi.setdefault(mk, []).extend(mv)
                    all_integ.extend(l_int)

                    if progress is not None and task_id is not None:
                        with prog_lock:
                            f_cnt = prog_state["files"]
                            b_cnt = prog_state["bytes"]
                        progress.update(
                            task_id,
                            completed=done_count,
                            total=total_tasks,
                            description=(
                                f"Сканирование [bold cyan]{r_escape(root_path)} [/bold cyan]"
                                f"({f_cnt:,} файлов, {fmt_size(b_cnt)})"
                            ),
                        )

        merged_files: List[Tuple[int, str, float]] = []
        for h in all_heaps:
            merged_files.extend(h)
        res.top_files = heapq.nlargest(top_n, merged_files, key=lambda x: x[0])

        if check_broken:
            if progress is not None and task_id is not None:
                progress.update(task_id, description="Проверка битых и недокачанных файлов...")
            res.broken_files = analyze_broken_candidates(
                all_partial, all_aria2, all_multi, all_integ, run_deep_checks=deep_integrity
            )

    if show_progress:
        with Progress(
            SpinnerColumn(),
            TextColumn("{task.description}"),
            BarColumn(bar_width=24),
            TimeElapsedColumn(),
            console=console,
            transient=True,
        ) as progress:
            tid = progress.add_task(f"Подготовка сканирования {r_escape(root_path)} ...", total=None)
            run_all(progress, tid)
    else:
        run_all()

    res.elapsed = time.perf_counter() - start_ts
    return res


# ============================================================================
# Инвентаризация установленных программ и полное удаление со следами
# ============================================================================

def _normalize_token(text: str) -> str:
    return re.sub(r"[^a-z0-9а-яё]+", "", text.lower())


def _extract_exe_dir_from_cmd(cmd: str) -> Optional[str]:
    if not cmd:
        return None
    s = cmd.strip()
    if "msiexec" in s.lower() or "rundll32" in s.lower():
        return None
    exe_path = None
    if s.startswith('"'):
        end = s.find('"', 1)
        if end > 1:
            exe_path = s[1:end]
    else:
        m = re.match(r"^([a-zA-Z]:\\[^\s,]+\.(?:exe|com|bat|cmd))", s, re.IGNORECASE)
        if m:
            exe_path = m.group(1)
        else:
            exe_path = s.split(",")[0].strip()

    if exe_path and os.path.exists(exe_path):
        d = os.path.dirname(os.path.abspath(exe_path))
        if is_safe_to_delete_dir(d):
            return d
    return None


def _build_data_dir_index() -> List[Tuple[str, str, str]]:
    local = os.environ.get("LOCALAPPDATA", "")
    roaming = os.environ.get("APPDATA", "")
    userprof = os.environ.get("USERPROFILE", os.path.expanduser("~"))
    locallow = os.path.join(userprof, "AppData", "LocalLow")
    progdata = os.environ.get("PROGRAMDATA", r"C:\ProgramData")

    roots = [
        (local, "AppData\\Local"),
        (roaming, "AppData\\Roaming"),
        (locallow, "AppData\\LocalLow"),
        (progdata, "ProgramData"),
        (userprof, "UserHome"),
    ]

    index: List[Tuple[str, str, str]] = []
    for base, scope in roots:
        if not base or not os.path.isdir(base):
            continue
        try:
            with os.scandir(base) as it:
                for entry in it:
                    if not entry.is_dir(follow_symlinks=False) or _is_reparse_or_link(entry):
                        continue
                    if scope == "UserHome" and not entry.name.startswith("."):
                        continue
                    if entry.name.lower() in FORBIDDEN_DELETE_NAMES:
                        continue
                    if not is_safe_to_delete_dir(entry.path):
                        continue
                    norm = _normalize_token(entry.name)
                    if len(norm) >= 3:
                        index.append((norm, entry.path, scope))
        except OSError:
            pass
    return index


def _match_associated_dirs(
    app_name: str,
    publisher: str,
    install_dir: Optional[str],
    data_index: List[Tuple[str, str, str]],
) -> List[str]:
    clean_name = re.sub(r"\([^)]*\)", " ", app_name)
    clean_name = re.sub(r"\bv?\d+(\.\d+)*\b", " ", clean_name, flags=re.IGNORECASE)
    full_norm = _normalize_token(clean_name)

    words = [w for w in re.split(r"[^a-zA-Z0-9а-яА-ЯёЁ]+", clean_name) if w]
    meaningful = [w.lower() for w in words if len(w) >= 4 and w.lower() not in GENERIC_APP_TOKENS]

    candidates_norms: Set[str] = set()
    if len(full_norm) >= 4 and full_norm not in GENERIC_APP_TOKENS:
        candidates_norms.add(full_norm)
    if install_dir:
        base_norm = _normalize_token(os.path.basename(install_dir))
        if len(base_norm) >= 4 and base_norm not in GENERIC_APP_TOKENS:
            candidates_norms.add(base_norm)
    if len(meaningful) == 1:
        candidates_norms.add(meaningful[0])
    elif len(meaningful) >= 2:
        candidates_norms.add(meaningful[0] + meaningful[1])

    pub_norm = _normalize_token(publisher) if publisher else ""
    install_norm = os.path.normcase(os.path.abspath(install_dir)) if install_dir else ""

    matched: List[str] = []
    seen: Set[str] = set()

    for dir_norm, dir_path, _scope in data_index:
        p_norm = os.path.normcase(os.path.abspath(dir_path))
        if install_norm and (p_norm == install_norm or p_norm.startswith(install_norm + os.sep)):
            continue
        if p_norm in seen:
            continue

        hit = dir_norm in candidates_norms

        if not hit and pub_norm and len(pub_norm) >= 4 and dir_norm == pub_norm and meaningful:
            for sub in meaningful[:2]:
                sub_cand = os.path.join(dir_path, sub)
                if os.path.isdir(sub_cand) and is_safe_to_delete_dir(sub_cand):
                    s_norm = os.path.normcase(os.path.abspath(sub_cand))
                    if s_norm not in seen and s_norm != install_norm:
                        seen.add(s_norm)
                        matched.append(sub_cand)
            continue

        if hit:
            seen.add(p_norm)
            matched.append(dir_path)

    return matched


def collect_installed_apps(include_system: bool = False, name_filter: Optional[str] = None) -> List[dict]:
    if os.name != "nt" or winreg is None:
        return []

    reg_locations = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM64"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall", "HKLM32"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", "HKCU"),
    ]

    raw_apps: List[dict] = []
    seen_keys: Set[str] = set()

    for hive, subkey, scope in reg_locations:
        try:
            with winreg.OpenKey(hive, subkey) as root_k:
                num_sub = winreg.QueryInfoKey(root_k)[0]
                for i in range(num_sub):
                    try:
                        sk_name = winreg.EnumKey(root_k, i)
                        with winreg.OpenKey(root_k, sk_name) as k:
                            def qv(val_name, default=""):
                                try:
                                    v, _ = winreg.QueryValueEx(k, val_name)
                                    return v
                                except OSError:
                                    return default

                            display_name = str(qv("DisplayName", "")).strip()
                            if not display_name:
                                continue
                            if not include_system:
                                if qv("SystemComponent", 0) == 1:
                                    continue
                                if qv("ParentKeyName", ""):
                                    continue
                                if str(qv("ReleaseType", "")).lower() in ("update", "hotfix", "security update"):
                                    continue

                            if name_filter and name_filter.lower() not in display_name.lower():
                                continue

                            dedup = display_name.lower()
                            if dedup in seen_keys:
                                continue
                            seen_keys.add(dedup)

                            install_loc = str(qv("InstallLocation", "")).strip().strip('"')
                            if install_loc and (not os.path.isdir(install_loc) or not is_safe_to_delete_dir(install_loc)):
                                install_loc = ""

                            uninstall_str = str(qv("UninstallString", "")).strip()
                            quiet_uninstall = str(qv("QuietUninstallString", "")).strip()
                            display_icon = str(qv("DisplayIcon", "")).strip()

                            if not install_loc:
                                install_loc = (
                                    _extract_exe_dir_from_cmd(uninstall_str)
                                    or _extract_exe_dir_from_cmd(display_icon)
                                    or ""
                                )

                            est_kb = qv("EstimatedSize", 0)
                            est_bytes = int(est_kb) * 1024 if isinstance(est_kb, int) and est_kb > 0 else 0

                            raw_apps.append({
                                "name": display_name,
                                "version": str(qv("DisplayVersion", "")).strip(),
                                "publisher": str(qv("Publisher", "")).strip(),
                                "install_date": str(qv("InstallDate", "")).strip(),
                                "install_dir": install_loc,
                                "uninstall_cmd": uninstall_str,
                                "quiet_uninstall_cmd": quiet_uninstall,
                                "estimated_bytes": est_bytes,
                                "reg_hive": hive,
                                "reg_path": f"{subkey}\\{sk_name}",
                                "reg_scope": scope,
                            })
                    except OSError:
                        continue
        except OSError:
            continue

    data_index = _build_data_dir_index()

    def measure_app(app: dict) -> dict:
        inst_bytes = 0
        if app["install_dir"] and os.path.isdir(app["install_dir"]):
            inst_bytes, _ = dir_size_quick(app["install_dir"])
        elif app["estimated_bytes"] > 0:
            inst_bytes = app["estimated_bytes"]

        assoc_dirs = _match_associated_dirs(app["name"], app["publisher"], app["install_dir"], data_index)
        assoc_details: List[Tuple[str, int]] = []
        assoc_bytes = 0
        for d in assoc_dirs:
            sz, _ = dir_size_quick(d)
            if sz > 0:
                assoc_details.append((d, sz))
                assoc_bytes += sz

        app["install_bytes"] = inst_bytes
        app["assoc_dirs"] = assoc_details
        app["assoc_bytes"] = assoc_bytes
        app["total_bytes"] = inst_bytes + assoc_bytes
        app["size_is_estimated"] = (not app["install_dir"]) and (app["estimated_bytes"] > 0)
        return app

    measured: List[dict] = []
    with ThreadPoolExecutor(max_workers=12) as pool:
        futs = [pool.submit(measure_app, a) for a in raw_apps]
        for f in as_completed(futs):
            measured.append(f.result())

    measured.sort(key=lambda x: x["total_bytes"], reverse=True)
    for idx, app in enumerate(measured, 1):
        app["id"] = idx
    return measured


def _find_related_shortcuts(app_name: str) -> List[str]:
    userprof = os.environ.get("USERPROFILE", "")
    roaming = os.environ.get("APPDATA", "")
    progdata = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
    public = os.environ.get("PUBLIC", r"C:\Users\Public")

    search_roots = [
        os.path.join(userprof, "Desktop"),
        os.path.join(public, "Desktop"),
        os.path.join(roaming, "Microsoft", "Windows", "Start Menu", "Programs"),
        os.path.join(progdata, "Microsoft", "Windows", "Start Menu", "Programs"),
    ]
    norm_app = _normalize_token(re.sub(r"\([^)]*\)|\bv?\d+(\.\d+)*\b", " ", app_name))
    if len(norm_app) < 4:
        return []

    found: List[str] = []
    for root in search_roots:
        if not root or not os.path.isdir(root):
            continue
        for r, _dirs, files in os.walk(root):
            for fn in files:
                if not fn.lower().endswith(".lnk"):
                    continue
                stem_norm = _normalize_token(os.path.splitext(fn)[0])
                if stem_norm and (stem_norm == norm_app or (len(norm_app) >= 6 and norm_app in stem_norm)):
                    found.append(os.path.join(r, fn))
    return found


def _find_related_reg_keys(app_name: str) -> List[Tuple[int, str, str]]:
    if winreg is None:
        return []
    clean = re.sub(r"\([^)]*\)|\bv?\d+(\.\d+)*\b", " ", app_name).strip()
    norm = _normalize_token(clean)
    if len(norm) < 4 or norm in GENERIC_APP_TOKENS:
        return []

    hits: List[Tuple[int, str, str]] = []
    for hive, hive_name in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
        try:
            with winreg.OpenKey(hive, "SOFTWARE") as sk:
                count = winreg.QueryInfoKey(sk)[0]
                for i in range(count):
                    name = winreg.EnumKey(sk, i)
                    if _normalize_token(name) == norm:
                        hits.append((hive, f"SOFTWARE\\{name}", f"{hive_name}\\SOFTWARE\\{name}"))
        except OSError:
            pass
    return hits


def _delete_reg_tree(hive: int, subkey: str) -> bool:
    if winreg is None:
        return False
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_ALL_ACCESS) as key:
            while True:
                try:
                    child = winreg.EnumKey(key, 0)
                    _delete_reg_tree(hive, f"{subkey}\\{child}")
                except OSError:
                    break
        winreg.DeleteKey(hive, subkey)
        return True
    except OSError:
        return False


def render_apps_table(apps: List[dict], top_n: int, show_all: bool = False) -> None:
    total_all = sum(a["total_bytes"] for a in apps)
    shown = apps if show_all else apps[:top_n]

    table = Table(
        title=(
            f"Установленные программы ({len(apps)})  |  "
            f"Показано: {len(shown)}  |  Общий учтенный объем: [bold yellow]{fmt_size(total_all)}[/bold yellow]"
        ),
        box=box.ROUNDED,
        expand=False,
        header_style="bold cyan",
    )
    table.add_column("#", justify="right", no_wrap=True)
    table.add_column("Программа", style="bold white", max_width=44)
    table.add_column("Установка", justify="right", style="cyan", no_wrap=True)
    table.add_column("Данные (AppData)", justify="right", style="magenta", no_wrap=True)
    table.add_column("ИТОГО", justify="right", style="bold yellow", no_wrap=True)
    table.add_column("Версия", style="dim", max_width=16)
    table.add_column("Папка / Следы", style="dim", max_width=52)

    for a in shown:
        est_mark = "~" if a["size_is_estimated"] else ""
        loc_info = a["install_dir"] or "(путь не указан в реестре)"
        if a["assoc_dirs"]:
            loc_info += f"  [+{len(a['assoc_dirs'])} папок данных]"
        table.add_row(
            str(a["id"]),
            r_escape(a["name"]),
            est_mark + fmt_size(a["install_bytes"]),
            fmt_size(a["assoc_bytes"]) if a["assoc_bytes"] > 0 else "-",
            est_mark + fmt_size(a["total_bytes"]),
            r_escape(a["version"] or "-"),
            Text(loc_info),
        )
    console.print(table)
    console.print(
        "[dim]Полное удаление со всеми хвостами: "
        "[bold]disk-smi --uninstall <номер или часть названия>[/bold]  "
        "(предпросмотр: [bold]--dry-run[/bold])[/dim]"
    )


def run_full_uninstall(apps: List[dict], target_query: Optional[str], dry_run: bool) -> None:
    if not apps:
        console.print("[yellow]Не найдено установленных программ.[/yellow]")
        return

    chosen: Optional[dict] = None
    if target_query:
        if target_query.isdigit():
            tid = int(target_query)
            chosen = next((a for a in apps if a["id"] == tid), None)
        else:
            q = target_query.lower()
            matches = [a for a in apps if q in a["name"].lower()]
            if len(matches) == 1:
                chosen = matches[0]
            elif len(matches) > 1:
                render_apps_table(matches, top_n=len(matches), show_all=True)
                raw = console.input("\n[bold yellow]Уточните номер (#) программы для удаления (Enter — отмена): [/bold yellow]").strip()
                if raw.isdigit():
                    chosen = next((a for a in matches if a["id"] == int(raw)), None)
                else:
                    return
    else:
        render_apps_table(apps, top_n=30, show_all=False)
        raw = console.input("\n[bold yellow]Введите номер (#) программы для полного удаления (Enter — отмена): [/bold yellow]").strip()
        if raw.isdigit():
            chosen = next((a for a in apps if a["id"] == int(raw)), None)
        else:
            return

    if not chosen:
        console.print(f"[red]Программа не найдена: {r_escape(str(target_query))}[/red]")
        return

    shortcuts = _find_related_shortcuts(chosen["name"])
    reg_keys = _find_related_reg_keys(chosen["name"])

    lines = [
        f"[bold white]Программа:[/bold white] {r_escape(chosen['name'])} {r_escape(chosen['version'])}",
        f"[bold white]Издатель:[/bold white] {r_escape(chosen['publisher'] or '-')}",
        f"[bold white]Штатный деинсталлятор:[/bold white] {r_escape(chosen['uninstall_cmd'] or 'не указан')}",
        f"[bold white]Папка установки:[/bold white] {r_escape(chosen['install_dir'] or 'не определена')} ({fmt_size(chosen['install_bytes'])})",
    ]
    if chosen["assoc_dirs"]:
        lines.append("[bold magenta]Связанные папки данных (AppData / ProgramData):[/bold magenta]")
        for d_path, d_sz in chosen["assoc_dirs"]:
            lines.append(f"  • {r_escape(d_path)}  ([yellow]{fmt_size(d_sz)}[/yellow])")
    if shortcuts:
        lines.append(f"[bold cyan]Связанные ярлыки ({len(shortcuts)}):[/bold cyan]")
        for sc in shortcuts[:6]:
            lines.append(f"  • {r_escape(sc)}")
    if reg_keys:
        lines.append(f"[bold blue]Ветки реестра ({len(reg_keys)}):[/bold blue]")
        for _, _, rk_label in reg_keys:
            lines.append(f"  • {r_escape(rk_label)}")
    lines.append(f"\n[bold green]Ожидается освободить: ~{fmt_size(chosen['total_bytes'])}[/bold green]")

    console.print(Panel("\n".join(lines), title="План полного удаления программы", border_style="yellow"))

    if dry_run:
        console.print("[cyan]Режим --dry-run: никаких действий не выполнено.[/cyan]")
        return

    ans = console.input("[bold red]Запустить штатное удаление и затем очистить хвосты? [y/N]: [/bold red]").strip().lower()
    if ans not in ("y", "yes", "д", "да"):
        console.print("[dim]Удаление отменено.[/dim]")
        return

    if chosen["uninstall_cmd"]:
        console.print("[cyan]Шаг 1/2: Запуск штатного деинсталлятора...[/cyan]")
        try:
            subprocess.run(chosen["uninstall_cmd"], shell=True)
        except Exception as exc:
            console.print(f"[yellow]Предупреждение при запуске деинсталлятора: {r_escape(str(exc))}[/yellow]")
        time.sleep(1.5)
    else:
        console.print("[yellow]Штатный деинсталлятор не указан в реестре — переход к очистке файлов.[/yellow]")

    console.print("\n[cyan]Шаг 2/2: Поиск оставшихся файлов, ярлыков и записей реестра...[/cyan]")
    leftover_dirs: List[Tuple[str, int]] = []
    if chosen["install_dir"] and os.path.isdir(chosen["install_dir"]) and is_safe_to_delete_dir(chosen["install_dir"]):
        sz, _ = dir_size_quick(chosen["install_dir"])
        leftover_dirs.append((chosen["install_dir"], sz))

    for d_path, _ in chosen["assoc_dirs"]:
        if os.path.isdir(d_path) and is_safe_to_delete_dir(d_path):
            sz, _ = dir_size_quick(d_path)
            leftover_dirs.append((d_path, sz))

    leftover_shortcuts = [s for s in shortcuts if os.path.exists(s)]
    leftover_regs = []
    for hive, subkey, label in reg_keys:
        try:
            with winreg.OpenKey(hive, subkey):
                leftover_regs.append((hive, subkey, label))
        except OSError:
            pass

    if not leftover_dirs and not leftover_shortcuts and not leftover_regs:
        console.print("[bold green]Штатный деинсталлятор чисто удалил все файлы и следы![/bold green]")
        return

    t_left = Table(title="Найденные остатки после удаления", box=box.SIMPLE_HEAVY)
    t_left.add_column("Тип", style="cyan", no_wrap=True)
    t_left.add_column("Размер", justify="right", style="yellow", no_wrap=True)
    t_left.add_column("Путь", style="white")
    total_left = 0
    for dp, sz in leftover_dirs:
        total_left += sz
        t_left.add_row("Папка", fmt_size(sz), r_escape(dp))
    for sc in leftover_shortcuts:
        t_left.add_row("Ярлык", "-", r_escape(sc))
    for _, _, lb in leftover_regs:
        t_left.add_row("Реестр", "-", r_escape(lb))
    console.print(t_left)

    ans2 = console.input(
        f"[bold red]Удалить все найденные остатки ({fmt_size(total_left)})? [y/N]: [/bold red]"
    ).strip().lower()
    if ans2 not in ("y", "yes", "д", "да"):
        console.print("[dim]Остатки сохранены.[/dim]")
        return

    freed = 0
    errors: List[str] = []
    for dp, sz in leftover_dirs:
        if not is_safe_to_delete_dir(dp):
            errors.append(f"Заблокировано защитой: {dp}")
            continue
        try:
            shutil.rmtree(dp)
            freed += sz
        except OSError as exc:
            f_b, _, _ = _delete_path_contents(dp, min_age_hours=0.0)
            freed += f_b
            errors.append(f"Частично занята папка {dp}: {exc}")

    for sc in leftover_shortcuts:
        try:
            os.remove(sc)
        except OSError as exc:
            errors.append(f"Не удалось удалить ярлык {sc}: {exc}")

    for hive, subkey, label in leftover_regs:
        if not _delete_reg_tree(hive, subkey):
            errors.append(f"Не удалось удалить ветку реестра {label}")

    console.print(f"\n[bold green]Готово![/bold green] Дополнительно очищено хвостов: [bold yellow]{fmt_size(freed)}[/bold yellow].")
    if errors:
        console.print(Panel("\n".join(r_escape(e) for e in errors), title="Предупреждения", border_style="yellow"))


# ============================================================================
# Windows Recycle Bin & Каталог безопасной очистки
# ============================================================================

class SHQUERYRBINFO(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("i64Size", ctypes.c_int64),
        ("i64NumItems", ctypes.c_int64),
    ]


def query_recycle_bin(root_path: Optional[str] = None) -> Tuple[int, int]:
    if os.name != "nt":
        return 0, 0
    try:
        info = SHQUERYRBINFO()
        info.cbSize = ctypes.sizeof(SHQUERYRBINFO)
        hr = ctypes.windll.shell32.SHQueryRecycleBinW(root_path, ctypes.byref(info))
        if hr == 0:
            return max(0, int(info.i64Size)), max(0, int(info.i64NumItems))
    except Exception:
        pass
    return 0, 0


def empty_recycle_bin(root_path: Optional[str] = None) -> bool:
    if os.name != "nt":
        return False
    flags = 0x00000001 | 0x00000002 | 0x00000004
    try:
        hr = ctypes.windll.shell32.SHEmptyRecycleBinW(None, root_path, flags)
        return hr == 0
    except Exception:
        return False


def _expand_glob_paths(patterns: List[str], allow_locked: bool = False) -> List[str]:
    found: List[str] = []
    seen: Set[str] = set()
    for pat in patterns:
        if not pat:
            continue
        expanded = os.path.expandvars(os.path.expanduser(pat))
        matches = glob.glob(expanded) if any(ch in expanded for ch in "*?[]") else [expanded]
        for m in matches:
            exists = os.path.exists(m) or (allow_locked and _stat_locked_file_via_scandir(m) is not None)
            if exists:
                norm = os.path.normcase(os.path.abspath(m))
                if norm not in seen:
                    seen.add(norm)
                    found.append(os.path.abspath(m))
    return found


def build_cleanup_catalog(skip_recent_hours: float = 1.0) -> Tuple[List[dict], List[dict]]:
    local = os.environ.get("LOCALAPPDATA", "")
    roaming = os.environ.get("APPDATA", "")
    progdata = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
    windir = os.environ.get("WINDIR", r"C:\Windows")
    userprof = os.environ.get("USERPROFILE", os.path.expanduser("~"))
    temp_dir = os.environ.get("TEMP", "")

    safe_specs = [
        {
            "key": "recycle_bin",
            "name": "Корзина (Recycle Bin)",
            "kind": "recycle_bin",
            "paths": [],
            "min_age": 0.0,
            "admin": False,
            "note": "Удаленные файлы в корзине на всех дисках",
        },
        {
            "key": "user_temp",
            "name": "Временные файлы пользователя (%TEMP%)",
            "kind": "dir_contents",
            "paths": [temp_dir] if temp_dir else [],
            "min_age": skip_recent_hours,
            "admin": False,
            "note": f"Пропускаются файлы моложе {skip_recent_hours:g} ч.",
        },
        {
            "key": "win_temp",
            "name": "Временные файлы Windows (Windows\\Temp)",
            "kind": "dir_contents",
            "paths": [os.path.join(windir, "Temp")],
            "min_age": skip_recent_hours,
            "admin": True,
            "note": "Системная временная папка",
        },
        {
            "key": "win_update",
            "name": "Кэш обновлений Windows",
            "kind": "dir_contents",
            "paths": [
                os.path.join(windir, "SoftwareDistribution", "Download"),
                os.path.join(windir, "SoftwareDistribution", "DeliveryOptimization"),
                os.path.join(progdata, "Microsoft", "Windows", "DeliveryOptimization", "Cache"),
            ],
            "min_age": 0.0,
            "admin": True,
            "note": "Скачанные пакеты Windows Update",
        },
        {
            "key": "crash_dumps",
            "name": "Дампы сбоев и отчеты WER",
            "kind": "dir_contents",
            "paths": [
                os.path.join(windir, "Minidump"),
                os.path.join(windir, "MEMORY.DMP"),
                os.path.join(progdata, "Microsoft", "Windows", "WER"),
                os.path.join(local, "CrashDumps") if local else "",
            ],
            "min_age": 0.0,
            "admin": False,
            "note": "Аварийные дампы памяти и отчеты об ошибках",
        },
        {
            "key": "gpu_shaders",
            "name": "Кэш шейдеров GPU (NVIDIA / AMD / DirectX)",
            "kind": "dir_contents",
            "paths": [
                os.path.join(local, "NVIDIA", "DXCache") if local else "",
                os.path.join(local, "NVIDIA", "GLCache") if local else "",
                os.path.join(local, "NVIDIA", "OptixCache") if local else "",
                os.path.join(local, "D3DSCache") if local else "",
                os.path.join(progdata, "NVIDIA Corporation", "NV_Cache"),
                os.path.join(local, "AMD", "DxCache") if local else "",
                os.path.join(local, "AMD", "GLCache") if local else "",
            ],
            "min_age": 0.0,
            "admin": False,
            "note": "Пересобирается автоматически при запуске игр/приложений",
        },
        {
            "key": "browser_cache",
            "name": "Кэш браузеров (без куки и паролей)",
            "kind": "dir_contents",
            "paths": [
                os.path.join(local, "Google", "Chrome", "User Data", "*", "Cache") if local else "",
                os.path.join(local, "Google", "Chrome", "User Data", "*", "Code Cache") if local else "",
                os.path.join(local, "Google", "Chrome", "User Data", "*", "GPUCache") if local else "",
                os.path.join(local, "Microsoft", "Edge", "User Data", "*", "Cache") if local else "",
                os.path.join(local, "Microsoft", "Edge", "User Data", "*", "Code Cache") if local else "",
                os.path.join(local, "BraveSoftware", "Brave-Browser", "User Data", "*", "Cache") if local else "",
                os.path.join(local, "Yandex", "YandexBrowser", "User Data", "*", "Cache") if local else "",
                os.path.join(local, "Vivaldi", "User Data", "*", "Cache") if local else "",
                os.path.join(local, "Opera Software", "Opera Stable", "Cache") if local else "",
                os.path.join(local, "Mozilla", "Firefox", "Profiles", "*", "cache2") if local else "",
            ],
            "min_age": 0.0,
            "admin": False,
            "note": "Только кэш; вкладки, логины и история не трогаются",
        },
        {
            "key": "apps_cache",
            "name": "Кэш приложений (Discord, Steam, VS Code)",
            "kind": "dir_contents",
            "paths": [
                os.path.join(roaming, "discord", "Cache") if roaming else "",
                os.path.join(roaming, "discord", "Code Cache") if roaming else "",
                os.path.join(roaming, "discord", "GPUCache") if roaming else "",
                os.path.join(roaming, "Slack", "Cache") if roaming else "",
                os.path.join(roaming, "Code", "Cache") if roaming else "",
                os.path.join(roaming, "Code", "CachedData") if roaming else "",
                os.path.join(local, "Steam", "htmlcache") if local else "",
                r"C:\Program Files (x86)\Steam\appcache\httpcache",
                r"C:\Program Files (x86)\Steam\depotcache",
            ],
            "min_age": 0.0,
            "admin": False,
            "note": "Кэш интерфейсов и веб-вью мессенджеров/IDE",
        },
        {
            "key": "dev_cache",
            "name": "Кэш пакетных менеджеров (pip, uv, conda, npm, nuget, gradle)",
            "kind": "dir_contents",
            "paths": [
                os.path.join(local, "pip", "Cache") if local else "",
                os.path.join(local, "uv", "cache") if local else "",
                os.path.join(userprof, "miniconda3", "pkgs"),
                os.path.join(userprof, "anaconda3", "pkgs"),
                os.path.join(local, "npm-cache") if local else "",
                os.path.join(roaming, "npm-cache") if roaming else "",
                os.path.join(local, "Yarn", "Cache") if local else "",
                os.path.join(local, "pnpm-store") if local else "",
                os.path.join(local, "go-build") if local else "",
                os.path.join(userprof, ".nuget", "packages"),
                os.path.join(userprof, ".gradle", "caches"),
            ],
            "min_age": 0.0,
            "admin": False,
            "note": "Кэши скачанных пакетов (не ломают установленные окружения)",
        },
    ]

    info_specs = [
        {
            "name": "Локальные модели ИИ (LM Studio / HuggingFace / Ollama)",
            "paths": [
                os.path.join(userprof, ".lmstudio", "models"),
                os.path.join(userprof, ".cache", "lm-studio"),
                os.path.join(userprof, ".cache", "huggingface"),
                os.path.join(userprof, ".ollama", "models"),
            ],
            "hint": "Проверьте дубликаты квантов и неиспользуемые модели",
        },
        {
            "name": "Образы WSL2 / Docker (.vhdx)",
            "paths": [
                os.path.join(local, "wsl", "*", "ext4.vhdx") if local else "",
                os.path.join(local, "Docker", "wsl", "disk", "*.vhdx") if local else "",
                os.path.join(local, "Docker", "wsl", "data", "*.vhdx") if local else "",
                os.path.join(local, "Packages", "*", "LocalState", "ext4.vhdx") if local else "",
            ],
            "hint": "wsl --shutdown и сжать vhdx через Optimize-VHD / diskpart compact",
        },
        {
            "name": "Эмуляторы Android AVD (.android\\avd)",
            "paths": [os.path.join(userprof, ".android", "avd")],
            "hint": "Удалите неиспользуемые виртуальные устройства в Android Studio",
        },
        {
            "name": "Папка «Загрузки» (Downloads)",
            "paths": [os.path.join(userprof, "Downloads")],
            "hint": "Проверьте старые установщики, архивы и скачанные модели вручную",
        },
        {
            "name": "Файл гибернации (hiberfil.sys)",
            "paths": [r"C:\hiberfil.sys"],
            "hint": "Если гибернация не нужна: powercfg /h off (от Администратора)",
            "allow_locked": True,
        },
        {
            "name": "Старая установка Windows (Windows.old)",
            "paths": [r"C:\Windows.old"],
            "hint": "Удаляйте через cleanmgr (Очистка системных файлов)",
        },
        {
            "name": "Распакованные драйверы (C:\\NVIDIA, C:\\AMD)",
            "paths": [r"C:\NVIDIA", r"C:\AMD"],
            "hint": "Старые распакованные установщики драйверов — можно удалить вручную",
        },
    ]

    def measure_safe(spec: dict) -> dict:
        item = dict(spec)
        if spec["kind"] == "recycle_bin":
            sz, cnt = query_recycle_bin(None)
            item["resolved_paths"] = []
            item["bytes"] = sz
            item["count"] = cnt
        else:
            resolved = _expand_glob_paths(spec["paths"])
            total_b, total_c = 0, 0
            for p in resolved:
                b, c = dir_size_quick(p, min_age_hours=spec["min_age"])
                total_b += b
                total_c += c
            item["resolved_paths"] = resolved
            item["bytes"] = total_b
            item["count"] = total_c
        return item

    def measure_info(spec: dict) -> dict:
        item = dict(spec)
        resolved = _expand_glob_paths(spec["paths"], allow_locked=spec.get("allow_locked", False))
        total_b, total_c = 0, 0
        for p in resolved:
            b, c = dir_size_quick(p)
            total_b += b
            total_c += c
        item["resolved_paths"] = resolved
        item["bytes"] = total_b
        item["count"] = total_c
        return item

    safe_results: List[dict] = []
    info_results: List[dict] = []

    with ThreadPoolExecutor(max_workers=8) as pool:
        f_safe = [pool.submit(measure_safe, s) for s in safe_specs]
        f_info = [pool.submit(measure_info, s) for s in info_specs]
        for f in f_safe:
            safe_results.append(f.result())
        for f in f_info:
            info_results.append(f.result())

    safe_results.sort(key=lambda x: x["bytes"], reverse=True)
    for idx, item in enumerate(safe_results, 1):
        item["id"] = idx

    info_results = [r for r in info_results if r["bytes"] >= 10 * 1024 * 1024]
    info_results.sort(key=lambda x: x["bytes"], reverse=True)
    return safe_results, info_results


def _delete_path_contents(path: str, min_age_hours: float = 0.0) -> Tuple[int, int, int]:
    freed = 0
    deleted = 0
    skipped = 0
    cutoff = (time.time() - min_age_hours * 3600.0) if min_age_hours > 0 else 0.0

    if not os.path.exists(path):
        return 0, 0, 0

    if os.path.isfile(path):
        try:
            st = os.stat(path)
            if cutoff and st.st_mtime > cutoff:
                return 0, 0, 1
            os.remove(path)
            return st.st_size, 1, 0
        except OSError:
            return 0, 0, 1

    for root, dirs, files in os.walk(path, topdown=False, followlinks=False):
        for fname in files:
            fpath = os.path.join(root, fname)
            try:
                st = os.lstat(fpath)
                if cutoff and st.st_mtime > cutoff:
                    skipped += 1
                    continue
                os.remove(fpath)
                freed += st.st_size
                deleted += 1
            except OSError:
                skipped += 1

        for dname in dirs:
            dpath = os.path.join(root, dname)
            try:
                if os.path.islink(dpath):
                    continue
                os.rmdir(dpath)
            except OSError:
                pass

    return freed, deleted, skipped


def execute_cleanup(
    safe_targets: List[dict],
    selected_ids: Optional[List[int]],
    clean_all: bool,
    dry_run: bool,
    auto_yes: bool,
) -> None:
    non_empty = [t for t in safe_targets if t["bytes"] > 0]
    if not non_empty:
        console.print("[green]Безопасного мусора для очистки не найдено.[/green]")
        return

    render_cleanup_tables(safe_targets, [])

    if selected_ids:
        id_set = set(selected_ids)
        chosen = [t for t in non_empty if t["id"] in id_set]
    elif clean_all:
        chosen = non_empty
    elif dry_run:
        chosen = non_empty
    else:
        raw = console.input(
            "\n[bold yellow]Введите номера категорий через пробел (напр. 1 2 4), "
            "'all' для всех или Enter для отмены: [/bold yellow]"
        ).strip().lower()
        if not raw or raw in ("n", "no", "нет"):
            console.print("[dim]Очистка отменена.[/dim]")
            return
        if raw in ("all", "a", "все", "всё"):
            chosen = non_empty
        else:
            try:
                ids = {int(tok) for tok in raw.replace(",", " ").split()}
            except ValueError:
                console.print("[red]Некорректный ввод. Очистка отменена.[/red]")
                return
            chosen = [t for t in non_empty if t["id"] in ids]

    if not chosen:
        console.print("[yellow]Не выбрано ни одной непустой категории.[/yellow]")
        return

    est_bytes = sum(c["bytes"] for c in chosen)
    names_preview = "\n".join(f"  [{c['id']}] {r_escape(c['name'])} ({fmt_size(c['bytes'])})" for c in chosen)

    if dry_run:
        console.print(
            Panel(
                f"Будет очищено (~{fmt_size(est_bytes)}):\n{names_preview}",
                title="Режим --dry-run (ничего не удалено)",
                border_style="cyan",
            )
        )
        return

    if not auto_yes:
        ans = console.input(
            f"[bold red]Очистить выбранное ({len(chosen)} кат., ~{fmt_size(est_bytes)})? [y/N]: [/bold red]"
        ).strip().lower()
        if ans not in ("y", "yes", "д", "да"):
            console.print("[dim]Очистка отменена.[/dim]")
            return

    total_freed = 0
    total_deleted = 0
    total_skipped = 0

    with Progress(
        SpinnerColumn(),
        TextColumn("{task.description}"),
        TimeElapsedColumn(),
        console=console,
        transient=True,
    ) as progress:
        tid = progress.add_task("Очистка...", total=None)
        for target in chosen:
            progress.update(tid, description=f"Очистка: [bold]{r_escape(target['name'])} [/bold]...")
            if target["kind"] == "recycle_bin":
                before_b, before_c = query_recycle_bin(None)
                if empty_recycle_bin(None):
                    after_b, _ = query_recycle_bin(None)
                    total_freed += max(0, before_b - after_b)
                    total_deleted += before_c
                else:
                    total_skipped += 1
            else:
                for p in target["resolved_paths"]:
                    f_b, f_d, f_s = _delete_path_contents(p, min_age_hours=target["min_age"])
                    total_freed += f_b
                    total_deleted += f_d
                    total_skipped += f_s

    console.print(
        f"\n[bold green]Очистка завершена![/bold green] "
        f"Освобождено: [bold yellow]{fmt_size(total_freed)}[/bold yellow] "
        f"(удалено объектов: {total_deleted:,}, пропущено занятых/свежих: {total_skipped:,})."
    )
    if total_skipped > 0 and not is_admin():
        console.print("[dim]Совет: запуск терминала от имени Администратора позволяет очистить системные кэши и Windows\\Temp.[/dim]")


def execute_broken_cleanup(broken: List[dict], dry_run: bool, auto_yes: bool) -> None:
    if not broken:
        console.print("[green]Битых или недокачанных файлов не найдено.[/green]")
        return

    render_broken_table(broken, limit=len(broken))

    if dry_run:
        tot = sum(b["size"] for b in broken)
        console.print(f"[cyan]Режим --dry-run: найдено {len(broken)} объектов на {fmt_size(tot)}. Ничего не удалено.[/cyan]")
        return

    raw = "all" if auto_yes else console.input(
        "\n[bold yellow]Введите номера (#) битых файлов для удаления (напр. 1 2 3), "
        "'all' для всех или Enter для отмены: [/bold yellow]"
    ).strip().lower()

    if not raw or raw in ("n", "no", "нет"):
        console.print("[dim]Удаление отменено.[/dim]")
        return
    if raw in ("all", "a", "все", "всё"):
        chosen = broken
    else:
        try:
            ids = {int(tok) for tok in raw.replace(",", " ").split()}
        except ValueError:
            console.print("[red]Некорректный ввод.[/red]")
            return
        chosen = [b for b in broken if b["id"] in ids]

    if not chosen:
        return

    est = sum(c["size"] for c in chosen)
    if not auto_yes:
        ans = console.input(
            f"[bold red]Удалить выбранные битые/недокачанные файлы ({len(chosen)} шт., ~{fmt_size(est)})? [y/N]: [/bold red]"
        ).strip().lower()
        if ans not in ("y", "yes", "д", "да"):
            console.print("[dim]Отменено.[/dim]")
            return

    freed = 0
    deleted = 0
    errors: List[str] = []
    for item in chosen:
        for fpath in item["delete_paths"]:
            try:
                sz = os.path.getsize(fpath) if os.path.isfile(fpath) else 0
                os.remove(fpath)
                freed += sz
                deleted += 1
            except OSError as exc:
                errors.append(f"{fpath}: {exc}")

    console.print(
        f"\n[bold green]Готово![/bold green] Удалено файлов: {deleted}, освобождено: [bold yellow]{fmt_size(freed)}[/bold yellow]."
    )
    if errors:
        console.print(Panel("\n".join(r_escape(e) for e in errors), title="Не удалось удалить", border_style="red"))


# ============================================================================
# Улучшенная визуализация отчетов (v2: дерево + расширения + битые файлы)
# ============================================================================

def build_heavy_tree(res: ScanResult, min_branch_pct: float = 0.012, max_depth: int = 5) -> Tree:
    """
    Строит компактное дерево главных потребителей диска:
    - автоматически проваливается в тяжелые ветки до глубины max_depth;
    - схлопывает цепочки из одного доминирующего ребенка (>=96% родителя), убирая дубли.
    """
    children_map: Dict[Tuple[str, ...], List[Tuple[str, ...]]] = {}
    for key in res.dir_sizes:
        parent = key[:-1]
        children_map.setdefault(parent, []).append(key)

    min_branch_bytes = max(res.total_bytes * min_branch_pct, 500 * 1024 * 1024)
    root_label = Text.assemble(
        (res.root, "bold cyan"),
        ("  ", ""),
        (fmt_size(res.total_bytes), "bold yellow"),
        (f"  ({res.file_count:,} файлов)", "dim"),
    )
    root_tree = Tree(root_label)

    def add_children(node: Tree, parent_key: Tuple[str, ...], depth: int):
        if depth > max_depth:
            return
        kids = children_map.get(parent_key, [])
        if not kids:
            return
        kids_sorted = sorted(kids, key=lambda k: res.dir_sizes.get(k, 0), reverse=True)
        shown_count = 0
        for k in kids_sorted:
            sz = res.dir_sizes.get(k, 0)
            if depth == 1:
                if sz < max(res.total_bytes * 0.005, 100 * 1024 * 1024) or shown_count >= 12:
                    continue
            else:
                if sz < min_branch_bytes or shown_count >= 7:
                    continue

            cur_k = k
            label_parts = [cur_k[-1]]
            cur_depth = depth
            while cur_depth < max_depth:
                sub_kids = children_map.get(cur_k, [])
                if not sub_kids:
                    break
                best_sub = max(sub_kids, key=lambda x: res.dir_sizes.get(x, 0))
                best_sz = res.dir_sizes.get(best_sub, 0)
                if sz > 0 and (best_sz / sz) >= 0.96 and len(sub_kids) <= 3:
                    cur_k = best_sub
                    label_parts.append(cur_k[-1])
                    cur_depth += 1
                else:
                    break

            final_sz = res.dir_sizes.get(cur_k, sz)
            pct = (final_sz / res.total_bytes * 100.0) if res.total_bytes > 0 else 0.0
            f_cnt = res.dir_files.get(cur_k, 0)
            color = "bold red" if pct >= 20 else ("bold yellow" if pct >= 5 else "bold white")
            branch_label = Text.assemble(
                (os.sep.join(label_parts), color),
                ("  ", ""),
                (fmt_size(final_sz), "bold yellow"),
                (f"  ({pct:.1f}%)", "cyan"),
                (f"  {f_cnt:,} ф.", "dim"),
            )
            branch = node.add(branch_label)
            add_children(branch, cur_k, cur_depth + 1)
            shown_count += 1

    add_children(root_tree, (), 1)
    return root_tree


def render_broken_table(broken: List[dict], limit: int = 20) -> None:
    if not broken:
        console.print("[green]Битых или недокачанных файлов не обнаружено.[/green]")
        return

    total_wasted = sum(b["size"] for b in broken)
    shown = broken[:limit]
    t = Table(
        title=(
            f"Битые / недокачанные / обрывочные файлы ({len(broken)})  |  "
            f"Занимают: [bold red]{fmt_size(total_wasted)}[/bold red]"
        ),
        box=box.ROUNDED,
        expand=False,
        header_style="bold red",
    )
    t.add_column("#", justify="right", no_wrap=True)
    t.add_column("Размер", justify="right", style="bold yellow", no_wrap=True)
    t.add_column("Тип", style="magenta", no_wrap=True)
    t.add_column("Причина", style="cyan", max_width=40)
    t.add_column("Файл", style="white")

    for b in shown:
        t.add_row(
            str(b["id"]),
            fmt_size(b["size"]),
            r_escape(b["category"]),
            r_escape(b["reason"]),
            Text(b["path"]),
        )
    console.print(t)
    if len(broken) > limit:
        console.print(f"[dim]Показано {limit} из {len(broken)}. Полный список и удаление: disk-smi --broken --clean[/dim]")


def render_scan_report(res: ScanResult, top_n: int, min_size_mb: float) -> None:
    min_bytes = min_size_mb * 1024 * 1024
    speed = res.file_count / max(res.elapsed, 0.001)

    summary_parts = [
        ("Путь: ", ""),
        (res.root, "bold cyan"),
        ("  |  Локальный объем: ", ""),
        (fmt_size(res.total_bytes), "bold yellow"),
        (f"  |  Файлов: {res.file_count:,}  |  Папок: {res.dir_count:,}  |  Время: ", ""),
        (f"{res.elapsed:.2f} с", "bold green"),
        (f" ({speed:,.0f} файл/с)", ""),
    ]
    if res.cloud_bytes > 0:
        summary_parts.append((f"  |  Облачные (OneDrive): {fmt_size(res.cloud_bytes)}", "dim"))

    console.print(Panel(Text.assemble(*summary_parts), border_style="cyan", expand=False))

    # 1. Карта главных потребителей (дерево с авто-схлопыванием)
    console.print(
        Panel(
            build_heavy_tree(res),
            title="Карта главных потребителей (дерево с авто-схлопыванием)",
            border_style="magenta",
            expand=False,
        )
    )

    # 2. Распределение по типам файлов + расшифровка "Прочее"
    cats_sorted = sorted(res.categories.items(), key=lambda x: x[1][0], reverse=True)
    t_cats = Table(
        title="Распределение по типам файлов",
        box=box.ROUNDED,
        expand=False,
        header_style="bold green",
    )
    t_cats.add_column("Категория", style="bold white", no_wrap=True)
    t_cats.add_column("Файлов", justify="right", style="cyan", no_wrap=True)
    t_cats.add_column("Размер", justify="right", style="bold yellow", no_wrap=True)
    t_cats.add_column("Доля", justify="left", no_wrap=True)

    for cat_name, (c_bytes, c_cnt) in cats_sorted:
        if c_bytes < min_bytes:
            continue
        t_cats.add_row(r_escape(cat_name), f"{c_cnt:,}", fmt_size(c_bytes), usage_bar(c_bytes, res.total_bytes))
    console.print(t_cats)

    top_other = sorted(res.other_ext_stats.items(), key=lambda x: x[1][0], reverse=True)
    top_other = [(ext, vals) for ext, vals in top_other if vals[0] >= max(min_bytes, 50 * 1024 * 1024)]
    if top_other:
        other_parts = [
            f"[bold yellow]{r_escape(ext)}[/bold yellow] ({fmt_size(sz)}, {cnt:,} ф.)"
            for ext, (sz, cnt) in top_other[:10]
        ]
        console.print(
            Panel(
                "  |  ".join(other_parts),
                title="Что внутри категории «Прочее» (топ расширений)",
                border_style="dim",
                expand=False,
            )
        )

    # 3. Топ самых крупных отдельных файлов с датой изменения
    big_files = [(sz, p, mt) for sz, p, mt in res.top_files if sz >= min_bytes]
    if big_files:
        t_files = Table(
            title=f"Топ-{len(big_files)} самых крупных файлов",
            box=box.ROUNDED,
            expand=False,
            header_style="bold yellow",
        )
        t_files.add_column("Размер", justify="right", style="bold red", no_wrap=True)
        t_files.add_column("Изменен", justify="center", style="cyan", no_wrap=True)
        t_files.add_column("Файл", style="white")
        for sz, fpath, mt in big_files:
            t_files.add_row(fmt_size(sz), fmt_date(mt), Text(fpath))
        console.print(t_files)

    # 4. Найденные битые / недокачанные файлы
    if res.broken_files:
        render_broken_table(res.broken_files, limit=15)

    # Корректное сообщение про защищенные системные объекты
    if res.error_count > 0:
        if is_admin():
            console.print(
                f"[dim]Пропущено защищенных ядром/TrustedInstaller объектов: {res.error_count:,} "
                f"(например, System Volume Information).[/dim]"
            )
        else:
            console.print(
                f"[dim]Пропущено защищенных системных объектов (нет доступа): {res.error_count:,}. "
                f"Для полного учета запустите от имени Администратора.[/dim]"
            )


def render_cleanup_tables(safe_targets: List[dict], info_recs: List[dict]) -> None:
    total_safe = sum(t["bytes"] for t in safe_targets)

    t_safe = Table(
        title=f"Что можно безопасно почистить  |  Всего: [bold green]{fmt_size(total_safe)}[/bold green]",
        box=box.ROUNDED,
        expand=False,
        header_style="bold green",
    )
    t_safe.add_column("#", justify="right", no_wrap=True)
    t_safe.add_column("Категория", style="bold white")
    t_safe.add_column("Размер", justify="right", style="bold yellow", no_wrap=True)
    t_safe.add_column("Файлов", justify="right", style="cyan", no_wrap=True)
    t_safe.add_column("Примечание", style="dim")

    for t in safe_targets:
        if t["bytes"] == 0 and t["count"] == 0:
            continue
        adm = " [red](Admin)[/red]" if t["admin"] and not is_admin() else ""
        t_safe.add_row(
            str(t["id"]),
            r_escape(t["name"]) + adm,
            fmt_size(t["bytes"]),
            f"{t['count']:,}",
            r_escape(t["note"]),
        )
    console.print(t_safe)

    if info_recs:
        t_info = Table(
            title="Крупные объекты для ручной проверки (НЕ удаляются автоматически)",
            box=box.ROUNDED,
            expand=False,
            header_style="bold yellow",
        )
        t_info.add_column("Объект", style="bold white")
        t_info.add_column("Размер", justify="right", style="bold red", no_wrap=True)
        t_info.add_column("Рекомендация", style="cyan")
        for r in info_recs:
            t_info.add_row(r_escape(r["name"]), fmt_size(r["bytes"]), r_escape(r["hint"]))
        console.print(t_info)


# ============================================================================
# CLI
# ============================================================================

def main():
    parser = argparse.ArgumentParser(
        prog="disk-smi",
        description="Быстрый сканер накопителей, менеджер полного удаления программ, поиск битых файлов и очистка.",
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Диск или папка для глубокого сканирования (напр. C:\\ или D:\\Games)",
    )
    parser.add_argument("-v", "--version", action="version", version=f"%(prog)s {__version__}")

    parser.add_argument("--scan-all", action="store_true", help="Просканировать все локальные диски целиком")
    parser.add_argument("--junk", action="store_true", help="Показать только аудит мусора и рекомендации по очистке")
    parser.add_argument("--clean", action="store_true", help="Запустить безопасную очистку (кэшей или битых файлов с --broken)")
    parser.add_argument("--apps", action="store_true", help="Показать установленные программы с полным размером (+ AppData)")
    parser.add_argument("--all-apps", action="store_true", help="С --apps: показать все программы без обрезки по --top")
    parser.add_argument("--filter", type=str, default=None, help="С --apps: фильтр по названию программы")
    parser.add_argument(
        "--uninstall",
        nargs="?",
        const="",
        default=None,
        metavar="TARGET",
        help="Полное удаление программы (номер # или часть названия) со всеми связанными файлами и хвостами",
    )
    parser.add_argument(
        "--broken",
        action="store_true",
        help="Поиск битых, усеченных и недокачанных файлов (.aria2, .part, .crdownload, битые safetensors/gguf/zip/7z)",
    )
    parser.add_argument("--no-integrity", action="store_true", help="Отключить проверку заголовков файлов при сканировании")
    parser.add_argument(
        "--optimize",
        action="store_true",
        help="Умная оптимизация накопителей (SSD -> TRIM, HDD -> дефрагментация, USB/FAT -> пропуск)",
    )
    parser.add_argument(
        "--frag",
        action="store_true",
        help="Аудит фрагментации крупных файлов через NTFS FSCTL_GET_RETRIEVAL_POINTERS (только чтение)",
    )
    parser.add_argument(
        "--min-frag-size",
        type=float,
        default=100.0,
        help="Минимальный размер файла в MB для --frag (по умолч. 100)",
    )

    parser.add_argument("--all", dest="clean_all", action="store_true", help="С --clean: выбрать все безопасные категории")
    parser.add_argument("--only", nargs="+", type=int, metavar="ID", help="С --clean: очистить только указанные номера категорий")
    parser.add_argument("--dry-run", action="store_true", help="Предпросмотр без удаления")
    parser.add_argument("-y", "--yes", action="store_true", help="Не спрашивать подтверждение")
    parser.add_argument("--top", type=int, default=20, help="Количество строк в топах (по умолч. 20)")
    parser.add_argument("--depth", type=int, default=5, help="Глубина дерева папок (по умолч. 5)")
    parser.add_argument("--min-size", type=float, default=10.0, help="Минимальный порог в MB для показа (по умолч. 10)")
    parser.add_argument("--workers", type=int, default=12, help="Число потоков сканирования (по умолч. 12)")
    parser.add_argument("--skip-recent", type=float, default=1.0, help="Не трогать файлы в Temp моложе N часов (по умолч. 1.0)")

    args = parser.parse_args()

    # 1. Программы / Полное удаление
    if args.apps or args.uninstall is not None:
        if os.name != "nt":
            console.print("[red]Управление программами поддерживается только на Windows.[/red]")
            sys.exit(1)
        with console.status("Сканирование реестра, папок установки и связанных данных AppData/ProgramData..."):
            apps = collect_installed_apps(name_filter=args.filter)
        if args.uninstall is not None:
            run_full_uninstall(apps, args.uninstall or None, dry_run=args.dry_run)
        else:
            render_apps_table(apps, top_n=args.top, show_all=args.all_apps)
        return

    # 2. Специализированный режим поиска/очистки битых и недокачанных файлов
    if args.broken:
        targets: List[str] = []
        if args.path:
            tp = args.path + "\\" if (os.name == "nt" and len(args.path) == 2 and args.path[1] == ":") else args.path
            if not os.path.exists(tp):
                console.print(f"[red]Путь не найден: {r_escape(tp)}[/red]")
                sys.exit(1)
            targets = [tp]
        else:
            targets = [d["mount"] for d in get_drives_info()]

        all_broken: List[dict] = []
        for tpath in targets:
            res = fast_scan_path(
                tpath,
                max_depth=2,
                top_n=1,
                workers=args.workers,
                check_broken=True,
                deep_integrity=not args.no_integrity,
            )
            all_broken.extend(res.broken_files)

        all_broken.sort(key=lambda x: x["size"], reverse=True)
        for idx, b in enumerate(all_broken, 1):
            b["id"] = idx

        if args.clean:
            execute_broken_cleanup(all_broken, dry_run=args.dry_run, auto_yes=args.yes)
        else:
            render_broken_table(all_broken, limit=args.top if args.top else 50)
            if all_broken:
                console.print(
                    "[dim]Удалить выбранные битые/недокачанные файлы: "
                    "[bold]disk-smi --broken --clean[/bold] (или с указанием диска: [bold]disk-smi C:\\ --broken --clean[/bold])[/dim]"
                )
        return

    # 2.5. Умная оптимизация (TRIM/дефрагментация) и/или аудит фрагментации крупных файлов
    if args.optimize or args.frag:
        drives = get_drives_info()
        console.print(render_drives_table(drives))

        if args.frag:
            drives_by_letter = {d["mount"].rstrip("\\").upper(): d for d in drives}
            if args.path:
                tp = args.path + "\\" if (os.name == "nt" and len(args.path) == 2 and args.path[1] == ":") else args.path
                if not os.path.exists(tp):
                    console.print(f"[red]Путь не найден: {r_escape(tp)}[/red]")
                    sys.exit(1)
                frag_targets = [tp]
            else:
                frag_targets = [
                    d["mount"] for d in drives
                    if str(d.get("fstype", "")).upper() in ("NTFS", "REFS") and d.get("media_kind") not in ("usb", "network")
                ]
            run_fragmentation_audit(
                target_paths=frag_targets,
                drives_by_letter=drives_by_letter,
                min_size_mb=args.min_frag_size,
                top_n=args.top,
                workers=args.workers,
            )

        if args.optimize:
            run_smart_optimize(
                drives=drives,
                target_path=args.path,
                dry_run=args.dry_run,
                auto_yes=args.yes,
            )
        return

    # 3. Режим очистки системного мусора
    if args.clean:
        with console.status("Анализ категорий очистки..."):
            safe_targets, _ = build_cleanup_catalog(skip_recent_hours=args.skip_recent)
        execute_cleanup(
            safe_targets=safe_targets,
            selected_ids=args.only,
            clean_all=args.clean_all,
            dry_run=args.dry_run,
            auto_yes=args.yes,
        )
        return

    # 4. Сводка дисков
    if not args.junk:
        drives = get_drives_info()
        console.print(render_drives_table(drives))

    # 5. Глубокое сканирование
    if args.scan_all:
        drives = get_drives_info()
        for d in drives:
            res = fast_scan_path(
                d["mount"],
                max_depth=args.depth,
                top_n=args.top,
                workers=args.workers,
                check_broken=True,
                deep_integrity=not args.no_integrity,
            )
            render_scan_report(res, top_n=args.top, min_size_mb=args.min_size)
    elif args.path:
        target_path = args.path
        if os.name == "nt" and len(target_path) == 2 and target_path[1] == ":":
            target_path += "\\"
        if not os.path.exists(target_path):
            console.print(f"[red]Путь не найден: {r_escape(target_path)}[/red]")
            sys.exit(1)
        res = fast_scan_path(
            target_path,
            max_depth=args.depth,
            top_n=args.top,
            workers=args.workers,
            check_broken=True,
            deep_integrity=not args.no_integrity,
        )
        render_scan_report(res, top_n=args.top, min_size_mb=args.min_size)

    # 6. Быстрый аудит по умолчанию
    if args.junk or (not args.path and not args.scan_all):
        with console.status("Быстрый поиск кэшей, временных файлов и крупных объектов..."):
            safe_targets, info_recs = build_cleanup_catalog(skip_recent_hours=args.skip_recent)
        render_cleanup_tables(safe_targets, info_recs)
        console.print(
            "[dim]Команды: "
            "[bold]disk-smi C:\\[/bold] — дерево диска  |  "
            "[bold]disk-smi --apps[/bold] — программы и удаление  |  "
            "[bold]disk-smi --broken[/bold] — битые/недокачанные  |  "
            "[bold]disk-smi --optimize[/bold] — TRIM/дефраг  |  [bold]disk-smi --frag[/bold] — фрагментация  |  [bold]disk-smi --clean[/bold] — кэши[/dim]"
        )


if __name__ == "__main__":
    main()
