"""Read-only USB AFC2 access through the installed libimobiledevice library."""

import ctypes as C
import ctypes.util
import os
from contextlib import contextmanager


class AFCError(RuntimeError):
    pass


class AFCUnavailable(AFCError):
    pass


def _library():
    candidates = [ctypes.util.find_library("imobiledevice-1.0"), "/opt/homebrew/lib/libimobiledevice-1.0.dylib", "/usr/local/lib/libimobiledevice-1.0.dylib"]
    for candidate in candidates:
        if not candidate:
            continue
        try:
            lib = C.CDLL(candidate)
            break
        except OSError:
            continue
    else:
        raise AFCUnavailable("libimobiledevice is unavailable; install it on the USB host.")
    ptr = C.c_void_p
    prototypes = {
        "idevice_new_with_options": [C.POINTER(ptr), C.c_char_p, C.c_int],
        "idevice_free": [ptr],
        "lockdownd_client_new_with_handshake": [ptr, C.POINTER(ptr), C.c_char_p],
        "lockdownd_client_free": [ptr],
        "lockdownd_start_service": [ptr, C.c_char_p, C.POINTER(ptr)],
        "lockdownd_service_descriptor_free": [ptr],
        "afc_client_new": [ptr, ptr, C.POINTER(ptr)],
        "afc_client_free": [ptr],
        "afc_get_file_info": [ptr, C.c_char_p, C.POINTER(C.POINTER(C.c_char_p))],
        "afc_dictionary_free": [C.POINTER(C.c_char_p)],
        "afc_file_open": [ptr, C.c_char_p, C.c_int, C.POINTER(C.c_uint64)],
        "afc_file_close": [ptr, C.c_uint64],
        "afc_file_seek": [ptr, C.c_uint64, C.c_int64, C.c_int],
        "afc_file_read": [ptr, C.c_uint64, ptr, C.c_uint32, C.POINTER(C.c_uint32)],
    }
    for name, args in prototypes.items():
        function = getattr(lib, name)
        function.argtypes = args
        function.restype = C.c_int
    return lib


def _check(code, operation):
    if code:
        raise AFCError(f"{operation} failed (libimobiledevice error {code})")


class AFCFile:
    def __init__(self, connection, handle, size):
        self.connection = connection
        self.handle = handle
        self.size = size
        self.position = 0

    def seek(self, position, whence=os.SEEK_SET):
        if whence == os.SEEK_CUR:
            position += self.position
        elif whence == os.SEEK_END:
            position += self.size
        elif whence != os.SEEK_SET:
            raise ValueError("Invalid seek mode")
        if not 0 <= position <= self.size:
            raise ValueError("File offset outside installed file")
        _check(self.connection.lib.afc_file_seek(self.connection.client, self.handle, position, os.SEEK_SET), "AFC seek")
        self.position = position
        return position

    def read(self, length=-1):
        remaining = self.size - self.position if length < 0 else min(length, self.size - self.position)
        parts = []
        while remaining:
            width = min(remaining, 1024 * 1024)
            buffer = C.create_string_buffer(width)
            count = C.c_uint32()
            code = self.connection.lib.afc_file_read(self.connection.client, self.handle, buffer, width, C.byref(count))
            if code == 14 and not count.value:  # AFC_E_END_OF_DATA
                break
            _check(code, "AFC read")
            if not count.value:
                break
            if count.value > width:
                raise AFCError("Invalid AFC read length")
            parts.append(buffer.raw[:count.value])
            self.position += count.value
            remaining -= count.value
        return b"".join(parts)


class AFCConnection:
    def __init__(self, lib, client):
        self.lib = lib
        self.client = client

    def stat(self, path):
        values = C.POINTER(C.c_char_p)()
        _check(self.lib.afc_get_file_info(self.client, path.encode(), C.byref(values)), "AFC file metadata")
        try:
            result = {}
            if values:
                for index in range(0, 256, 2):
                    if values[index] is None:
                        break
                    if values[index + 1] is None:
                        raise AFCError("Malformed AFC file metadata")
                    result[values[index].decode(errors="replace")] = values[index + 1].decode(errors="replace")
            return result
        finally:
            if values:
                self.lib.afc_dictionary_free(values)

    @contextmanager
    def open(self, path):
        info = self.stat(path)
        if info.get("st_ifmt") != "S_IFREG":
            raise AFCError("Installed path must be a regular file")
        size = int(info["st_size"])
        handle = C.c_uint64()
        _check(self.lib.afc_file_open(self.client, path.encode(), 1, C.byref(handle)), "AFC read-only open")
        try:
            yield AFCFile(self, handle, size)
        finally:
            self.lib.afc_file_close(self.client, handle)


@contextmanager
def open_afc2(udid):
    lib = _library()
    device, lockdown, service, client = (C.c_void_p() for _ in range(4))
    try:
        _check(lib.idevice_new_with_options(C.byref(device), udid.encode(), 2), "USB device lookup")
        _check(lib.lockdownd_client_new_with_handshake(device, C.byref(lockdown), b"illGoDeObThem"), "USB device trust handshake")
        code = lib.lockdownd_start_service(lockdown, b"com.apple.afc2", C.byref(service))
        if code:
            raise AFCUnavailable(f"The device does not expose the AFC2 filesystem service (lockdown error {code}). Installed package bytes are unavailable over this connection.")
        _check(lib.afc_client_new(device, service, C.byref(client)), "AFC2 connection")
        yield AFCConnection(lib, client)
    finally:
        if client:
            lib.afc_client_free(client)
        if service:
            lib.lockdownd_service_descriptor_free(service)
        if lockdown:
            lib.lockdownd_client_free(lockdown)
        if device:
            lib.idevice_free(device)
