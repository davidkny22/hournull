# Copyright 2026 David Kogan
# SPDX-License-Identifier: Apache-2.0

"""Terminate a Windows process tree even if its command file exits first."""

import ctypes
import sys
from collections.abc import Callable
from ctypes import wintypes


def attach(pid: int) -> Callable[[], None]:
    """Put a process in a Windows job and return a function that ends the job.

    That function ends the process and every process it started. Raise OSError if Windows refuses.
    """
    if sys.platform != "win32":
        raise OSError("Windows jobs require Windows.")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    handle = wintypes.HANDLE
    kernel.CreateJobObjectW.restype = kernel.OpenProcess.restype = handle
    kernel.AssignProcessToJobObject.argtypes = [handle, handle]
    kernel.TerminateJobObject.argtypes = [handle, wintypes.UINT]
    kernel.CloseHandle.argtypes = [handle]
    job = kernel.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    # Assignment requires PROCESS_SET_QUOTA and PROCESS_TERMINATE.
    child = kernel.OpenProcess(0x0100 | 0x0001, False, pid)
    try:
        if not child or not kernel.AssignProcessToJobObject(job, child):
            error = ctypes.get_last_error()
            kernel.CloseHandle(job)
            raise ctypes.WinError(error)
    finally:
        if child:
            kernel.CloseHandle(child)

    def stop() -> None:
        try:
            if not kernel.TerminateJobObject(job, 1):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            kernel.CloseHandle(job)

    return stop
