#!/bin/env python

import unittest
import subprocess
import os
import pathlib
from typing import Optional

BIN = pathlib.Path(os.environ.get("BIN")).absolute()
TEST_PATH = pathlib.Path(os.environ.get("TEST_PATH")).absolute()

def winterpose(lib: str,
               command: str,
               args: Optional[list[str]] = None,
               *,
               reverse: bool = False,
               follow: bool = False):
    if args is None:
        args = []

    cmd = [BIN, '-l', TEST_PATH / lib]
    if reverse:
        cmd += ['-r']
    if follow:
        cmd += ['-f']
    cmd += ['--', TEST_PATH / command, *args]

    subprocess.check_call(cmd)

class TestWinterpose(unittest.TestCase):
    def test_strcpy(self):
        winterpose('inject.dll', 'test_strcpy.exe')

    def test_strcpy_reverse(self):
        winterpose('inject.dll', 'test_strcpy.exe', reverse=True)

    def test_strcpy_follow(self):
        winterpose('inject.dll', 'test_strcpy.exe', follow=True)

    def test_strcpy_reverse_follow(self):
        winterpose('inject.dll', 'test_strcpy.exe', reverse=True, follow=True)

    def test_thread(self):
        winterpose('inject.dll', 'test_thread.exe')

    @unittest.expectedFailure
    def test_thread_reverse(self):
        winterpose('inject.dll', 'test_thread.exe', reverse=True)

    def test_thread_follow(self):
        winterpose('inject.dll', 'test_thread.exe', follow=True)

    @unittest.expectedFailure
    def test_thread_reverse_follow(self):
        winterpose('inject.dll', 'test_thread.exe', reverse=True, follow=True)

    @unittest.expectedFailure
    def test_fork_strcpy(self):
        winterpose('inject.dll', 'fork.exe', [TEST_PATH / 'test_strcpy.exe'])

    @unittest.expectedFailure
    def test_fork_strcpy_reverse(self):
        winterpose('inject.dll', 'fork.exe', [TEST_PATH / 'test_strcpy.exe'], reverse=True)

    def test_fork_strcpy_follow(self):
        winterpose('inject.dll', 'fork.exe', [TEST_PATH / 'test_strcpy.exe'], follow=True)

    def test_fork_strcpy_reverse_follow(self):
        winterpose('inject.dll', 'fork.exe', [TEST_PATH / 'test_strcpy.exe'], reverse=True, follow=True)

    @unittest.expectedFailure
    def test_fork_thread(self):
        winterpose('inject.dll', 'fork.exe', [TEST_PATH / 'test_thread.exe'])

    @unittest.expectedFailure
    def test_fork_thread_reverse(self):
        winterpose('inject.dll', 'fork.exe', [TEST_PATH / 'test_thread.exe'], reverse=True)

    def test_fork_thread_follow(self):
        winterpose('inject.dll', 'fork.exe', [TEST_PATH / 'test_thread.exe'], follow=True)

    @unittest.expectedFailure
    def test_fork_thread_reverse_follow(self):
        winterpose('inject.dll', 'fork.exe', [TEST_PATH / 'test_thread.exe'], reverse=True, follow=True)

if __name__ == '__main__':
    unittest.main()
