#!/usr/bin/env python3
"""웹 바이러스 검사기 (로컬 버전) 실행 파일.

    python3 wvd.py            화면 열기
    python3 wvd.py --help     명령 목록
"""
import os
import sys

if sys.version_info < (3, 9):
    sys.exit("Python 3.9 이상이 필요합니다.")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from wvd.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
