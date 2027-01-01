"""Ghi dữ liệu xuống đĩa an toàn khi có nhiều thao tác cùng lúc."""
import json
import os
import threading
import time
from contextlib import contextmanager

try:
    import fcntl
except ImportError:  # Windows không có, khi đó chỉ khóa trong một tiến trình
    fcntl = None

_LOCK = threading.RLock()
_DEPTH = 0


def write_json(path, data):
    """Ghi ra tệp tạm rồi mới thay thế, nơi khác không bao giờ đọc phải tệp đang ghi dở."""
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp_path = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    for attempt in range(20):
        try:
            os.replace(tmp_path, path)
            return
        except PermissionError:  # Windows: tệp đang được đọc
            if attempt == 19:
                raise
            time.sleep(0.02)


@contextmanager
def exclusive(lock_path):
    """Mỗi lúc chỉ một luồng và một tiến trình được sửa trạng thái."""
    global _DEPTH
    with _LOCK:
        lock_file = None
        if fcntl and _DEPTH == 0:
            os.makedirs(os.path.dirname(lock_path) or ".", exist_ok=True)
            lock_file = open(lock_path, "w")
            fcntl.flock(lock_file, fcntl.LOCK_EX)
        _DEPTH += 1
        try:
            yield
        finally:
            _DEPTH -= 1
            if lock_file:
                lock_file.close()
