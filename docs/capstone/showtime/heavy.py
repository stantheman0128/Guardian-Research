#!/usr/bin/env python3
"""四個子代理各自要跑的重工作。都是真的在做事，份量固定，做完才停。

  build   編譯：把 Python 內建的原始碼一份一份編譯（吃處理器）
  search  找字：在一大包原始碼裡找關鍵字、數出現幾次（吃處理器和記憶體）
  backup  備份：複製大檔、逐位元核對，隔幾塊真的寫進磁碟再讀回來（吃記憶體和磁碟）
  db      資料庫：建表、寫入、建索引、查詢（吃處理器和磁碟）
python -I heavy.py build [--n 900]
"""
import argparse
import ctypes
import json
import mmap
import multiprocessing as mp
import os
import random
import re
import sqlite3
import sysconfig
import time
from pathlib import Path

KINDS = {"build": "編譯", "search": "找字", "backup": "備份", "db": "資料庫"}
HANDS, TAG, SLOTS, MIB = 5, "guardian-showtime", 64, 1 << 20
DONE, RUN, ALIVE, STOP, LOW, NEW = 0, 40, 50, 51, 52, 53       # 每種工作各 HANDS 格做完幾件；各一格是不是正在做；示範還開著；停止
SIZE = {"build": 2500, "search": 1500, "backup": 1500, "db": 450}   # 一批幾件：四種一起跑大約各一分多鐘
HOME = Path.home() / ".resource-sentinel" / "demo" / "showtime"


def board():
    return (ctypes.c_uint64 * SLOTS).from_buffer(mmap.mmap(-1, 8 * SLOTS, tagname=TAG))


def sources():
    return sorted(Path(sysconfig.get_paths()["stdlib"]).glob("*.py"))


def build(i):
    code = [(str(p), p.read_text(encoding="utf-8", errors="replace")) for p in sources() if p.stat().st_size > 20000]
    random.Random(i).shuffle(code)
    k = 0
    while True:
        size = 0
        while size < 160_000:                 # 一件＝編譯 160 KB 以上的原始碼
            name, text = code[k % len(code)]
            compile(text, name, "exec")
            size, k = size + len(text), k + 1
        yield


def search(i):
    text = b"".join(p.read_bytes() for p in sources())
    text = (text * (48 * MIB // len(text) + 1))[:48 * MIB]
    words, k = [b"def __init__", b"raise ValueError", b"import threading", b"TODO: guardian"], 0
    while True:
        copy = bytearray(text)                # 像把整包檔案重新載入一次
        copy.count(words[k % 4])
        len(re.findall(rb"\bclass (\w+)", copy[:MIB]))
        k += 1
        yield


def backup(i):
    n, k, path = 32 * MIB, 0, HOME / f"backup-{i}.bin"
    src, dst = ctypes.create_string_buffer(os.urandom(MIB) * 32, n), ctypes.create_string_buffer(n)
    same = ctypes.cdll.msvcrt.memcmp
    same.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t)
    try:
        while True:
            for _ in range(6):
                ctypes.memmove(dst, src, n)
                if same(dst, src, n):
                    raise SystemExit("核對失敗")
            if k % 8 == i:                    # 大約每 8 件寫一次 16 MiB，避免白白磨損 SSD
                with open(path, "wb", buffering=0) as f:
                    f.write(memoryview(dst)[:16 * MIB])
                    os.fsync(f.fileno())
            k += 1
            yield
    finally:
        path.unlink(missing_ok=True)


def db(i):
    path, rng, k = HOME / f"db-{i}.sqlite", random.Random(i), 0
    path.unlink(missing_ok=True)
    con = sqlite3.connect(path)
    try:
        while True:
            con.execute("drop table if exists log")
            con.execute("create table log(id integer primary key, who int, ms real, note text)")
            con.executemany("insert into log(who, ms, note) values(?,?,?)", ((rng.randrange(500), rng.random(), "x" * 80) for _ in range(40_000)))
            con.execute("create index by_who on log(who, ms)")
            con.commit()
            con.execute("select who, count(*), avg(ms) from log group by who order by 3 desc").fetchall()
            k += 1
            yield
    finally:
        con.close()
        for p in HOME.glob(f"db-{i}.sqlite*"):
            p.unlink(missing_ok=True)


def hand(kind, i, left, go):
    b, at = board(), list(KINDS).index(kind)
    job = globals()[kind](i)
    next(job)                                 # 先暖身，把資料準備好
    go.wait()
    low = 0
    while True:
        with left.get_lock():
            if left.value <= 0:
                break
            left.value -= 1
        if b[LOW] != low:                        # 對照用：只調低處理器順位，其他都不管
            low = b[LOW]
            ctypes.windll.kernel32.SetThreadPriority(ctypes.c_void_p(-2), -2 if low else 0)
        if b[STOP] or time.time() - b[ALIVE] > 15:   # 示範關掉了就停
            left.value = -1
            break
        try:
            next(job)
        except (MemoryError, sqlite3.OperationalError):     # 電腦暫時不給記憶體，等一下再做這件，不要整批收掉
            time.sleep(1)
            job = globals()[kind](i)
            continue
        b[DONE + at * HANDS + i] += 1
    job.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("kind", choices=KINDS)
    ap.add_argument("--n", type=int, default=0)
    ap.add_argument("--alone", action="store_true", help="不管示範有沒有開著（測試用）")
    a = ap.parse_args()
    b = board()
    if a.alone:
        b[ALIVE], b[STOP] = int(time.time()) + 3600, 0
    if time.time() - b[ALIVE] > 15:
        raise SystemExit("示範沒有開著，先執行 demo.py")
    HOME.mkdir(parents=True, exist_ok=True)
    a.n = a.n or SIZE[a.kind]
    left, go, at = mp.Value("i", a.n), mp.Event(), list(KINDS).index(a.kind)
    ps = [mp.Process(target=hand, args=(a.kind, i, left, go)) for i in range(HANDS)]
    for p in ps:
        p.start()
    t0, b[RUN + at] = time.time(), 1
    go.set()
    for p in ps:
        p.join()
    b[RUN + at] = 0
    if left.value < 0 or any(p.exitcode for p in ps):
        print("這一批沒做完，示範已經關掉")
        return
    s = time.time() - t0
    with open(HOME / "batches.jsonl", "a", encoding="utf-8") as f:
        f.write(json.dumps({"kind": a.kind, "start": t0, "end": t0 + s, "n": a.n}) + "\n")
    print(f"{KINDS[a.kind]}：{a.n} 件做完，花了 {s:.1f} 秒，平均每秒 {a.n / s:.1f} 件")


if __name__ == "__main__":
    main()
