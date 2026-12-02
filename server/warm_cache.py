#!/usr/bin/env python3
"""サムネイルを前もって作っておく（初めて開くフォルダでも一覧がすぐ出るように）

使い方:
  nice -n 15 python3 warm_cache.py --root /Volumes/Family_ハードディスク [--cache ~/Library/Caches/AlbumServer] [--views]
  --views を付けると、写真を開いたときの表示用画像（長い辺2048画素）も作る（容量を使う）
元の写真・動画は読むだけで、書き換えない。作ったものはキャッシュのフォルダにだけ置く。
"""
import argparse, os, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from album_server import THUMB, VIEW, SKIP_DIRS, TRASH, kind_of, cache_path, make_thumb

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', required=True)
    ap.add_argument('--cache', default=os.path.expanduser('~/Library/Caches/AlbumServer'))
    ap.add_argument('--views', action='store_true')
    a = ap.parse_args()
    root = os.path.realpath(a.root)
    jobs = []
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if not x.startswith('.') and x not in SKIP_DIRS and x != TRASH)
        for f in sorted(files):
            if f.startswith('.'):
                continue
            k = kind_of(f)
            if k:
                jobs.append((os.path.realpath(os.path.join(d, f)), k))
    made = skip = fail = 0
    t0 = time.time()
    for i, (full, k) in enumerate(jobs, 1):
        sizes = [THUMB] + ([VIEW] if a.views and k == 'image' else [])
        for size in sizes:
            try:
                out = cache_path(a.cache, full, size)
            except OSError:
                fail += 1; continue
            if os.path.exists(out):
                skip += 1; continue
            if make_thumb(full, k, out, size): made += 1
            else: fail += 1
        if i % 200 == 0:
            print(f'{i}/{len(jobs)} 件目（作成 {made}・作成済み {skip}・失敗 {fail}）{int(time.time() - t0)}秒', flush=True)
    print(f'完了：{len(jobs)} 件（作成 {made}・作成済み {skip}・失敗 {fail}）{int(time.time() - t0)}秒', flush=True)

if __name__ == '__main__':
    main()
