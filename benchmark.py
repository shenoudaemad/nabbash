#!/usr/bin/env python3
"""Run a reproducible offline recovery experiment. Requires Python, Pillow,
ReportLab, FFmpeg, and e2fsprogs. Only a newly created work directory is written."""
import hashlib
import json
import re
import random
import subprocess as sp
import sys
import time
import zipfile
from pathlib import Path
from PIL import Image, ImageDraw
from reportlab.pdfgen import canvas

VERSION = '0.1.0'
BLOCK = 4096
SIZE = 2**31


def call(*args, **kwargs):
    return sp.run([str(x) for x in args], check=True, **kwargs)


def sha(path):
    with path.open('rb') as f:
        sha = hashlib.sha256()
        for chunk in iter(lambda: f.read(65536), b''):
            sha.update(chunk)
        return sha.hexdigest()


def corpus(folder):
    rng = random.Random(1222)
    for i in range(4):
        for ext in ('jpg', 'png'):
            image = Image.new('RGB', (480, 320))
            draw = ImageDraw.Draw(image)
            schemes = [('#1d2844', '#4dd4aa'), ('#382248', '#f9b66b'),
                       ('#2a3845', '#fb7485'), ('#302c5a', '#8abfff')]
            bg, accent = schemes[i]
            draw.rectangle((0, 0, 480, 320), fill=bg)
            for _ in range(1150):
                x, y = rng.randrange(480), rng.randrange(320)
                color = tuple(rng.randrange(256) for _ in range(3))
                draw.rectangle((x, y, x+3, y+3), fill=color)
            draw.ellipse((170, 87, 310, 227), fill=accent)
            draw.rectangle((0, 271, 480, 320), fill=bg)
            draw.text((20, 282), f'NABBASH  /  {ext.upper()} FIXTURE {i+1:02}', fill='white')
            image.save(folder / f'{ext}-{i}.{ext}')
        pdf = canvas.Canvas(str(folder / f'pdf-{i}.pdf'), pageCompression=0, invariant=1)
        for page in range(4):
            for j in range(40):
                pdf.drawString(50, 780-j*17, f'Nabbash recovery fixture {i} / page {page} / line {j}')
            pdf.showPage()
        pdf.save()
        with zipfile.ZipFile(folder / f'zip-{i}.zip', 'w', zipfile.ZIP_DEFLATED) as z:
            item = zipfile.ZipInfo('fixture.bin', (2020, 1, 1, 0, 0, 0))
            z.writestr(item, rng.randbytes(38_000), compress_type=zipfile.ZIP_DEFLATED)
        call('ffmpeg', '-hide_banner', '-loglevel', 'error', '-f', 'lavfi', '-i',
             f'testsrc2=size=320x240:rate=12:duration={i+1}', '-c:v', 'mpeg4',
             '-threads', '1', '-movflags', '+faststart', folder / f'mp4-{i}.mp4')


def main(binary, work):
    work.mkdir()
    source = work / 'source'
    source.mkdir()
    corpus(source)
    img = work / 'deleted.ext4'
    with img.open('wb') as f:
        f.truncate(SIZE)
    call('mkfs.ext4', '-q', '-F', '-b', BLOCK, '-d', source, img)
    truth = []
    for p in sorted(source.iterdir()):
        stat = call('debugfs', '-R', f'stat /{p.name}', img, capture_output=True, text=True).stdout
        inode = int(re.search(r'Inode:\s+(\d+)', stat)[1])
        extent = re.search(r'\(0(?:-\d+)?\):(\d+)(?:-\d+)?', stat)
        if not extent:
            raise ValueError(f'No first extent: {p.name}')
        offset = int(extent[1]) * BLOCK
        # Verify the location against the original contents before deleting.
        with img.open('rb') as f:
            f.seek(offset)
            assert f.read(32) == p.read_bytes()[:32]
        truth.append(dict(name=p.name, inode=inode, offset=offset, sha256=sha(p), size=p.stat().st_size))
    commands = work / 'unlink.txt'
    commands.write_text(''.join(f'rm /{g["name"]}\n' for g in truth))
    call('debugfs', '-w', '-f', commands, img, capture_output=True)
    for g in truth:
        stat = call('debugfs', '-R', f'stat <{g["inode"]}>', img,
                    capture_output=True, text=True).stdout
        assert 'Links: 0' in stat and 'dtime:' in stat

    damaged = work / 'overwritten.ext4'
    call('cp', '--sparse=always', img, damaged)
    mutations = {'jpg-0.jpg': 0, 'pdf-0.pdf': 0, 'png-0.png': 1,
                 'zip-0.zip': 1, 'mp4-0.mp4': 1}
    with damaged.open('r+b') as f:
        for g in truth:
            if g['name'] in mutations:
                off = g['offset'] + BLOCK * mutations[g['name']]
                assert g['size'] >= off - g['offset'] + BLOCK
                f.seek(off)
                f.write(bytes([0xa5]) * BLOCK)

    measurements = []
    for scenario, image in [('deleted', img), ('overwritten', damaged)]:
        for mode in ('carve', 'undelete'):
            label = f'{scenario}-{mode}'
            output = work / label
            args = [mode, str(image.relative_to(work)), '-o', label, '--min-size', '1K']
            if mode == 'undelete':
                args += ['--no-names']
            start = time.perf_counter()
            run = call(binary, *args, cwd=work, capture_output=True, text=True)
            wall = time.perf_counter()-start
            (work / f'{label}.txt').write_text('$ nabbash ' + ' '.join(args) + '\n' + run.stderr + run.stdout)
            report = json.loads((output / 'report.json').read_text())
            key = 'inode' if mode == 'undelete' else 'offset'
            entries = {entry[key]: entry for entry in report['files']}
            assert len(entries) == len(report['files'])
            for e in entries.values():
                actual = output / e['path']
                assert actual.stat().st_size == e['size'] and sha(actual) == e['sha256']
            results = []
            for g in truth:
                hit = entries.pop(g[key], None)
                outcome = 'missing' if not hit else 'exact' if hit['sha256'] == g['sha256'] else 'damaged'
                results.append(dict(name=g['name'], outcome=outcome,
                                    output=hit['path'] if hit else None))
            m = dict(scenario=scenario, mode=mode, scan_s=report['elapsed_seconds'],
                     wall_s=round(wall, 4), extras=len(entries), results=results)
            m.update({key: sum(row['outcome'] == key for row in results)
                      for key in ('exact', 'damaged', 'missing')})
            measurements.append(m)
            print(label, {k: v for k, v in m.items() if k != 'results'}, flush=True)

    # Split a ZIP at a real structure boundary, with 4 KiB unrelated bytes
    # inserted immediately before the central directory. Preserve both fragments.
    orig = source / 'zip-1.zip'
    data = orig.read_bytes()
    eocd = data.rindex(b'PK\x05\x06')
    split = int.from_bytes(data[eocd+16:eocd+20], 'little')
    split_image = work / 'split.img'
    split_image.write_bytes(data[:split] + b'\xa5' * BLOCK + data[split:])
    call(binary, 'carve', 'split.img', '--types', 'zip', '-o', 'split-zip', cwd=work)
    rep = json.loads((work / 'split-zip/report.json').read_text())
    split_ok = any(sha(work/'split-zip'/e['path']) == sha(orig) and e['splices'] == 1
                   for e in rep['files'])
    print('split ZIP (4 KiB gap at central directory)', split_ok, flush=True)
    data = dict(version=VERSION, image_bytes=SIZE, block_bytes=BLOCK,
                overwrite_bytes=BLOCK * len(mutations), overwrite_files=mutations,
                truth=truth, measurements=measurements, split_zip_exact=split_ok,
                platform=call('uname', '-sm', capture_output=True, text=True).stdout.strip(),
                vcpu=len(__import__('os').sched_getaffinity(0)),
                e2fsprogs=call('mke2fs', '-V', capture_output=True, text=True).stderr.splitlines()[0])
    (work / 'results.json').write_text(json.dumps(data, indent=2) + '\n')


if __name__ == '__main__':
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
