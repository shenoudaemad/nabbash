//! nabbash — open-source recovery of deleted files from disk images.
//!
//! Two engines, one report:
//!   * carve     — find files by their content (JPEG/PNG/PDF/ZIP/MP4) with no
//!                 help from a filesystem, rebuilding split files where it can.
//!   * undelete  — read an ext2/3/4 image directly, find unlinked inodes that
//!                 were never reused, and rebuild the files they still point at.
//!
//! Everything is streamed: the image is read in 4 MiB windows and never mapped.

mod carve {
    //! Signature carving: find file headers by content, validate the structure,
    //! and stitch the pieces back together when a file is split across a gap.

    pub mod jpeg {
        //! JPEG carving by marker walk.
        //!
        //! Naive carvers look for the first FFD9 after the FFD8 header. That breaks on
        //! EXIF thumbnails (a whole small JPEG inside APP1) and on entropy-coded data
        //! that happens to contain the bytes FF D9. Walking the segment structure, and
        //! skipping over scan data the way a decoder does, avoids both. When the chain
        //! breaks we search ahead for the next plausible marker and splice, which is
        //! what lets a file that was split by a later write come back whole.

        use super::{CarveOut, Status};
        use crate::image::{Image, Window};

        const MAX_SPLICE_WINDOW: u64 = 4 * 1024 * 1024;
        const MAX_SPLICES: u32 = 64;
        const MAX_SCANS: u32 = 512;

        /// Markers allowed immediately after the SOI.
        pub fn is_start_marker(m: u8) -> bool {
            matches!(m,
                0x01 | 0xC0..=0xCF | 0xD8 | 0xD9 | 0xDA | 0xDB | 0xDD | 0xE0..=0xEF | 0xFE)
        }

        fn is_segment_marker(m: u8) -> bool {
            matches!(m, 0x01 | 0xC0..=0xCF | 0xDA | 0xDB | 0xDD | 0xE0..=0xEF | 0xFE)
        }

        pub fn carve(img: &Image, start: u64, end: u64, max_size: u64) -> Option<CarveOut> {
            let mut w = Window::new(img, 256 * 1024);
            {
                let hdr = w.get(start, 4)?;
                if hdr[0] != 0xFF || hdr[1] != 0xD8 || hdr[2] != 0xFF || !is_start_marker(hdr[3]) {
                    return None;
                }
            }
            let limit = end.min(start.saturating_add(max_size));
            let mut pos = start + 2;
            let mut seg_start = start;
            let mut segments: Vec<(u64, u64)> = Vec::new();
            let mut splices = 0u32;
            let mut scans = 0u32;
            let mut notes: Vec<String> = Vec::new();

            loop {
                if pos + 2 > limit {
                    segments.push((seg_start, pos - seg_start));
                    notes.push("no EOI before end of data".to_string());
                    return Some(CarveOut {
                        segments,
                        status: Status::Truncated,
                        splices,
                        notes,
                    });
                }
                let (b0, b1) = {
                    let b = w.get(pos, 2)?;
                    (b[0], b[1])
                };
                let mut resync = false;
                if b0 != 0xFF {
                    resync = true;
                } else {
                    match b1 {
                        0xD9 => {
                            let p = pos + 2;
                            segments.push((seg_start, p - seg_start));
                            let status = if splices > 0 || !notes.is_empty() {
                                Status::Repaired
                            } else {
                                Status::Valid
                            };
                            return Some(CarveOut {
                                segments,
                                status,
                                splices,
                                notes,
                            });
                        }
                        0xD8 => pos += 2,
                        0x01 | 0xD0..=0xD7 => pos += 2,
                        0x00 | 0xFF => resync = true,
                        m if is_segment_marker(m) => {
                            let len = {
                                let lb = w.get(pos + 2, 2)?;
                                u16::from_be_bytes([lb[0], lb[1]]) as u64
                            };
                            if len < 2 {
                                resync = true;
                            } else {
                                let seg_end = pos + 2 + len;
                                if seg_end > limit {
                                    segments.push((seg_start, limit - seg_start));
                                    notes.push(
                                        "segment length runs past the available data".to_string(),
                                    );
                                    return Some(CarveOut {
                                        segments,
                                        status: Status::Truncated,
                                        splices,
                                        notes,
                                    });
                                }
                                if m == 0xDA {
                                    scans += 1;
                                    if scans > MAX_SCANS {
                                        segments.push((seg_start, seg_end - seg_start));
                                        notes.push("too many scans".to_string());
                                        return Some(CarveOut {
                                            segments,
                                            status: Status::Repaired,
                                            splices,
                                            notes,
                                        });
                                    }
                                    match find_entropy_end(&mut w, seg_end, limit) {
                                        Some(np) => pos = np,
                                        None => {
                                            segments.push((seg_start, limit - seg_start));
                                            notes.push(
                                                "scan data ran to the end of the available bytes"
                                                    .to_string(),
                                            );
                                            return Some(CarveOut {
                                                segments,
                                                status: Status::Truncated,
                                                splices,
                                                notes,
                                            });
                                        }
                                    }
                                } else {
                                    pos = seg_end;
                                }
                            }
                        }
                        _ => resync = true,
                    }
                }

                if resync {
                    if splices >= MAX_SPLICES {
                        segments.push((seg_start, pos - seg_start));
                        notes.push("too many splices".to_string());
                        return Some(CarveOut {
                            segments,
                            status: Status::Truncated,
                            splices,
                            notes,
                        });
                    }
                    let search_end = limit.min(pos + MAX_SPLICE_WINDOW);
                    match find_resync(&mut w, pos, search_end) {
                        Some(np) => {
                            let gap = np - pos;
                            segments.push((seg_start, pos - seg_start));
                            notes.push(format!("spliced over {} bytes at offset {}", gap, np));
                            seg_start = np;
                            pos = np;
                            splices += 1;
                        }
                        None => {
                            segments.push((seg_start, pos - seg_start));
                            notes.push("structure broke and no resync point was found".to_string());
                            return Some(CarveOut {
                                segments,
                                status: Status::Truncated,
                                splices,
                                notes,
                            });
                        }
                    }
                }
            }
        }

        /// Inside entropy-coded data, FF is stuffed as FF 00 and restart markers are
        /// FF D0-D7. Anything else after an FF is the next real marker.
        fn find_entropy_end(w: &mut Window, from: u64, limit: u64) -> Option<u64> {
            let mut p = from;
            loop {
                let ff = w.find_byte(p, limit, 0xFF)?;
                if ff + 1 >= limit {
                    return None;
                }
                let nx = {
                    let b = w.get(ff + 1, 1)?;
                    b[0]
                };
                if nx != 0x00 && nx != 0xFF && !(0xD0..=0xD7).contains(&nx) {
                    return Some(ff);
                }
                p = ff + 2;
            }
        }

        /// Find a plausible restart of the segment chain: an FF followed by a marker
        /// byte that can legally start a segment.
        fn find_resync(w: &mut Window, from: u64, to: u64) -> Option<u64> {
            let mut p = from + 1;
            while p + 4 <= to {
                let q = w.find_byte(p, to - 3, 0xFF)?;
                let (m, len) = {
                    let b = w.get(q, 4)?;
                    (b[1], u16::from_be_bytes([b[2], b[3]]))
                };
                if is_segment_marker(m) && len >= 2 {
                    return Some(q);
                }
                if m == 0xD9 {
                    return Some(q);
                }
                p = q + 1;
            }
            None
        }
    }
    pub mod mp4 {
        //! MP4 carving by walking the ISO-BMFF box tree.
        //!
        //! A box is a 32-bit big-endian size plus a 4-byte type, so a chain of boxes is
        //! self-describing: we follow it until it stops making sense, which gives an
        //! exact file length instead of a guess at the next header. A truncated box
        //! (usually an mdat whose data was partly overwritten) is handled by searching
        //! ahead for the next plausible top-level box and splicing.

        use super::{CarveOut, Status};
        use crate::image::{Image, Window};
        use crate::util::{be32, be64};

        const MAX_SPLICE_WINDOW: u64 = 8 * 1024 * 1024;
        const MAX_SPLICES: u32 = 16;
        const MAX_BOXES: u32 = 100_000;

        fn known_box(t: &[u8]) -> bool {
            const KNOWN: [&[u8; 4]; 44] = [
                b"ftyp", b"moov", b"mdat", b"free", b"skip", b"wide", b"moof", b"mfra", b"meta",
                b"uuid", b"styp", b"sidx", b"ssix", b"prft", b"emsg", b"mvex", b"pdin", b"bloc",
                b"iods", b"udta", b"trak", b"mdia", b"minf", b"stbl", b"edts", b"dinf", b"dref",
                b"stsd", b"stts", b"stsc", b"stsz", b"stco", b"co64", b"ctts", b"mvhd", b"tkhd",
                b"mdhd", b"hdlr", b"vmhd", b"smhd", b"stss", b"elst", b"mehd", b"trex",
            ];
            KNOWN.iter().any(|k| &k[..] == t)
        }

        fn plausible_type(t: &[u8]) -> bool {
            t.len() == 4
                && t.iter()
                    .all(|c| c.is_ascii_alphanumeric() || *c == b' ' || *c == b'-')
        }

        struct BoxHeader {
            size: u64,
            typ: [u8; 4],
            hdr_len: u64,
        }

        fn read_box(w: &mut Window, pos: u64, limit: u64) -> Option<BoxHeader> {
            if pos + 8 > limit {
                return None;
            }
            let (size32, typ) = {
                let b = w.get(pos, 8)?;
                (be32(&b[0..4]) as u64, [b[4], b[5], b[6], b[7]])
            };
            let mut hdr_len = 8u64;
            let mut size = size32;
            if size32 == 1 {
                let b = w.get(pos + 8, 8)?;
                size = be64(b);
                hdr_len = 16;
            }
            if size == 0 {
                return None;
            }
            if size < hdr_len {
                return None;
            }
            Some(BoxHeader { size, typ, hdr_len })
        }

        pub fn carve(img: &Image, start: u64, end: u64, max_size: u64) -> Option<CarveOut> {
            let mut w = Window::new(img, 512 * 1024);
            let limit = end.min(start.saturating_add(max_size));
            let first = read_box(&mut w, start, limit)?;
            if &first.typ != b"ftyp" {
                return None;
            }
            if first.size < 12 || first.size > 4096 {
                return None;
            }
            let mut pos = start;
            let mut seg_start = start;
            let mut segments: Vec<(u64, u64)> = Vec::new();
            let mut splices = 0u32;
            let mut notes: Vec<String> = Vec::new();
            let mut boxes = 0u32;
            let mut seen_moov = false;
            let mut seen_mdat = false;
            let mut seen_moof = false;
            let mut last_good = start;

            loop {
                if pos + 8 > limit {
                    break;
                }
                let h = match read_box(&mut w, pos, limit) {
                    Some(h) => h,
                    None => break,
                };
                if pos != start && &h.typ == b"ftyp" {
                    break;
                }
                let box_end = pos.checked_add(h.size)?;
                let plausible = known_box(&h.typ) || plausible_type(&h.typ);
                if !plausible {
                    break;
                }
                // An unknown box type is only trusted if it lands on another header.
                if !known_box(&h.typ) && box_end < limit {
                    match read_box(&mut w, box_end, limit) {
                        Some(next) if known_box(&next.typ) || plausible_type(&next.typ) => {}
                        _ => break,
                    }
                }
                if box_end > limit {
                    // Truncated final box: splice if a later header looks right.
                    let search_end = limit.min(pos + MAX_SPLICE_WINDOW);
                    let mut found = None;
                    let mut p = pos + h.hdr_len;
                    while p + 8 <= search_end {
                        if let Some(nb) = read_box(&mut w, p, limit) {
                            if known_box(&nb.typ) && nb.size <= limit - p {
                                found = Some(p);
                                break;
                            }
                        }
                        p += 4;
                    }
                    if let (Some(np), true) = (found, splices < MAX_SPLICES) {
                        notes.push(format!(
                            "spliced over {} bytes inside a truncated '{}' box at offset {}",
                            np - pos,
                            String::from_utf8_lossy(&h.typ),
                            np
                        ));
                        segments.push((seg_start, pos - seg_start));
                        seg_start = np;
                        pos = np;
                        splices += 1;
                        continue;
                    }
                    break;
                }
                if &h.typ == b"moov" {
                    seen_moov = true;
                }
                if &h.typ == b"mdat" {
                    seen_mdat = true;
                }
                if &h.typ == b"moof" {
                    seen_moof = true;
                }
                pos += h.size;
                last_good = pos;
                boxes += 1;
                if boxes > MAX_BOXES {
                    notes.push("box count limit reached".to_string());
                    break;
                }
            }

            if last_good == start {
                return None;
            }
            let complete = pos == last_good && (pos >= limit || pos + 8 > limit);
            let _ = complete;
            segments.push((seg_start, last_good - seg_start));
            if !seen_moov && !seen_moof {
                notes.push("no moov/moof box: index is missing, playback may fail".to_string());
            }
            if !seen_mdat && !seen_moof {
                notes.push("no mdat box".to_string());
            }
            let status = if splices > 0 {
                Status::Repaired
            } else if seen_moov && (seen_mdat || seen_moof) {
                Status::Valid
            } else {
                Status::Truncated
            };
            Some(CarveOut {
                segments,
                status,
                splices,
                notes,
            })
        }
    }
    pub mod pdf {
        //! PDF carving: header to %%EOF, with a sanity check on the trailer.

        use super::{CarveOut, Status};
        use crate::image::{Image, Window};

        pub fn carve(img: &Image, start: u64, end: u64, max_size: u64) -> Option<CarveOut> {
            let mut w = Window::new(img, 512 * 1024);
            {
                let h = w.get(start, 8)?;
                if &h[0..5] != b"%PDF-" {
                    return None;
                }
                // Version like 1.4 / 1.7 / 2.0; rejects random text starting with %PDF-
                if !h[5].is_ascii_digit() || h[6] != b'.' || !h[7].is_ascii_digit() {
                    return None;
                }
            }
            let limit = end.min(start.saturating_add(max_size));
            let mut notes: Vec<String> = Vec::new();

            match w.find_bytes(start + 5, limit, b"%%EOF") {
                Some(e) => {
                    let mut p = e + 5;
                    // Trailing EOL after %%EOF is part of the file in most writers.
                    for _ in 0..2 {
                        if p >= limit {
                            break;
                        }
                        let b = {
                            let s = w.get(p, 1)?;
                            s[0]
                        };
                        if b == b'\r' || b == b'\n' {
                            p += 1;
                        } else {
                            break;
                        }
                    }
                    let has_startxref = w.find_bytes(start, p, b"startxref").is_some();
                    let has_obj = w.find_bytes(start, p, b" obj").is_some();
                    if !has_startxref {
                        notes.push("no startxref before %%EOF".to_string());
                    }
                    if !has_obj {
                        notes.push("no indirect objects found".to_string());
                    }
                    let status = if has_startxref && has_obj {
                        Status::Valid
                    } else {
                        Status::Repaired
                    };
                    Some(CarveOut {
                        segments: vec![(start, p - start)],
                        status,
                        splices: 0,
                        notes,
                    })
                }
                None => {
                    // Only accept a header-less tail when the image itself ends here.
                    if limit >= end {
                        notes.push(
                            "no %%EOF: file appears cut off by the end of the image".to_string(),
                        );
                        Some(CarveOut {
                            segments: vec![(start, end - start)],
                            status: Status::Truncated,
                            splices: 0,
                            notes,
                        })
                    } else {
                        None
                    }
                }
            }
        }
    }
    pub mod png {
        //! PNG carving by chunk walk with CRC verification.
        //!
        //! Every chunk carries a CRC32 over its type and data, which makes validation
        //! nearly free and reliable: a carved PNG whose chunks all check out is the
        //! real thing, not a false positive. A damaged chunk is reported and the walk
        //! resynchronises on the next plausible chunk header.

        use super::{CarveOut, Status};
        use crate::crc32::Crc32;
        use crate::image::{Image, Window};
        use crate::util::be32;

        const SIG: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        const MAX_CHUNK: u64 = 64 * 1024 * 1024;
        const MAX_SPLICE_WINDOW: u64 = 4 * 1024 * 1024;
        const MAX_SPLICES: u32 = 64;

        fn is_chunk_type(t: &[u8]) -> bool {
            if t.len() != 4 {
                return false;
            }
            let known: [&[u8; 4]; 24] = [
                b"IHDR", b"PLTE", b"IDAT", b"IEND", b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"iCCP",
                b"sBIT", b"bKGD", b"hIST", b"pHYs", b"sPLT", b"tIME", b"tEXt", b"zTXt", b"iTXt",
                b"eXIf", b"acTL", b"fcTL", b"fdAT", b"cICP", b"mDCv",
            ];
            if known.iter().any(|k| &k[..] == t) {
                return true;
            }
            t.iter().all(|c| c.is_ascii_alphabetic())
        }

        pub fn carve(img: &Image, start: u64, end: u64, max_size: u64) -> Option<CarveOut> {
            let mut w = Window::new(img, 512 * 1024);
            {
                let s = w.get(start, 8)?;
                if s != &SIG[..] {
                    return None;
                }
            }
            let limit = end.min(start.saturating_add(max_size));
            let crc = Crc32::new();
            let mut pos = start + 8;
            let mut seg_start = start;
            let mut segments: Vec<(u64, u64)> = Vec::new();
            let mut splices = 0u32;
            let mut notes: Vec<String> = Vec::new();
            let mut bad_crc = 0u32;
            let mut first = true;
            let mut buf = vec![0u8; 256 * 1024];

            loop {
                if pos + 8 > limit {
                    segments.push((seg_start, pos - seg_start));
                    notes.push("no IEND before the end of the data".to_string());
                    return Some(CarveOut {
                        segments,
                        status: Status::Truncated,
                        splices,
                        notes,
                    });
                }
                let (len, typ) = {
                    let h = w.get(pos, 8)?;
                    (be32(&h[0..4]) as u64, [h[4], h[5], h[6], h[7]])
                };
                if first {
                    if &typ != b"IHDR" {
                        return None;
                    }
                    first = false;
                }
                if len > MAX_CHUNK || !is_chunk_type(&typ) {
                    match resync(&mut w, pos, limit.min(pos + MAX_SPLICE_WINDOW)) {
                        Some(np) if splices < MAX_SPLICES => {
                            notes.push(format!("spliced over {} bytes at offset {}", np - pos, np));
                            segments.push((seg_start, pos - seg_start));
                            seg_start = np;
                            pos = np;
                            splices += 1;
                            continue;
                        }
                        _ => {
                            segments.push((seg_start, pos - seg_start));
                            notes
                                .push("chunk header invalid and no resync point found".to_string());
                            return Some(CarveOut {
                                segments,
                                status: Status::Truncated,
                                splices,
                                notes,
                            });
                        }
                    }
                }
                let chunk_end = pos + 12 + len;
                if chunk_end > limit {
                    segments.push((seg_start, limit - seg_start));
                    notes.push("chunk runs past the available data".to_string());
                    return Some(CarveOut {
                        segments,
                        status: Status::Truncated,
                        splices,
                        notes,
                    });
                }
                let mut c = crc.update(0, &typ);
                let mut dpos = pos + 8;
                let mut remaining = len;
                while remaining > 0 {
                    let take = (remaining as usize).min(buf.len());
                    let got = img.read_at(dpos, &mut buf[..take]).ok()?;
                    if got == 0 {
                        break;
                    }
                    c = crc.update(c, &buf[..got]);
                    dpos += got as u64;
                    remaining -= got as u64;
                }
                let expect = {
                    let b = w.get(pos + 8 + len, 4)?;
                    be32(b)
                };
                if c != expect {
                    bad_crc += 1;
                    if bad_crc <= 4 {
                        notes.push(format!(
                            "CRC mismatch in chunk {} at offset {}",
                            String::from_utf8_lossy(&typ),
                            pos
                        ));
                    }
                }
                pos = chunk_end;
                if &typ == b"IEND" {
                    segments.push((seg_start, pos - seg_start));
                    let status = if bad_crc > 0 || splices > 0 {
                        Status::Repaired
                    } else {
                        Status::Valid
                    };
                    return Some(CarveOut {
                        segments,
                        status,
                        splices,
                        notes,
                    });
                }
            }
        }

        fn resync(w: &mut Window, from: u64, to: u64) -> Option<u64> {
            let mut p = from + 1;
            while p + 8 <= to {
                let (len, typ) = {
                    let h = w.get(p, 8)?;
                    (be32(&h[0..4]) as u64, [h[4], h[5], h[6], h[7]])
                };
                if is_chunk_type(&typ) && len <= MAX_CHUNK && p + 12 + len <= to {
                    return Some(p);
                }
                p += 1;
            }
            None
        }
    }
    pub mod zip {
        //! ZIP carving: local headers, then the central directory and the end record.
        //!
        //! The end-of-central-directory record is what proves the archive is complete,
        //! so a carved ZIP that reaches it with a consistent entry count is the whole
        //! archive. Deflated payloads are not decompressed here (no inflate in this
        //! build); integrity is judged by structure, and by CRC when the byte stream is
        //! compared against a known original.

        use super::{CarveOut, Status};
        use crate::image::{Image, Window};
        use crate::util::{le16, le32};

        const MAX_SPLICE_WINDOW: u64 = 8 * 1024 * 1024;
        const MAX_SPLICES: u32 = 32;
        const MAX_ENTRIES: u32 = 1_000_000;

        const SIG_LOCAL: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
        const SIG_CD: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];
        const SIG_EOCD: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
        const SIG_DD: [u8; 4] = [0x50, 0x4B, 0x07, 0x08];
        const SIG_Z64_EOCD: [u8; 4] = [0x50, 0x4B, 0x06, 0x06];

        fn sig_at(w: &mut Window, pos: u64) -> Option<[u8; 4]> {
            let b = w.get(pos, 4)?;
            Some([b[0], b[1], b[2], b[3]])
        }

        pub fn carve(img: &Image, start: u64, end: u64, max_size: u64) -> Option<CarveOut> {
            let mut w = Window::new(img, 512 * 1024);
            if sig_at(&mut w, start)? != SIG_LOCAL {
                return None;
            }
            let limit = end.min(start.saturating_add(max_size));
            let mut pos = start;
            let mut seg_start = start;
            let mut segments: Vec<(u64, u64)> = Vec::new();
            let mut splices = 0u32;
            let mut notes: Vec<String> = Vec::new();
            let mut local_entries = 0u32;
            let mut cd_entries = 0u32;

            loop {
                if pos + 4 > limit {
                    segments.push((seg_start, pos - seg_start));
                    notes.push("no end-of-central-directory record".to_string());
                    return Some(CarveOut {
                        segments,
                        status: Status::Truncated,
                        splices,
                        notes,
                    });
                }
                let sig = sig_at(&mut w, pos)?;
                if sig == SIG_LOCAL {
                    let (flags, csize, nlen, elen) = {
                        let b = w.get(pos, 30)?;
                        (
                            le16(&b[6..8]),
                            le32(&b[18..22]) as u64,
                            le16(&b[26..28]) as u64,
                            le16(&b[28..30]) as u64,
                        )
                    };
                    let data_start = pos + 30 + nlen + elen;
                    if data_start > limit {
                        segments.push((seg_start, limit - seg_start));
                        notes.push("local header runs past the data".to_string());
                        return Some(CarveOut {
                            segments,
                            status: Status::Truncated,
                            splices,
                            notes,
                        });
                    }
                    if flags & 0x08 != 0 && csize == 0 {
                        // sizes live in a data descriptor: hop to the next signature
                        match next_signature(&mut w, data_start, limit) {
                            Some(np) => pos = np,
                            None => {
                                segments.push((seg_start, limit - seg_start));
                                notes.push("no next entry after a streamed member".to_string());
                                return Some(CarveOut {
                                    segments,
                                    status: Status::Truncated,
                                    splices,
                                    notes,
                                });
                            }
                        }
                    } else {
                        let after = data_start + csize;
                        if after > limit {
                            segments.push((seg_start, limit - seg_start));
                            notes.push("member data runs past the available bytes".to_string());
                            return Some(CarveOut {
                                segments,
                                status: Status::Truncated,
                                splices,
                                notes,
                            });
                        }
                        pos = after;
                        if flags & 0x08 != 0 {
                            if let Some(s) = sig_at(&mut w, pos) {
                                if s == SIG_DD {
                                    pos += 16;
                                } else {
                                    pos += 12;
                                }
                            }
                        }
                    }
                    local_entries += 1;
                } else if sig == SIG_CD {
                    let (nlen, elen, clen) = {
                        let b = w.get(pos, 46)?;
                        (
                            le16(&b[28..30]) as u64,
                            le16(&b[30..32]) as u64,
                            le16(&b[32..34]) as u64,
                        )
                    };
                    let next = pos + 46 + nlen + elen + clen;
                    if next > limit {
                        segments.push((seg_start, limit - seg_start));
                        notes.push("central directory entry runs past the data".to_string());
                        return Some(CarveOut {
                            segments,
                            status: Status::Truncated,
                            splices,
                            notes,
                        });
                    }
                    cd_entries += 1;
                    pos = next;
                } else if sig == SIG_EOCD {
                    let comment = {
                        let b = w.get(pos, 22)?;
                        le16(&b[20..22]) as u64
                    };
                    let total = pos + 22 + comment;
                    if total > limit {
                        segments.push((seg_start, limit - seg_start));
                        notes.push("end record runs past the data".to_string());
                        return Some(CarveOut {
                            segments,
                            status: Status::Truncated,
                            splices,
                            notes,
                        });
                    }
                    segments.push((seg_start, total - seg_start));
                    if cd_entries == 0 && local_entries > 0 {
                        notes.push("end record found but no central directory".to_string());
                    }
                    if cd_entries != local_entries && local_entries > 0 {
                        notes.push(format!(
                            "central directory lists {} entries, {} local headers found",
                            cd_entries, local_entries
                        ));
                    }
                    let status =
                        if splices > 0 || (cd_entries != local_entries && local_entries > 0) {
                            Status::Repaired
                        } else {
                            Status::Valid
                        };
                    return Some(CarveOut {
                        segments,
                        status,
                        splices,
                        notes,
                    });
                } else if sig == SIG_Z64_EOCD {
                    let size = {
                        let b = w.get(pos + 4, 8)?;
                        crate::util::le64(b) as u64
                    };
                    pos = pos
                        .checked_add(12)?
                        .checked_add(size)
                        .filter(|&x| x <= limit)?;
                } else {
                    // Unknown signature: try to re-enter the chain further on.
                    if splices >= MAX_SPLICES {
                        segments.push((seg_start, pos - seg_start));
                        notes.push("too many splices".to_string());
                        return Some(CarveOut {
                            segments,
                            status: Status::Truncated,
                            splices,
                            notes,
                        });
                    }
                    let search_end = limit.min(pos + MAX_SPLICE_WINDOW);
                    match next_signature(&mut w, pos + 1, search_end) {
                        Some(np) => {
                            notes.push(format!("spliced over {} bytes at offset {}", np - pos, np));
                            segments.push((seg_start, pos - seg_start));
                            seg_start = np;
                            pos = np;
                            splices += 1;
                        }
                        None => {
                            segments.push((seg_start, pos - seg_start));
                            notes.push(
                                "archive structure broke and no resync point was found".to_string(),
                            );
                            return Some(CarveOut {
                                segments,
                                status: Status::Truncated,
                                splices,
                                notes,
                            });
                        }
                    }
                }
                if local_entries + cd_entries > MAX_ENTRIES {
                    segments.push((seg_start, pos - seg_start));
                    notes.push("entry count limit reached".to_string());
                    return Some(CarveOut {
                        segments,
                        status: Status::Repaired,
                        splices,
                        notes,
                    });
                }
            }
        }

        fn next_signature(w: &mut Window, from: u64, to: u64) -> Option<u64> {
            let mut p = from;
            while p + 4 <= to {
                let q = w.find_byte(p, to - 3, b'P')?;
                if let Some(s) = sig_at(w, q) {
                    if s == SIG_LOCAL
                        || s == SIG_CD
                        || s == SIG_EOCD
                        || s == SIG_DD
                        || s == SIG_Z64_EOCD
                    {
                        return Some(q);
                    }
                }
                p = q + 1;
            }
            None
        }
    }

    use crate::image::Image;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Kind {
        Jpeg,
        Png,
        Pdf,
        Zip,
        Mp4,
    }

    impl Kind {
        pub fn name(&self) -> &'static str {
            match self {
                Kind::Jpeg => "jpeg",
                Kind::Png => "png",
                Kind::Pdf => "pdf",
                Kind::Zip => "zip",
                Kind::Mp4 => "mp4",
            }
        }
        pub fn ext(&self) -> &'static str {
            match self {
                Kind::Jpeg => "jpg",
                Kind::Png => "png",
                Kind::Pdf => "pdf",
                Kind::Zip => "zip",
                Kind::Mp4 => "mp4",
            }
        }
        pub fn parse(s: &str) -> Option<Kind> {
            match s.trim().to_ascii_lowercase().as_str() {
                "jpeg" | "jpg" => Some(Kind::Jpeg),
                "png" => Some(Kind::Png),
                "pdf" => Some(Kind::Pdf),
                "zip" => Some(Kind::Zip),
                "mp4" | "mov" => Some(Kind::Mp4),
                _ => None,
            }
        }
        pub fn all() -> Vec<Kind> {
            vec![Kind::Jpeg, Kind::Png, Kind::Pdf, Kind::Zip, Kind::Mp4]
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Status {
        /// Structure parsed cleanly and the trailer was found.
        Valid,
        /// Recovered, but a chunk had to be re-synced or a checksum failed.
        Repaired,
        /// Cut off: the trailer was never found.
        Truncated,
    }

    impl Status {
        pub fn as_str(&self) -> &'static str {
            match self {
                Status::Valid => "valid",
                Status::Repaired => "repaired",
                Status::Truncated => "truncated",
            }
        }
    }

    pub struct CarveOut {
        /// Absolute (image-relative) source segments that make up the file, in order.
        pub segments: Vec<(u64, u64)>,
        pub status: Status,
        pub splices: u32,
        pub notes: Vec<String>,
    }

    impl CarveOut {
        pub fn len(&self) -> u64 {
            self.segments.iter().map(|s| s.1).sum()
        }
    }

    pub struct CarveHit {
        pub kind: Kind,
        pub offset: u64,
        pub out: CarveOut,
    }

    pub struct ScanOptions {
        pub types: Vec<Kind>,
        pub min_size: u64,
        pub max_size: u64,
        pub skip_carved: bool,
    }

    impl Default for ScanOptions {
        fn default() -> Self {
            ScanOptions {
                types: Kind::all(),
                min_size: 4096,
                max_size: 2 * 1024 * 1024 * 1024,
                skip_carved: true,
            }
        }
    }

    /// Does a file of this type start here?
    pub fn match_anchor(buf: &[u8]) -> Option<Kind> {
        if buf.len() >= 3 && buf[0] == 0xFF && buf[1] == 0xD8 && buf[2] == 0xFF {
            if buf.len() < 4 || jpeg::is_start_marker(buf[3]) {
                return Some(Kind::Jpeg);
            }
        }
        if buf.len() >= 8 && buf[0] == 0x89 && &buf[0..8] == b"\x89PNG\r\n\x1a\n" {
            return Some(Kind::Png);
        }
        if buf.len() >= 6 && &buf[0..5] == b"%PDF-" {
            return Some(Kind::Pdf);
        }
        if buf.len() >= 4 && &buf[0..4] == b"PK\x03\x04" {
            return Some(Kind::Zip);
        }
        if buf.len() >= 8 && &buf[4..8] == b"ftyp" {
            let size = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as u64;
            if size == 1 || (size >= 16 && size <= 4096) {
                return Some(Kind::Mp4);
            }
        }
        None
    }

    pub fn carve(kind: Kind, img: &Image, start: u64, end: u64, max_size: u64) -> Option<CarveOut> {
        match kind {
            Kind::Jpeg => jpeg::carve(img, start, end, max_size),
            Kind::Png => png::carve(img, start, end, max_size),
            Kind::Pdf => pdf::carve(img, start, end, max_size),
            Kind::Zip => zip::carve(img, start, end, max_size),
            Kind::Mp4 => mp4::carve(img, start, end, max_size),
        }
    }

    const CHUNK: usize = 4 * 1024 * 1024;
    const OVERLAP: usize = 64;

    /// Walk the image once and carve every recognised file. `cb` gets each hit and
    /// returns false to stop the scan.
    pub fn scan<F: FnMut(&CarveHit) -> bool>(img: &Image, opts: &ScanOptions, mut cb: F) -> u64 {
        let mut buf = vec![0u8; CHUNK + OVERLAP];
        let mut pos = 0u64;
        let mut hits = 0u64;
        'outer: while pos < img.len {
            let want = ((img.len - pos) as usize).min(CHUNK + OVERLAP);
            let got = match img.read_at(pos, &mut buf[..want]) {
                Ok(g) => g,
                Err(_) => break,
            };
            if got == 0 {
                break;
            }
            let scan_len = got.min(CHUNK);
            let mut i = 0usize;
            while i < scan_len {
                let head_end = got.min(i + 16);
                let kind = match_anchor(&buf[i..head_end]);
                if let Some(kind) = kind {
                    if opts.types.contains(&kind) {
                        let abs = pos + i as u64;
                        if let Some(out) = carve(kind, img, abs, img.len, opts.max_size) {
                            let len = out.len();
                            if len >= opts.min_size {
                                hits += 1;
                                let hit = CarveHit {
                                    kind,
                                    offset: abs,
                                    out,
                                };
                                if !cb(&hit) {
                                    break 'outer;
                                }
                                if opts.skip_carved && hit.out.status == Status::Valid && len > 0 {
                                    let next = abs + len;
                                    if next < pos + scan_len as u64 {
                                        i = (next - pos) as usize;
                                        continue;
                                    }
                                    pos = next;
                                    continue 'outer;
                                }
                            }
                        }
                    }
                }
                i += 1;
            }
            pos += scan_len as u64;
        }
        hits
    }
}
mod crc32 {
    //! CRC-32 (IEEE 802.3, the zlib/PNG polynomial), table driven.

    pub struct Crc32 {
        table: [u32; 256],
    }

    impl Crc32 {
        pub fn new() -> Self {
            let mut table = [0u32; 256];
            for i in 0..256u32 {
                let mut c = i;
                for _ in 0..8 {
                    c = if c & 1 != 0 {
                        0xEDB88320 ^ (c >> 1)
                    } else {
                        c >> 1
                    };
                }
                table[i as usize] = c;
            }
            Crc32 { table }
        }

        pub fn update(&self, crc: u32, data: &[u8]) -> u32 {
            let mut c = crc ^ 0xFFFF_FFFF;
            for &b in data {
                c = self.table[((c ^ b as u32) & 0xFF) as usize] ^ (c >> 8);
            }
            c ^ 0xFFFF_FFFF
        }

        pub fn checksum(&self, data: &[u8]) -> u32 {
            self.update(0, data)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn known_vectors() {
            let c = Crc32::new();
            assert_eq!(c.checksum(b""), 0);
            assert_eq!(c.checksum(b"123456789"), 0xCBF43926);
            assert_eq!(c.checksum(b"IEND"), 0xAE426082);
        }
    }
}
mod ext4 {
    //! Minimal ext2/ext3/ext4 reader focused on one job: find inodes that were
    //! unlinked but not yet reused, and rebuild the file data they still point at.
    //!
    //! Only the structures needed for that are implemented: superblock, group
    //! descriptor table, inodes, extent trees and the classic indirect block maps.
    //! The filesystem is never mounted and nothing is written.

    use crate::image::Image;
    use crate::util::{le16, le32, le64};
    use std::collections::HashMap;

    pub const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
    pub const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;

    #[derive(Clone, Debug)]
    pub struct Superblock {
        pub inodes_count: u32,
        pub blocks_count: u64,
        pub first_data_block: u32,
        pub block_size: u32,
        pub blocks_per_group: u32,
        pub inodes_per_group: u32,
        pub inode_size: u32,
        pub first_ino: u32,
        pub desc_size: u32,
        pub feature_incompat: u32,
        pub feature_compat: u32,
        pub feature_ro_compat: u32,
        pub volume_name: String,
        pub state: u16,
        pub rev_level: u32,
        pub creator_os: u32,
        pub mtime: u32,
        pub last_mounted: String,
    }

    impl Superblock {
        pub fn is_ext4(&self) -> bool {
            self.feature_incompat & 0x40 != 0 // EXTENTS
        }
        pub fn has_64bit(&self) -> bool {
            self.feature_incompat & 0x80 != 0
        }
        pub fn has_metadata_csum(&self) -> bool {
            self.feature_ro_compat & 0x400 != 0
        }
        pub fn is_clean(&self) -> bool {
            self.state & 0x1 != 0
        }
    }

    pub fn read_superblock(img: &Image) -> Option<Superblock> {
        let sb = img.read_vec(1024, 1024).ok()?;
        if sb.len() < 1024 || le16(&sb[0x38..0x3A]) != 0xEF53 {
            return None;
        }
        let log_block = le32(&sb[0x18..0x1C]);
        if log_block > 6 {
            return None;
        }
        let block_size = 1024u32 << log_block;
        let rev_level = le32(&sb[0x4C..0x50]);
        let inode_size = if rev_level == 0 {
            128
        } else {
            le16(&sb[0x58..0x5A]) as u32
        };
        let inode_size = if inode_size == 0 { 128 } else { inode_size };
        let desc_size = if le32(&sb[0x60..0x64]) & 0x80 != 0 {
            let d = le16(&sb[0xFE..0x100]) as u32;
            if d >= 32 {
                d
            } else {
                32
            }
        } else {
            32
        };
        let blocks_hi = if le32(&sb[0x60..0x64]) & 0x80 != 0 {
            le32(&sb[0x150..0x154]) as u64
        } else {
            0
        };
        let blocks_count = le32(&sb[0x04..0x08]) as u64 | (blocks_hi << 32);
        let name_raw = &sb[0x78..0x88];
        let name_end = name_raw
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(name_raw.len());
        let volume_name = String::from_utf8_lossy(&name_raw[..name_end]).to_string();
        let lm_raw = &sb[0xC8..0xE8];
        let lm_end = lm_raw.iter().position(|&b| b == 0).unwrap_or(lm_raw.len());
        Some(Superblock {
            inodes_count: le32(&sb[0x00..0x04]),
            blocks_count,
            first_data_block: le32(&sb[0x14..0x18]),
            block_size,
            blocks_per_group: le32(&sb[0x20..0x24]),
            inodes_per_group: le32(&sb[0x28..0x2C]),
            inode_size,
            first_ino: le32(&sb[0x54..0x58]),
            desc_size,
            feature_incompat: le32(&sb[0x60..0x64]),
            feature_ro_compat: le32(&sb[0x64..0x68]),
            feature_compat: le32(&sb[0x5C..0x60]),
            volume_name,
            state: le16(&sb[0x3A..0x3C]),
            rev_level,
            creator_os: le32(&sb[0x48..0x4C]),
            mtime: le32(&sb[0x2C..0x30]),
            last_mounted: String::from_utf8_lossy(&lm_raw[..lm_end]).to_string(),
        })
    }

    #[derive(Clone, Copy, Debug)]
    pub struct GroupDesc {
        pub inode_table: u64,
    }

    #[derive(Clone, Debug)]
    pub struct Inode {
        pub ino: u32,
        pub mode: u16,
        pub uid: u16,
        pub size: u64,
        pub links: u16,
        pub dtime: u32,
        pub ctime: u32,
        pub mtime: u32,
        pub crtime: u32,
        pub flags: u32,
        pub blocks: u64,
        pub block: [u8; 60],
        pub generation: u32,
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum InodeKind {
        File,
        Dir,
        Symlink,
        Other,
    }

    impl Inode {
        pub fn kind(&self) -> InodeKind {
            match self.mode & 0xF000 {
                0x8000 => InodeKind::File,
                0x4000 => InodeKind::Dir,
                0xA000 => InodeKind::Symlink,
                _ => InodeKind::Other,
            }
        }
        /// The signature of an unlinked inode: no links left, a deletion time
        /// stamped, and the mode still intact (the kernel/e2fsprogs keep it).
        pub fn is_deleted(&self) -> bool {
            self.links == 0 && self.dtime != 0 && self.mode != 0
        }
        pub fn uses_extents(&self) -> bool {
            self.flags & EXT4_EXTENTS_FL != 0
        }
        pub fn perm_string(&self) -> String {
            let kind = match self.kind() {
                InodeKind::File => '-',
                InodeKind::Dir => 'd',
                InodeKind::Symlink => 'l',
                InodeKind::Other => '?',
            };
            let mut s = String::new();
            s.push(kind);
            for shift in [6, 3, 0] {
                let bits = (self.mode >> shift) & 0b111;
                s.push(if bits & 4 != 0 { 'r' } else { '-' });
                s.push(if bits & 2 != 0 { 'w' } else { '-' });
                s.push(if bits & 1 != 0 { 'x' } else { '-' });
            }
            s
        }
    }

    #[derive(Clone, Copy, Debug)]
    pub enum Segment {
        /// (image offset, length) of real data
        Data(u64, u64),
        /// hole: emit `len` zero bytes
        Hole(u64),
    }

    pub struct Ext4<'a> {
        pub img: &'a Image,
        pub sb: Superblock,
        pub groups: Vec<GroupDesc>,
    }

    impl<'a> Ext4<'a> {
        pub fn open(img: &'a Image) -> Option<Ext4<'a>> {
            let sb = read_superblock(img)?;
            if sb.block_size < 1024 || sb.block_size > 65536 {
                return None;
            }
            if sb.inodes_per_group == 0 || sb.blocks_per_group == 0 {
                return None;
            }
            if sb.inode_size < 128
                || !sb.inode_size.is_power_of_two()
                || sb.inode_size > sb.block_size
                || sb.desc_size > sb.block_size
                || sb.blocks_count > img.len / sb.block_size as u64
                || sb.feature_incompat & 0x10 != 0
                || sb.feature_ro_compat & 0x200 != 0
            {
                return None;
            }
            let group_count = sb
                .blocks_count
                .checked_sub(sb.first_data_block as u64)?
                .div_ceil(sb.blocks_per_group as u64);
            let gdt_off = (sb.first_data_block as u64 + 1) * sb.block_size as u64;
            let need = group_count * sb.desc_size as u64;
            if need > 16 * 1024 * 1024 {
                return None;
            }
            let raw = img.read_vec(gdt_off, need as usize).ok()?;
            if raw.len() != need as usize {
                return None;
            }
            let mut groups = Vec::with_capacity(group_count as usize);
            for g in 0..group_count {
                let off = (g * sb.desc_size as u64) as usize;
                if off + 32 > raw.len() {
                    break;
                }
                let e = &raw[off..];
                let table_lo = le32(&e[8..12]) as u64;
                let table_hi = if sb.desc_size >= 64 && sb.has_64bit() {
                    le32(&e[0x28..0x2C]) as u64
                } else {
                    0
                };
                let table = table_lo | (table_hi << 32);
                let table_len = (sb.inodes_per_group as u64 * sb.inode_size as u64)
                    .div_ceil(sb.block_size as u64);
                if table == 0 || table.checked_add(table_len)? > sb.blocks_count {
                    return None;
                }
                groups.push(GroupDesc { inode_table: table });
            }
            if groups.is_empty() {
                return None;
            }
            Some(Ext4 { img, sb, groups })
        }

        pub fn group_count(&self) -> u32 {
            self.groups.len() as u32
        }

        fn inode_offset(&self, ino: u32) -> Option<u64> {
            if ino == 0 || ino > self.sb.inodes_count {
                return None;
            }
            let idx = (ino - 1) as u64;
            let group = (idx / self.sb.inodes_per_group as u64) as usize;
            let within = idx % self.sb.inodes_per_group as u64;
            let g = self.groups.get(group)?;
            Some(g.inode_table * self.sb.block_size as u64 + within * self.sb.inode_size as u64)
        }

        fn parse_inode(&self, ino: u32, raw: &[u8]) -> Option<Inode> {
            if raw.len() < 128 {
                return None;
            }
            let mut block = [0u8; 60];
            block.copy_from_slice(&raw[0x28..0x64]);
            let size_hi = le32(&raw[0x6C..0x70]) as u64;
            let size_lo = le32(&raw[0x04..0x08]) as u64;
            let crtime = if self.sb.inode_size > 128 && raw.len() >= 0x94 {
                le32(&raw[0x90..0x94])
            } else {
                0
            };
            Some(Inode {
                ino,
                mode: le16(&raw[0x00..0x02]),
                uid: le16(&raw[0x02..0x04]),
                size: size_lo | (size_hi << 32),
                links: le16(&raw[0x1A..0x1C]),
                dtime: le32(&raw[0x14..0x18]),
                ctime: le32(&raw[0x0C..0x10]),
                mtime: le32(&raw[0x10..0x14]),
                crtime,
                flags: le32(&raw[0x20..0x24]),
                blocks: le32(&raw[0x1C..0x20]) as u64,
                block,
                generation: le32(&raw[0x64..0x68]),
            })
        }

        /// Walk every inode slot in the filesystem, calling `f` for each valid one.
        pub fn for_each_inode<F: FnMut(&Inode)>(&self, mut f: F) -> u64 {
            let per_group = self.sb.inodes_per_group as u64;
            let isize_ = self.sb.inode_size as usize;
            let chunk_inodes = (1024 * 1024 / isize_).max(1);
            let mut seen = 0u64;
            for (gi, g) in self.groups.iter().enumerate() {
                let base = g.inode_table * self.sb.block_size as u64;
                let mut idx = 0u64;
                while idx < per_group {
                    let take = ((per_group - idx) as usize).min(chunk_inodes);
                    let off = base + idx * isize_ as u64;
                    let buf = match self.img.read_vec(off, take * isize_) {
                        Ok(b) => b,
                        Err(_) => break,
                    };
                    if buf.is_empty() {
                        break;
                    }
                    let mut i = 0usize;
                    while i + isize_ <= buf.len() {
                        let ino =
                            (gi as u64 * per_group + idx + i as u64 / isize_ as u64 + 1) as u32;
                        if let Some(inode) = self.parse_inode(ino, &buf[i..i + isize_]) {
                            seen += 1;
                            f(&inode);
                        }
                        i += isize_;
                    }
                    idx += take as u64;
                }
            }
            seen
        }

        /// Rebuild the data layout of an inode as a list of segments.
        pub fn data_segments(&self, inode: &Inode) -> Result<Vec<Segment>, String> {
            if inode.flags & 0x800 != 0 {
                return Err("encrypted inode unsupported".to_string());
            }
            if inode.size > self.img.len {
                return Err("implausible inode size".to_string());
            }
            if inode.flags & EXT4_INLINE_DATA_FL != 0 {
                return Err("inline-data file (small file stored inside the inode)".to_string());
            }
            let bs = self.sb.block_size as u64;
            let mut runs: Vec<(u64, u64, u64)> = Vec::new(); // (logical block, phys block, len blocks)
            if inode.uses_extents() {
                let mut budget = 4096u32;
                self.walk_extent_node(&inode.block, 0, &mut runs, &mut budget)?;
            } else {
                self.walk_indirect(&inode.block, &mut runs)?;
            }
            if runs.is_empty() {
                return Err("no block map left in the inode".to_string());
            }
            runs.sort_by_key(|r| r.0);
            let mut out = Vec::new();
            let mut expected = 0u64;
            for (logical, phys, len) in runs {
                if logical > expected {
                    out.push(Segment::Hole((logical - expected) * bs));
                }
                if phys == 0 && logical >= expected {
                    out.push(Segment::Hole(len * bs));
                    expected = logical + len;
                    continue;
                }
                if logical < expected {
                    return Err("overlapping extents".to_string());
                }
                out.push(Segment::Data(phys * bs, len * bs));
                expected = logical + len;
            }
            // Trim to the real file size.
            let mut remaining = inode.size;
            let mut trimmed = Vec::new();
            for seg in out {
                if remaining == 0 {
                    break;
                }
                match seg {
                    Segment::Data(off, len) => {
                        let take = len.min(remaining);
                        trimmed.push(Segment::Data(off, take));
                        remaining -= take;
                    }
                    Segment::Hole(len) => {
                        let take = len.min(remaining);
                        trimmed.push(Segment::Hole(take));
                        remaining -= take;
                    }
                }
            }
            if remaining > 0 {
                return Err(format!(
                    "block map covers {} bytes less than the inode size",
                    remaining
                ));
            }
            Ok(trimmed)
        }

        fn walk_extent_node(
            &self,
            node: &[u8],
            depth: u16,
            runs: &mut Vec<(u64, u64, u64)>,
            budget: &mut u32,
        ) -> Result<(), String> {
            if depth > 5 || node.len() < 12 {
                return Err("short extent node".to_string());
            }
            if le16(&node[0..2]) != 0xF30A {
                return Err("bad extent header magic".to_string());
            }
            let entries = le16(&node[2..4]) as usize;
            let node_depth = le16(&node[6..8]);
            if entries > 340 {
                return Err("extent header claims too many entries".to_string());
            }
            if node.len() < 12 + entries * 12 {
                return Err("extent entries overflow the node".to_string());
            }
            for i in 0..entries {
                if *budget == 0 {
                    return Err("extent tree too large".to_string());
                }
                *budget -= 1;
                let e = &node[12 + i * 12..12 + i * 12 + 12];
                if node_depth == 0 {
                    let logical = le32(&e[0..4]) as u64;
                    let raw_len = le16(&e[4..6]);
                    let start_hi = le16(&e[6..8]) as u64;
                    let start_lo = le32(&e[8..12]) as u64;
                    let phys = (start_hi << 32) | start_lo;
                    // ee_len > 32768 marks an unwritten (preallocated) extent
                    let len = if raw_len > 32768 {
                        (raw_len - 32768) as u64
                    } else {
                        raw_len as u64
                    };
                    if len == 0 {
                        continue;
                    }
                    if phys == 0 || phys + len > self.sb.blocks_count {
                        return Err("extent points outside filesystem".to_string());
                    }
                    runs.push((logical, if raw_len > 32768 { 0 } else { phys }, len));
                } else {
                    let _logical = le32(&e[0..4]) as u64;
                    let leaf_lo = le32(&e[4..8]) as u64;
                    let leaf_hi = le16(&e[8..10]) as u64;
                    let child = (leaf_hi << 32) | leaf_lo;
                    if child == 0 || child >= self.sb.blocks_count {
                        continue;
                    }
                    let off = child * self.sb.block_size as u64;
                    let block = self
                        .img
                        .read_vec(off, self.sb.block_size as usize)
                        .map_err(|e| format!("read extent node: {}", e))?;
                    self.walk_extent_node(&block, depth + 1, runs, budget)?;
                }
            }
            Ok(())
        }

        fn walk_indirect(
            &self,
            block: &[u8; 60],
            runs: &mut Vec<(u64, u64, u64)>,
        ) -> Result<(), String> {
            let bs = self.sb.block_size as u64;
            let per_block = bs / 4;
            let ptr = |b: &[u8], i: usize| le32(&b[i * 4..i * 4 + 4]) as u64;
            // 12 direct blocks
            for i in 0..12 {
                let p = ptr(block, i);
                if p != 0 && p < self.sb.blocks_count {
                    push_run(runs, i as u64, p, 1);
                }
            }
            // single, double, triple indirect
            for level in 1..=3usize {
                let p = ptr(block, 11 + level);
                if p == 0 || p >= self.sb.blocks_count {
                    continue;
                }
                let base_logical =
                    12 + (0..level - 1).map(|k| per_block.pow(k as u32)).sum::<u64>();
                self.walk_indirect_level(p, level, base_logical, per_block, runs, 0)?;
            }
            let _ = bs;
            Ok(())
        }

        fn walk_indirect_level(
            &self,
            blk: u64,
            level: usize,
            logical_base: u64,
            per_block: u64,
            runs: &mut Vec<(u64, u64, u64)>,
            depth: usize,
        ) -> Result<(), String> {
            if depth > 4 || blk == 0 || blk >= self.sb.blocks_count {
                return Ok(());
            }
            let buf = self
                .img
                .read_vec(blk * self.sb.block_size as u64, self.sb.block_size as usize)
                .map_err(|e| format!("read indirect block: {}", e))?;
            if buf.len() < self.sb.block_size as usize {
                return Ok(());
            }
            let n = per_block as usize;
            for i in 0..n {
                let p = le32(&buf[i * 4..i * 4 + 4]) as u64;
                if p == 0 || p >= self.sb.blocks_count {
                    continue;
                }
                if level == 1 {
                    let logical = logical_base + i as u64;
                    push_run(runs, logical, p, 1);
                } else {
                    let span = per_block.pow((level - 1) as u32);
                    let logical = logical_base + i as u64 * span;
                    self.walk_indirect_level(p, level - 1, logical, per_block, runs, depth + 1)?;
                }
            }
            Ok(())
        }

        /// Best-effort name recovery: old directory blocks often still hold the
        /// entry for a deleted inode. We read every block-sized window and parse
        /// anything that looks like an ext4 dir entry list.
        pub fn scan_dirents(
            &self,
            targets: &std::collections::HashSet<u32>,
        ) -> HashMap<u32, (String, u64)> {
            let mut found: HashMap<u32, (String, u64)> = HashMap::new();
            if targets.is_empty() {
                return found;
            }
            let bs = self.sb.block_size as usize;
            let chunk = 4 * 1024 * 1024;
            let mut pos = 0u64;
            while pos < self.img.len {
                let buf = match self.img.read_vec(pos, chunk) {
                    Ok(b) => b,
                    Err(_) => break,
                };
                if buf.is_empty() {
                    break;
                }
                let mut i = 0usize;
                while i + bs <= buf.len() {
                    let block = &buf[i..i + bs];
                    self.parse_dirent_block(block, targets, &mut found, pos + i as u64);
                    i += bs;
                }
                pos += buf.len() as u64;
            }
            found
        }

        fn parse_dirent_block(
            &self,
            block: &[u8],
            targets: &std::collections::HashSet<u32>,
            found: &mut HashMap<u32, (String, u64)>,
            block_off: u64,
        ) {
            let mut off = 0usize;
            let mut entries = 0usize;
            while off + 8 <= block.len() {
                let ino = le32(&block[off..off + 4]);
                let rec_len = le16(&block[off + 4..off + 6]) as usize;
                let name_len = block[off + 6] as usize;
                if rec_len < 8 || rec_len % 4 != 0 || off + rec_len > block.len() {
                    return;
                }
                if name_len > 255 || name_len + 8 > rec_len {
                    return;
                }
                if ino != 0 && name_len > 0 {
                    let name_bytes = &block[off + 8..off + 8 + name_len];
                    if name_bytes
                        .iter()
                        .all(|&c| c >= 0x20 && c != 0x2F && c < 0x7F)
                        && name_bytes != b"."
                        && name_bytes != b".."
                    {
                        let name = String::from_utf8_lossy(name_bytes).to_string();
                        if targets.contains(&ino) {
                            found
                                .entry(ino)
                                .or_insert_with(|| (name, block_off + off as u64));
                        }
                    }
                }
                entries += 1;
                off += rec_len;
            }
            let _ = entries;
        }
    }

    fn push_run(runs: &mut Vec<(u64, u64, u64)>, logical: u64, phys: u64, len: u64) {
        if let Some(last) = runs.last_mut() {
            if last.0 + last.2 == logical && last.1 + last.2 == phys {
                last.2 += len;
                return;
            }
        }
        runs.push((logical, phys, len));
    }
}
mod image {
    //! Block-oriented, chunked access to a disk image.
    //!
    //! Nothing here ever maps or reads the whole image: every read is a
    //! positioned `pread` into a caller-supplied buffer, and the `Window`
    //! keeps one small cache block for parsers that hop around a file.

    use crate::sha256::Sha256;
    use std::fs::File;
    use std::io::{self, Write};
    use std::os::unix::fs::FileExt;

    pub struct Image {
        file: File,
        pub path: String,
        /// Byte offset of the region we expose (partition start, usually 0).
        pub base: u64,
        /// Length of the exposed region.
        pub len: u64,
    }

    impl Image {
        pub fn open(path: &str, base: u64) -> io::Result<Image> {
            let file = File::open(path)?;
            let total = file.metadata()?.len();
            if base > total {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "offset {} is past the end of the image ({} bytes)",
                        base, total
                    ),
                ));
            }
            Ok(Image {
                file,
                path: path.to_string(),
                base,
                len: total - base,
            })
        }

        /// Read up to `buf.len()` bytes at `off` (relative to `base`).
        pub fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<usize> {
            if off >= self.len {
                return Ok(0);
            }
            let mut done = 0usize;
            while done < buf.len() {
                let rel = off + done as u64;
                if rel >= self.len {
                    break;
                }
                let abs = self.base + rel;
                let limit = done + (self.len - rel).min((buf.len() - done) as u64) as usize;
                match self.file.read_at(&mut buf[done..limit], abs) {
                    Ok(0) => break,
                    Ok(n) => done += n,
                    Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                }
            }
            Ok(done)
        }

        pub fn read_exact_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
            let n = self.read_at(off, buf)?;
            if n != buf.len() {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short read"));
            }
            Ok(())
        }

        pub fn read_vec(&self, off: u64, n: usize) -> io::Result<Vec<u8>> {
            let mut v = vec![0u8; n];
            let got = self.read_at(off, &mut v)?;
            v.truncate(got);
            Ok(v)
        }
    }

    /// A single cached block used by structure parsers.
    pub struct Window<'a> {
        img: &'a Image,
        buf: Vec<u8>,
        start: u64,
        len: usize,
        cap: usize,
    }

    impl<'a> Window<'a> {
        pub fn new(img: &'a Image, cap: usize) -> Self {
            Window {
                img,
                buf: Vec::with_capacity(cap),
                start: 0,
                len: 0,
                cap: cap.max(4096),
            }
        }

        /// Return `n` bytes at `pos`, or None if the image ends first.
        pub fn get(&mut self, pos: u64, n: usize) -> Option<&[u8]> {
            if n == 0 {
                return Some(&[]);
            }
            let inside = pos >= self.start && pos + n as u64 <= self.start + self.len as u64;
            if !inside && !self.load(pos, n) {
                return None;
            }
            let s = (pos - self.start) as usize;
            Some(&self.buf[s..s + n])
        }

        fn load(&mut self, pos: u64, n: usize) -> bool {
            if pos >= self.img.len {
                return false;
            }
            let want = self.cap.max(n);
            let avail = (self.img.len - pos) as usize;
            let take = want.min(avail);
            self.buf.clear();
            self.buf.resize(take, 0);
            let got = match self.img.read_at(pos, &mut self.buf) {
                Ok(g) => g,
                Err(_) => 0,
            };
            self.buf.truncate(got);
            self.start = pos;
            self.len = got;
            got >= n
        }

        /// Sequential single-byte search inside [from, to).
        pub fn find_byte(&mut self, from: u64, to: u64, b: u8) -> Option<u64> {
            let mut cur = from;
            while cur < to {
                let n = ((to - cur).min(self.cap as u64)) as usize;
                let consumed = {
                    let buf = self.get(cur, n)?;
                    match buf.iter().position(|&x| x == b) {
                        Some(i) => return Some(cur + i as u64),
                        None => buf.len(),
                    }
                };
                if consumed == 0 {
                    return None;
                }
                cur += consumed as u64;
            }
            None
        }

        /// Sequential multi-byte search inside [from, to). Overlapping chunks keep
        /// needles that straddle a cache block.
        pub fn find_bytes(&mut self, from: u64, to: u64, needle: &[u8]) -> Option<u64> {
            if needle.is_empty() || to <= from {
                return None;
            }
            let m = needle.len() as u64;
            let mut cur = from;
            while cur < to {
                let n = ((to - cur).min(self.cap as u64)) as usize;
                let (hit, consumed) = {
                    let buf = self.get(cur, n)?;
                    let mut found = None;
                    if buf.len() >= needle.len() {
                        for i in 0..=(buf.len() - needle.len()) {
                            if &buf[i..i + needle.len()] == needle {
                                found = Some(cur + i as u64);
                                break;
                            }
                        }
                    }
                    (found, buf.len())
                };
                if let Some(h) = hit {
                    return Some(h);
                }
                if consumed == 0 {
                    return None;
                }
                cur += (consumed as u64).saturating_sub(m - 1).max(1);
            }
            None
        }
    }

    /// Copy a list of (image offset, length) segments to `out`, hashing as we go.
    pub fn copy_segments(
        img: &Image,
        segments: &[(u64, u64)],
        out: &mut File,
        hasher: &mut Sha256,
    ) -> io::Result<u64> {
        let mut buf = vec![0u8; 1024 * 1024];
        let mut total = 0u64;
        for &(off, len) in segments {
            let mut done = 0u64;
            while done < len {
                let want = ((len - done).min(buf.len() as u64)) as usize;
                let got = img.read_at(off + done, &mut buf[..want])?;
                if got == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "image shortened during recovery",
                    ));
                }
                out.write_all(&buf[..got])?;
                hasher.update(&buf[..got]);
                done += got as u64;
                total += got as u64;
            }
        }
        Ok(total)
    }

    /// Write a fixed number of zero bytes (used for holes in sparse ext4 files).
    pub fn write_zeros(out: &mut File, hasher: &mut Sha256, mut n: u64) -> io::Result<()> {
        let zeros = vec![0u8; 64 * 1024];
        while n > 0 {
            let take = (n as usize).min(zeros.len());
            out.write_all(&zeros[..take])?;
            hasher.update(&zeros[..take]);
            n -= take as u64;
        }
        Ok(())
    }
}
mod partition {
    //! MBR and GPT partition table parsing, so `--partition 2` works on a whole
    //! disk image without the user having to compute an offset by hand.

    use crate::image::Image;
    use crate::util::{le16, le32, le64};

    #[derive(Clone, Debug)]
    pub struct Partition {
        pub index: u32,
        pub start: u64,
        pub sectors: u64,
        pub kind: String,
        pub label: String,
    }

    impl Partition {
        pub fn offset(&self) -> u64 {
            self.start * 512
        }
        pub fn len(&self) -> u64 {
            self.sectors * 512
        }
    }

    pub fn list(img: &Image) -> Vec<Partition> {
        let mut out = Vec::new();
        let mbr = match img.read_vec(0, 512) {
            Ok(v) if v.len() == 512 => v,
            _ => return out,
        };
        if mbr[510] != 0x55 || mbr[511] != 0xAA {
            return out;
        }

        let mut gpt_protective = false;
        for i in 0..4 {
            let e = &mbr[446 + i * 16..446 + (i + 1) * 16];
            if e[4] == 0xEE {
                gpt_protective = true;
            }
        }

        if gpt_protective {
            if let Some(parts) = parse_gpt(img) {
                if !parts.is_empty() {
                    return parts;
                }
            }
        }

        for i in 0..4 {
            let e = &mbr[446 + i * 16..446 + (i + 1) * 16];
            let ptype = e[4];
            if matches!(ptype, 0 | 0xee | 0x05 | 0x0f) {
                continue;
            }
            let start = le32(&e[8..12]) as u64;
            let sectors = le32(&e[12..16]) as u64;
            if start == 0 || sectors == 0 || start + sectors > img.len / 512 {
                continue;
            }
            out.push(Partition {
                index: (i + 1) as u32,
                start,
                sectors,
                kind: mbr_type_name(ptype),
                label: String::new(),
            });
        }
        out
    }

    fn parse_gpt(img: &Image) -> Option<Vec<Partition>> {
        let hdr = img.read_vec(512, 92).ok()?;
        if hdr.len() < 92 || &hdr[0..8] != b"EFI PART" {
            return None;
        }
        let entries_lba = le64(&hdr[72..80]);
        let count = le32(&hdr[80..84]) as u64;
        let entry_size = le32(&hdr[84..88]) as u64;
        if entry_size < 128 || entry_size > 4096 || count == 0 || count > 256 {
            return None;
        }
        let table_off = entries_lba.checked_mul(512)?;
        let total = (count * entry_size) as usize;
        if total > 1024 * 1024 {
            return None;
        }
        let table = img.read_vec(table_off, total).ok()?;
        let mut out = Vec::new();
        for i in 0..count {
            let off = (i * entry_size) as usize;
            if off + 128 > table.len() {
                break;
            }
            let e = &table[off..off + 128];
            let type_guid_zero = e[0..16].iter().all(|&b| b == 0);
            if type_guid_zero {
                continue;
            }
            let first = le64(&e[32..40]);
            let last = le64(&e[40..48]);
            let name_utf16 = &e[56..128];
            if first == 0 || last < first || last >= img.len / 512 {
                continue;
            }
            let label = utf16le_to_string(name_utf16);
            out.push(Partition {
                index: (i + 1) as u32,
                start: first,
                sectors: last.saturating_sub(first) + 1,
                kind: gpt_type_name(&e[0..16]),
                label,
            });
        }
        Some(out)
    }

    fn utf16le_to_string(raw: &[u8]) -> String {
        let mut units = Vec::new();
        for c in raw.chunks(2) {
            if c.len() < 2 {
                break;
            }
            let u = le16(c);
            if u == 0 {
                break;
            }
            units.push(u);
        }
        String::from_utf16_lossy(&units)
    }

    fn gpt_type_name(g: &[u8]) -> String {
        // Only the common Linux/EFI/Microsoft/Basic-data GUIDs, by their tail bytes.
        let tail = &g[0..16];
        let linux_data = [
            0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47,
            0x7D, 0xE4,
        ];
        let efi_system = [
            0xC1, 0x2A, 0x73, 0x28, 0xF8, 0x1F, 0x11, 0xD2, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E,
            0xC9, 0x3B,
        ];
        if tail == linux_data {
            "linux".to_string()
        } else if tail == efi_system {
            "efi".to_string()
        } else {
            "other".to_string()
        }
    }

    fn mbr_type_name(t: u8) -> String {
        match t {
            0x83 => "linux".to_string(),
            0x82 => "linux-swap".to_string(),
            0x8E => "linux-lvm".to_string(),
            0xFD => "linux-raid".to_string(),
            0x07 => "ntfs/exfat".to_string(),
            0x0B | 0x0C => "fat32".to_string(),
            0x05 | 0x0F => "extended".to_string(),
            other => format!("type-0x{:02x}", other),
        }
    }
}
mod report {
    //! JSON report writer (hand-rolled: nabbash has no dependencies).

    use crate::util::json_escape;
    use std::io::Write;

    pub struct FileEntry {
        pub id: u64,
        pub kind: String,
        pub method: String,
        pub offset: u64,
        pub size: u64,
        pub sha256: String,
        pub status: String,
        pub splices: u32,
        pub notes: Vec<String>,
        pub path: String,
        pub name: Option<String>,
        pub inode: Option<u32>,
        pub extents: Option<usize>,
    }

    pub struct Report {
        pub tool: String,
        pub version: String,
        pub mode: String,
        pub image_path: String,
        pub image_size: u64,
        pub image_offset: u64,
        pub partition: Option<u32>,
        pub started_at: String,
        pub elapsed_seconds: f64,
        pub bytes_scanned: u64,
        pub options: Vec<(String, String)>,
        pub files: Vec<FileEntry>,
        pub notes: Vec<String>,
    }

    impl Report {
        pub fn throughput_mib_s(&self) -> f64 {
            if self.elapsed_seconds <= 0.0 {
                0.0
            } else {
                self.bytes_scanned as f64 / (1024.0 * 1024.0) / self.elapsed_seconds
            }
        }

        pub fn counts(&self) -> (u64, u64, u64, u64, u64) {
            let mut valid = 0;
            let mut repaired = 0;
            let mut truncated = 0;
            let mut unverified = 0;
            let mut bytes = 0;
            for f in &self.files {
                match f.status.as_str() {
                    "valid" => valid += 1,
                    "repaired" => repaired += 1,
                    "unverified" => unverified += 1,
                    _ => truncated += 1,
                }
                bytes += f.size;
            }
            (valid, repaired, truncated, unverified, bytes)
        }

        pub fn to_json(&self) -> String {
            let mut s = String::new();
            s.push_str("{\n");
            s.push_str(&format!("  \"tool\": \"{}\",\n", json_escape(&self.tool)));
            s.push_str(&format!(
                "  \"version\": \"{}\",\n",
                json_escape(&self.version)
            ));
            s.push_str(&format!("  \"mode\": \"{}\",\n", json_escape(&self.mode)));
            s.push_str(&format!(
                "  \"image\": {{\"path\": \"{}\", \"size\": {}, \"offset\": {}, \"partition\": {}}},\n",
                json_escape(&self.image_path),
                self.image_size,
                self.image_offset,
                match self.partition {
                    Some(p) => p.to_string(),
                    None => "null".to_string(),
                }
            ));
            s.push_str(&format!(
                "  \"started_at\": \"{}\",\n  \"elapsed_seconds\": {:.3},\n  \"bytes_scanned\": {},\n  \"throughput_mib_s\": {:.1},\n",
                json_escape(&self.started_at),
                self.elapsed_seconds,
                self.bytes_scanned,
                self.throughput_mib_s()
            ));
            s.push_str("  \"options\": {");
            for (i, (k, v)) in self.options.iter().enumerate() {
                if i > 0 {
                    s.push_str(", ");
                }
                s.push_str(&format!("\"{}\": \"{}\"", json_escape(k), json_escape(v)));
            }
            s.push_str("},\n");

            let (valid, repaired, truncated, unverified, bytes) = self.counts();
            s.push_str(&format!(
                "  \"summary\": {{\"files\": {}, \"bytes\": {}, \"valid\": {}, \"repaired\": {}, \"truncated\": {}, \"unverified\": {}}},\n",
                self.files.len(),
                bytes,
                valid,
                repaired,
                truncated,
                unverified
            ));

            s.push_str("  \"files\": [\n");
            for (i, f) in self.files.iter().enumerate() {
                s.push_str("    {");
                s.push_str(&format!("\"id\": {}, ", f.id));
                s.push_str(&format!("\"type\": \"{}\", ", json_escape(&f.kind)));
                s.push_str(&format!("\"method\": \"{}\", ", json_escape(&f.method)));
                s.push_str(&format!("\"offset\": {}, ", f.offset));
                s.push_str(&format!("\"size\": {}, ", f.size));
                s.push_str(&format!("\"sha256\": \"{}\", ", f.sha256));
                s.push_str(&format!("\"status\": \"{}\", ", json_escape(&f.status)));
                s.push_str(&format!("\"splices\": {}, ", f.splices));
                s.push_str(&format!("\"path\": \"{}\", ", json_escape(&f.path)));
                match &f.name {
                    Some(n) => s.push_str(&format!("\"name\": \"{}\", ", json_escape(n))),
                    None => s.push_str("\"name\": null, "),
                }
                match f.inode {
                    Some(n) => s.push_str(&format!("\"inode\": {}, ", n)),
                    None => s.push_str("\"inode\": null, "),
                }
                match f.extents {
                    Some(n) => s.push_str(&format!("\"extents\": {}, ", n)),
                    None => s.push_str("\"extents\": null, "),
                }
                s.push_str("\"notes\": [");
                for (j, n) in f.notes.iter().enumerate() {
                    if j > 0 {
                        s.push_str(", ");
                    }
                    s.push_str(&format!("\"{}\"", json_escape(n)));
                }
                s.push(']');
                s.push('}');
                if i + 1 < self.files.len() {
                    s.push(',');
                }
                s.push('\n');
            }
            s.push_str("  ],\n");

            s.push_str("  \"notes\": [");
            for (i, n) in self.notes.iter().enumerate() {
                if i > 0 {
                    s.push_str(", ");
                }
                s.push_str(&format!("\"{}\"", json_escape(n)));
            }
            s.push_str("]\n}\n");
            s
        }

        pub fn write(&self, path: &str) -> std::io::Result<()> {
            let mut f = std::fs::File::options()
                .write(true)
                .create_new(true)
                .open(path)?;
            f.write_all(self.to_json().as_bytes())?;
            Ok(())
        }
    }

    /// UTC timestamp as `YYYY-MM-DDTHH:MM:SSZ`, computed from the system clock.
    pub fn utc_now_string() -> String {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0) as i64;
        let days = secs.div_euclid(86400);
        let rem = secs.rem_euclid(86400);
        let (y, m, d) = civil_from_days(days);
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            y,
            m,
            d,
            rem / 3600,
            (rem % 3600) / 60,
            rem % 60
        )
    }

    fn civil_from_days(z: i64) -> (i64, u32, u32) {
        let z = z + 719468;
        let era = if z >= 0 { z } else { z - 146096 } / 146097;
        let doe = (z - era * 146097) as u64;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let y = yoe as i64 + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
        let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
        (if m <= 2 { y + 1 } else { y }, m, d)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn dates() {
            assert_eq!(civil_from_days(0), (1970, 1, 1));
            assert_eq!(civil_from_days(19723), (2024, 1, 1));
        }
    }
}
mod sha256 {
    //! SHA-256 (FIPS 180-4), no external crates.

    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    pub struct Sha256 {
        state: [u32; 8],
        buf: [u8; 64],
        buflen: usize,
        total: u64,
    }

    impl Sha256 {
        pub fn new() -> Self {
            Sha256 {
                state: [
                    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
                    0x1f83d9ab, 0x5be0cd19,
                ],
                buf: [0u8; 64],
                buflen: 0,
                total: 0,
            }
        }

        pub fn update(&mut self, mut data: &[u8]) {
            self.total = self.total.wrapping_add(data.len() as u64);
            if self.buflen > 0 {
                let need = 64 - self.buflen;
                let take = need.min(data.len());
                self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
                self.buflen += take;
                data = &data[take..];
                if self.buflen == 64 {
                    let block = self.buf;
                    self.compress(&block);
                    self.buflen = 0;
                } else {
                    return;
                }
            }
            while data.len() >= 64 {
                let mut block = [0u8; 64];
                block.copy_from_slice(&data[..64]);
                self.compress(&block);
                data = &data[64..];
            }
            if !data.is_empty() {
                self.buf[..data.len()].copy_from_slice(data);
                self.buflen = data.len();
            }
        }

        pub fn finish(mut self) -> [u8; 32] {
            let bits = self.total.wrapping_mul(8);
            self.update(&[0x80]);
            while self.buflen != 56 {
                self.update(&[0x00]);
            }
            let mut lenbuf = [0u8; 8];
            lenbuf.copy_from_slice(&bits.to_be_bytes());
            self.update(&lenbuf);
            let mut out = [0u8; 32];
            for (i, w) in self.state.iter().enumerate() {
                out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
            }
            out
        }

        fn compress(&mut self, block: &[u8; 64]) {
            let mut w = [0u32; 64];
            for i in 0..16 {
                w[i] = u32::from_be_bytes([
                    block[i * 4],
                    block[i * 4 + 1],
                    block[i * 4 + 2],
                    block[i * 4 + 3],
                ]);
            }
            for i in 16..64 {
                let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
                let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16]
                    .wrapping_add(s0)
                    .wrapping_add(w[i - 7])
                    .wrapping_add(s1);
            }
            let mut a = self.state[0];
            let mut b = self.state[1];
            let mut c = self.state[2];
            let mut d = self.state[3];
            let mut e = self.state[4];
            let mut f = self.state[5];
            let mut g = self.state[6];
            let mut h = self.state[7];
            for i in 0..64 {
                let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
                let ch = (e & f) ^ ((!e) & g);
                let t1 = h
                    .wrapping_add(s1)
                    .wrapping_add(ch)
                    .wrapping_add(K[i])
                    .wrapping_add(w[i]);
                let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
                let maj = (a & b) ^ (a & c) ^ (b & c);
                let t2 = s0.wrapping_add(maj);
                h = g;
                g = f;
                f = e;
                e = d.wrapping_add(t1);
                d = c;
                c = b;
                b = a;
                a = t1.wrapping_add(t2);
            }
            self.state[0] = self.state[0].wrapping_add(a);
            self.state[1] = self.state[1].wrapping_add(b);
            self.state[2] = self.state[2].wrapping_add(c);
            self.state[3] = self.state[3].wrapping_add(d);
            self.state[4] = self.state[4].wrapping_add(e);
            self.state[5] = self.state[5].wrapping_add(f);
            self.state[6] = self.state[6].wrapping_add(g);
            self.state[7] = self.state[7].wrapping_add(h);
        }
    }

    pub fn hex(d: &[u8]) -> String {
        let mut s = String::with_capacity(d.len() * 2);
        for b in d {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }

    pub fn hash_bytes(data: &[u8]) -> String {
        let mut h = Sha256::new();
        h.update(data);
        hex(&h.finish())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn known_vectors() {
            assert_eq!(
                hash_bytes(b""),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            );
            assert_eq!(
                hash_bytes(b"abc"),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            );
            assert_eq!(
                hash_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
            );
        }
    }
}
mod util {
    //! Small helpers: JSON escaping, human sizes, time, hex.

    use std::time::Instant;

    pub fn json_escape(s: &str) -> String {
        let mut out = String::with_capacity(s.len() + 8);
        for ch in s.chars() {
            match ch {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out
    }

    pub fn human_bytes(n: u64) -> String {
        const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
        let mut v = n as f64;
        let mut i = 0;
        while v >= 1024.0 && i < UNITS.len() - 1 {
            v /= 1024.0;
            i += 1;
        }
        if i == 0 {
            format!("{} {}", n, UNITS[0])
        } else {
            format!("{:.2} {}", v, UNITS[i])
        }
    }

    pub struct Stopwatch {
        start: Instant,
    }

    impl Stopwatch {
        pub fn start() -> Self {
            Stopwatch {
                start: Instant::now(),
            }
        }
        pub fn secs(&self) -> f64 {
            self.start.elapsed().as_secs_f64()
        }
    }

    /// Parse a size with optional K/M/G suffix.
    pub fn parse_size(s: &str) -> Option<u64> {
        let s = s.trim();
        if s.is_empty() {
            return None;
        }
        let (num, mult) = match s.chars().last().unwrap().to_ascii_uppercase() {
            'K' => (&s[..s.len() - 1], 1024u64),
            'M' => (&s[..s.len() - 1], 1024 * 1024),
            'G' => (&s[..s.len() - 1], 1024 * 1024 * 1024),
            _ => (s, 1u64),
        };
        num.parse::<u64>().ok().and_then(|v| v.checked_mul(mult))
    }

    pub fn be16(b: &[u8]) -> u16 {
        u16::from_be_bytes([b[0], b[1]])
    }
    pub fn be32(b: &[u8]) -> u32 {
        u32::from_be_bytes([b[0], b[1], b[2], b[3]])
    }
    pub fn be64(b: &[u8]) -> u64 {
        u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }
    pub fn le16(b: &[u8]) -> u16 {
        u16::from_le_bytes([b[0], b[1]])
    }
    pub fn le32(b: &[u8]) -> u32 {
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }
    pub fn le64(b: &[u8]) -> u64 {
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn sizes() {
            assert_eq!(parse_size("10"), Some(10));
            assert_eq!(parse_size("2G"), Some(2 * 1024 * 1024 * 1024));
            assert_eq!(parse_size("512K"), Some(512 * 1024));
            assert_eq!(human_bytes(1536), "1.50 KiB");
        }
    }
}

use carve::{Kind, ScanOptions, Status};
use image::{copy_segments, write_zeros, Image};
use report::{FileEntry, Report};
use sha256::Sha256;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::time::Instant;
use util::{human_bytes, parse_size};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = run(&args);
    std::process::exit(code);
}

fn run(args: &[String]) -> i32 {
    if args.is_empty() {
        usage();
        return 2;
    }
    match args[0].as_str() {
        "-V" | "--version" | "version" => {
            println!("nabbash {}", VERSION);
            0
        }
        "-h" | "--help" | "help" => {
            usage();
            0
        }
        "info" => cmd_info(&args[1..]),
        "partitions" | "parts" => cmd_partitions(&args[1..]),
        "carve" => cmd_carve(&args[1..]),
        "undelete" | "unlink" => cmd_undelete(&args[1..]),
        other => {
            eprintln!("nabbash: unknown command '{}'", other);
            usage();
            2
        }
    }
}

fn usage() {
    println!(
        "nabbash {} — recover deleted files from a disk image

USAGE:
  nabbash info       <image> [--offset N|--partition N]
  nabbash partitions <image>
  nabbash carve      <image> -o DIR [--types jpeg,png,pdf,zip,mp4] [--offset N|--partition N]
                             [--min-size 4K] [--max-size 2G] [--no-skip] [--quiet]
  nabbash undelete   <image> -o DIR [--offset N|--partition N] [--no-names] [--min-size 0]
                             [--quiet]

COMMON:
  --report PATH   where to write the JSON report (default: DIR/report.json)
  --json          print the summary as JSON on stdout
  -h, --help      this text
  -V, --version   version

Nothing is mounted and nothing is written to the image. Output goes to DIR.",
        VERSION
    );
}

// ---------------------------------------------------------------- arguments

struct Opts {
    pos: Vec<String>,
    flags: HashMap<String, String>,
    switches: HashSet<String>,
}

impl Opts {
    fn parse(args: &[String]) -> Opts {
        let mut o = Opts {
            pos: Vec::new(),
            flags: HashMap::new(),
            switches: HashSet::new(),
        };
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            if let Some(rest) = a.strip_prefix("--") {
                if let Some(eq) = rest.find('=') {
                    let (k, v) = rest.split_at(eq);
                    o.flags.insert(k.to_string(), v[1..].to_string());
                } else if matches!(
                    rest,
                    "no-names" | "no-skip" | "quiet" | "json" | "help" | "keep-going"
                ) {
                    o.switches.insert(rest.to_string());
                } else if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                    o.flags.insert(rest.to_string(), args[i + 1].clone());
                    i += 1;
                } else {
                    o.switches.insert(rest.to_string());
                }
            } else if a == "-o" {
                if i + 1 < args.len() {
                    o.flags.insert("out".to_string(), args[i + 1].clone());
                    i += 1;
                }
            } else {
                o.pos.push(a.clone());
            }
            i += 1;
        }
        o
    }

    fn get(&self, k: &str) -> Option<&str> {
        self.flags.get(k).map(|s| s.as_str())
    }
    fn has(&self, k: &str) -> bool {
        self.switches.contains(k) || self.flags.contains_key(k)
    }
    fn num(&self, k: &str) -> Option<u64> {
        self.get(k).and_then(parse_size)
    }
}

struct Opened {
    img: Image,
    offset: u64,
    part: Option<u32>,
}

fn open_image(opts: &Opts, cmd: &str) -> Result<Opened, String> {
    let path = match opts.pos.first() {
        Some(p) => p.clone(),
        None => return Err(format!("nabbash {}: missing image path", cmd)),
    };
    if !std::path::Path::new(&path).exists() {
        return Err(format!("nabbash {}: no such file: {}", cmd, path));
    }
    let explicit_offset = opts.num("offset").unwrap_or(0);
    if let Some(p) = opts.num("partition") {
        let whole = Image::open(&path, 0).map_err(|e| format!("open {}: {}", path, e))?;
        let parts = partition::list(&whole);
        let want = p as u32;
        let found = parts.iter().find(|x| x.index == want).cloned();
        match found {
            Some(part) => {
                let mut img = Image::open(&path, part.offset())
                    .map_err(|e| format!("open partition {}: {}", want, e))?;
                img.len = img.len.min(part.len());
                return Ok(Opened {
                    img,
                    offset: part.offset(),
                    part: Some(want),
                });
            }
            None => {
                return Err(format!(
                    "nabbash {}: partition {} not found (image has {} partition(s))",
                    cmd,
                    want,
                    parts.len()
                ))
            }
        }
    }
    let img = Image::open(&path, explicit_offset).map_err(|e| format!("open {}: {}", path, e))?;
    Ok(Opened {
        img,
        offset: explicit_offset,
        part: None,
    })
}

// ---------------------------------------------------------------- info

fn cmd_info(args: &[String]) -> i32 {
    let opts = Opts::parse(args);
    let opened = match open_image(&opts, "info") {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{}", e);
            return 2;
        }
    };
    let img = &opened.img;
    println!("image      {}", img.path);
    println!("size       {} ({} bytes)", human_bytes(img.len), img.len);
    if opened.offset > 0 {
        println!("base       {} (offset into the image)", opened.offset);
    }

    let parts = partition::list(img);
    if !parts.is_empty() {
        println!("\npartition table");
        println!(
            "  {:>2}  {:>12}  {:>12}  {:<12} {}",
            "#", "start", "size", "type", "label"
        );
        for p in &parts {
            println!(
                "  {:>2}  {:>12}  {:>12}  {:<12} {}",
                p.index,
                human_bytes(p.offset()),
                human_bytes(p.len()),
                p.kind,
                p.label
            );
        }
    }

    match ext4::Ext4::open(img) {
        Some(fs) => {
            let sb = &fs.sb;
            println!(
                "\nfilesystem  ext{} ({})",
                if sb.is_ext4() { "4" } else { "2/3" },
                if sb.is_ext4() {
                    "extents"
                } else {
                    "block maps"
                }
            );
            println!(
                "volume      {}",
                if sb.volume_name.is_empty() {
                    "-"
                } else {
                    &sb.volume_name
                }
            );
            println!("block size  {}", human_bytes(sb.block_size as u64));
            println!("inodes      {}", sb.inodes_count);
            println!(
                "blocks      {} ({})",
                sb.blocks_count,
                human_bytes(sb.blocks_count * sb.block_size as u64)
            );
            println!("inode size  {} bytes", sb.inode_size);
            println!("groups      {}", fs.group_count());
            println!(
                "state       {}",
                if sb.is_clean() {
                    "clean"
                } else {
                    "not clean (unmounted dirty or mounted)"
                }
            );
            println!(
                "features    incompat=0x{:08x} compat=0x{:08x}",
                sb.feature_incompat, sb.feature_compat
            );
            println!(
                "metadata_csum {}",
                if sb.has_metadata_csum() { "yes" } else { "no" }
            );

            let mut deleted_files = 0u64;
            let mut deleted_dirs = 0u64;
            let mut deleted_bytes = 0u64;
            let t0 = Instant::now();
            fs.for_each_inode(|ino| {
                if ino.is_deleted() {
                    match ino.kind() {
                        ext4::InodeKind::File => {
                            if ino.size > 0 {
                                deleted_files += 1;
                                deleted_bytes += ino.size;
                            }
                        }
                        ext4::InodeKind::Dir => deleted_dirs += 1,
                        _ => {}
                    }
                }
            });
            println!(
                "\ndeleted     {} files ({}) and {} directory candidates; inode scan took {:.2}s",
                deleted_files,
                human_bytes(deleted_bytes),
                deleted_dirs,
                t0.elapsed().as_secs_f64()
            );
        }
        None => println!("\nfilesystem  none recognised (no ext2/3/4 superblock at this offset)"),
    }
    0
}

fn cmd_partitions(args: &[String]) -> i32 {
    let opts = Opts::parse(args);
    let opened = match open_image(&opts, "partitions") {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{}", e);
            return 2;
        }
    };
    let parts = partition::list(&opened.img);
    if parts.is_empty() {
        println!("no partition table found");
        return 0;
    }
    for p in &parts {
        println!(
            "{}\t{}\t{}\t{}\t{}",
            p.index,
            p.offset(),
            p.len(),
            p.kind,
            p.label
        );
    }
    0
}

// ---------------------------------------------------------------- carve

fn cmd_carve(args: &[String]) -> i32 {
    let opts = Opts::parse(args);
    let opened = match open_image(&opts, "carve") {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{}", e);
            return 2;
        }
    };
    let outdir = opts.get("out").unwrap_or("nabbash-out").to_string();
    let carved_dir = format!("{}/carved", outdir);
    if let Err(e) = std::fs::create_dir_all(&carved_dir) {
        eprintln!("nabbash carve: cannot create {}: {}", carved_dir, e);
        return 2;
    }

    let mut types: Vec<Kind> = Vec::new();
    match opts.get("types") {
        Some(list) => {
            for t in list.split(',') {
                match Kind::parse(t) {
                    Some(k) => types.push(k),
                    None => {
                        eprintln!("nabbash carve: unknown type '{}'", t);
                        return 2;
                    }
                }
            }
        }
        None => types = Kind::all(),
    }
    let scan_opts = ScanOptions {
        types: types.clone(),
        min_size: opts.num("min-size").unwrap_or(4096),
        max_size: opts.num("max-size").unwrap_or(2 * 1024 * 1024 * 1024),
        skip_carved: !opts.has("no-skip"),
    };

    let quiet = opts.has("quiet");
    let started = Instant::now();
    let started_at = report::utc_now_string();
    let mut files: Vec<FileEntry> = Vec::new();
    let mut errors = 0u64;
    let mut last_report = Instant::now();

    let img = &opened.img;
    carve::scan(img, &scan_opts, |hit| {
        let seq = files.len() as u64 + 1;
        let name = format!("{:05}_{:012x}.{}", seq, hit.offset, hit.kind.ext());
        let rel = format!("carved/{}", name);
        let path = format!("{}/{}", outdir, rel);
        let mut hasher = Sha256::new();
        let written = (|| -> std::io::Result<u64> {
            let mut f = File::options().write(true).create_new(true).open(&path)?;
            copy_segments(img, &hit.out.segments, &mut f, &mut hasher)
        })();
        let size = match written {
            Ok(n) => n,
            Err(e) => {
                errors += 1;
                eprintln!("nabbash carve: write {}: {}", path, e);
                return true;
            }
        };
        files.push(FileEntry {
            id: seq,
            kind: hit.kind.name().to_string(),
            method: "carve".to_string(),
            offset: hit.offset,
            size,
            sha256: sha256::hex(&hasher.finish()),
            status: hit.out.status.as_str().to_string(),
            splices: hit.out.splices,
            notes: hit.out.notes.clone(),
            path: rel,
            name: None,
            inode: None,
            extents: None,
        });
        if !quiet && last_report.elapsed().as_secs_f64() > 2.0 {
            last_report = Instant::now();
            let scanned = hit.offset + hit.out.len();
            eprintln!(
                "  scanned {} / {} ({:.0} MiB/s)  carved {} files",
                human_bytes(scanned),
                human_bytes(img.len),
                scanned as f64 / (1024.0 * 1024.0) / started.elapsed().as_secs_f64().max(0.001),
                files.len()
            );
        }
        true
    });

    let elapsed = started.elapsed().as_secs_f64();
    let mut rep = Report {
        tool: "nabbash".to_string(),
        version: VERSION.to_string(),
        mode: "carve".to_string(),
        image_path: img.path.clone(),
        image_size: img.len,
        image_offset: opened.offset,
        partition: opened.part,
        started_at,
        elapsed_seconds: elapsed,
        bytes_scanned: img.len,
        options: vec![
            (
                "types".to_string(),
                types.iter().map(|k| k.name()).collect::<Vec<_>>().join(","),
            ),
            ("min_size".to_string(), scan_opts.min_size.to_string()),
            ("max_size".to_string(), scan_opts.max_size.to_string()),
            ("skip_carved".to_string(), scan_opts.skip_carved.to_string()),
        ],
        files,
        notes: vec![
            "Carved files are matched to originals by SHA-256 in benchmark.py.".to_string(),
            "Deflated ZIP payloads and MP4/PDF internals are validated structurally, not decoded."
                .to_string(),
        ],
    };
    if errors > 0 {
        rep.notes
            .push(format!("{} files could not be written", errors));
    }

    let report_path = opts
        .get("report")
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("{}/report.json", outdir));
    if let Err(e) = rep.write(&report_path) {
        eprintln!("nabbash carve: cannot write report {}: {}", report_path, e);
        return 1;
    }
    if opts.has("json") {
        println!("{}", rep.to_json());
    } else {
        print_summary(&rep, &report_path);
    }
    0
}

// ---------------------------------------------------------------- undelete

fn cmd_undelete(args: &[String]) -> i32 {
    let opts = Opts::parse(args);
    let opened = match open_image(&opts, "undelete") {
        Ok(o) => o,
        Err(e) => {
            eprintln!("{}", e);
            return 2;
        }
    };
    let outdir = opts.get("out").unwrap_or("nabbash-out").to_string();
    let files_dir = format!("{}/undeleted", outdir);
    if let Err(e) = std::fs::create_dir_all(&files_dir) {
        eprintln!("nabbash undelete: cannot create {}: {}", files_dir, e);
        return 2;
    }
    let quiet = opts.has("quiet");
    let min_size = opts.num("min-size").unwrap_or(1);
    let started = Instant::now();
    let started_at = report::utc_now_string();

    let fs = match ext4::Ext4::open(&opened.img) {
        Some(f) => f,
        None => {
            eprintln!("nabbash undelete: no ext2/3/4 filesystem at this offset");
            return 2;
        }
    };

    // Pass 1: collect candidates.
    let mut candidates: Vec<ext4::Inode> = Vec::new();
    let mut dirs_deleted = 0u64;
    let inode_count = fs.for_each_inode(|ino| {
        if !ino.is_deleted() {
            return;
        }
        match ino.kind() {
            ext4::InodeKind::File if ino.size >= min_size => candidates.push(ino.clone()),
            ext4::InodeKind::Dir => dirs_deleted += 1,
            _ => {}
        }
    });
    candidates.sort_by_key(|i| i.ino);

    // Pass 2: names, if asked for. Old directory blocks sometimes still hold
    // the entry that pointed at the inode.
    let mut names: HashMap<u32, String> = HashMap::new();
    if !opts.has("no-names") {
        let targets: HashSet<u32> = candidates.iter().map(|i| i.ino).collect();
        let found = fs.scan_dirents(&targets);
        for (ino, (name, _off)) in found {
            names.insert(ino, name);
        }
        if !quiet {
            eprintln!(
                "  name scan: {} of {} deleted inodes still have a directory entry on disk",
                names.len(),
                candidates.len()
            );
        }
    }

    let mut files: Vec<FileEntry> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    for ino in &candidates {
        let segments = match fs.data_segments(ino) {
            Ok(s) => s,
            Err(e) => {
                skipped.push(format!("inode {}: {}", ino.ino, e));
                continue;
            }
        };
        // Guess the extension from the first bytes of the file.
        let mut head = vec![0u8; 16];
        let mut got = 0usize;
        for seg in &segments {
            if let ext4::Segment::Data(off, len) = seg {
                let n = (*len).min(16) as usize;
                if let Ok(g) = opened.img.read_at(*off, &mut head[..n]) {
                    got = g;
                }
                break;
            }
        }
        let kind = if got > 0 {
            carve::match_anchor(&head[..got])
        } else {
            None
        };
        let ext = kind.map(|k| k.ext()).unwrap_or("bin");
        let name = names.get(&ino.ino).cloned();
        let safe_name = name.as_ref().map(|n| sanitize(n));
        let fname = match &safe_name {
            Some(n) => format!("{:06}_{}", ino.ino, n),
            None => format!("{:06}.{}", ino.ino, ext),
        };
        let rel = format!("undeleted/{}", fname);
        let path = format!("{}/{}", outdir, rel);

        let mut hasher = Sha256::new();
        let res = (|| -> std::io::Result<u64> {
            let mut f = File::options().write(true).create_new(true).open(&path)?;
            let mut total = 0u64;
            let mut buf: Vec<u8> = Vec::new();
            for seg in &segments {
                match seg {
                    ext4::Segment::Data(off, len) => {
                        let n = copy_segments(&opened.img, &[(*off, *len)], &mut f, &mut hasher)?;
                        total += n;
                        if n < *len {
                            break;
                        }
                    }
                    ext4::Segment::Hole(len) => {
                        write_zeros(&mut f, &mut hasher, *len)?;
                        total += *len;
                    }
                }
            }
            buf.clear();
            Ok(total)
        })();
        let size = match res {
            Ok(n) => n,
            Err(e) => {
                skipped.push(format!("inode {}: write error: {}", ino.ino, e));
                continue;
            }
        };

        // Content sanity: a "recovered" file that is all zeros is a reused block,
        // not a recovered file.
        let mut probe = vec![0u8; 4096.min(size as usize)];
        let mut all_zero = probe.len() > 0;
        if all_zero {
            if let Some(&ext4::Segment::Data(off, _)) = segments.first() {
                if let Ok(g) = opened.img.read_at(off, &mut probe) {
                    all_zero = probe[..g].iter().all(|&b| b == 0);
                }
            }
        }
        let mut notes = Vec::new();
        if all_zero && size > 4096 {
            notes.push("first block is all zeros: blocks may have been reused".to_string());
        }
        if name.is_none() {
            notes.push("no directory entry left: name unrecoverable".to_string());
        }
        if ino.ctime > 0 {
            notes.push(format!("deleted around unix time {}", ino.dtime));
        }
        let extents = segments
            .iter()
            .filter(|s| matches!(s, ext4::Segment::Data(..)))
            .count();

        files.push(FileEntry {
            id: files.len() as u64 + 1,
            kind: kind.map(|k| k.name()).unwrap_or("unknown").to_string(),
            method: "inode".to_string(),
            offset: match segments.first() {
                Some(ext4::Segment::Data(off, _)) => *off,
                _ => 0,
            },
            size,
            sha256: sha256::hex(&hasher.finish()),
            status: if size == ino.size {
                "unverified".to_string()
            } else {
                "truncated".to_string()
            },
            splices: 0,
            notes,
            path: rel,
            name,
            inode: Some(ino.ino),
            extents: Some(extents),
        });
    }

    let elapsed = started.elapsed().as_secs_f64();
    let mut rep = Report {
        tool: "nabbash".to_string(),
        version: VERSION.to_string(),
        mode: "undelete".to_string(),
        image_path: opened.img.path.clone(),
        image_size: opened.img.len,
        image_offset: opened.offset,
        partition: opened.part,
        started_at,
        elapsed_seconds: elapsed,
        bytes_scanned: inode_count * fs.sb.inode_size as u64,
        options: vec![
            ("min_size".to_string(), min_size.to_string()),
            ("names".to_string(), (!opts.has("no-names")).to_string()),
        ],
        files,
        notes: vec![
            format!("{} deleted directories were seen but not rebuilt", dirs_deleted),
            "ext4 keeps no name for an unlinked inode; names here come from old directory blocks when one survives.".to_string(),
            "bytes_scanned for inode mode counts only parsed inode bytes, excluding output, name scan and extent reads.".to_string(),
        ],
    };
    if !skipped.is_empty() {
        let preview: Vec<String> = skipped.iter().take(10).cloned().collect();
        rep.notes.push(format!(
            "{} inodes could not be rebuilt: {}",
            skipped.len(),
            preview.join("; ")
        ));
    }

    let report_path = opts
        .get("report")
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("{}/report.json", outdir));
    if let Err(e) = rep.write(&report_path) {
        eprintln!(
            "nabbash undelete: cannot write report {}: {}",
            report_path, e
        );
        return 1;
    }
    if opts.has("json") {
        println!("{}", rep.to_json());
    } else {
        print_summary(&rep, &report_path);
    }
    0
}

fn sanitize(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| {
            if c == '/' || c == '\\' || (c as u32) < 0x20 {
                '_'
            } else {
                c
            }
        })
        .collect();
    if s.len() > 120 {
        s.truncate(120);
    }
    if s.is_empty() {
        s.push_str("unnamed");
    }
    s
}

fn print_summary(rep: &Report, report_path: &str) {
    let (valid, repaired, truncated, unverified, bytes) = rep.counts();
    let mut by_type: HashMap<&str, u64> = HashMap::new();
    for f in &rep.files {
        *by_type.entry(f.kind.as_str()).or_insert(0) += 1;
    }
    let mut types: Vec<(&str, u64)> = by_type.into_iter().collect();
    types.sort_by_key(|t| std::cmp::Reverse(t.1));

    println!();
    println!(
        "recovered   {} files, {}",
        rep.files.len(),
        human_bytes(bytes)
    );
    println!(
        "state       {} structurally valid, {} repaired, {} truncated, {} unverified",
        valid, repaired, truncated, unverified
    );
    if !types.is_empty() {
        let parts: Vec<String> = types.iter().map(|(k, v)| format!("{} {}", k, v)).collect();
        println!("by type     {}", parts.join(", "));
    }
    if rep.mode == "carve" {
        println!(
            "time        {:.2}s ({:.0} MiB/s over {})",
            rep.elapsed_seconds,
            rep.throughput_mib_s(),
            human_bytes(rep.bytes_scanned)
        );
    } else {
        println!(
            "time        {:.3}s (inode recovery; not a full image scan)",
            rep.elapsed_seconds
        );
    }
    println!("report      {}", report_path);
}

// Keep the status enum referenced so a future writer cannot silently drop it.
#[allow(dead_code)]
fn status_str(s: Status) -> &'static str {
    s.as_str()
}
