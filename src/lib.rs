// Copyright (c) 2026 SMLIGHT
// SPDX-License-Identifier: Apache-2.0

#![forbid(unsafe_code)]

use std::borrow::Cow;

use pyo3::buffer::PyBuffer;
use pyo3::exceptions::{PyOverflowError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyByteArray, PyBytes, PyDict};

type Segments = Vec<(u32, Vec<u8>)>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StartAddr {
    Segment { cs: u16, ip: u16 },
    Linear(u32),
}

const HEX_LUT: [u8; 256] = {
    let mut lut = [0xFFu8; 256];
    let mut i = 0u8;
    while i < 10 {
        lut[(b'0' + i) as usize] = i;
        i += 1;
    }
    let mut i = 0u8;
    while i < 6 {
        lut[(b'A' + i) as usize] = i + 10;
        lut[(b'a' + i) as usize] = i + 10;
        i += 1;
    }
    lut
};

const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";

const MAX_RECORD_BYTES: usize = 260;

struct Record {
    rec_type: u8,
    offset: u16,
    len: usize,
    raw: [u8; MAX_RECORD_BYTES],
}

impl Record {
    fn data(&self) -> &[u8] {
        &self.raw[4..4 + self.len]
    }
}

fn decode_byte(hi: u8, lo: u8) -> Option<u8> {
    let (h, l) = (HEX_LUT[usize::from(hi)], HEX_LUT[usize::from(lo)]);
    (h != 0xFF && l != 0xFF).then_some((h << 4) | l)
}

fn trim_line(mut line: &[u8]) -> &[u8] {
    if let Some(rest) = line.strip_suffix(b"\r") {
        line = rest;
    }
    while let Some((b' ' | b'\t', rest)) = line.split_first() {
        line = rest;
    }
    while let Some((b' ' | b'\t', rest)) = line.split_last() {
        line = rest;
    }
    line
}

fn parse_record(line: &[u8], line_num: usize) -> Result<Record, String> {
    let Some(hex) = line.strip_prefix(b":") else {
        return Err(format!("Line {line_num}: invalid prefix"));
    };
    if hex.len() < 10 || hex.len() % 2 != 0 {
        return Err(format!("Line {line_num}: malformed record"));
    }
    let n = hex.len() / 2;
    if n > MAX_RECORD_BYTES {
        return Err(format!(
            "Line {line_num}: truncated record or malformed length"
        ));
    }
    let mut raw = [0u8; MAX_RECORD_BYTES];
    let (pairs, _) = hex.as_chunks::<2>();
    for (dst, &[hi, lo]) in raw.iter_mut().zip(pairs) {
        *dst = decode_byte(hi, lo)
            .ok_or_else(|| format!("Line {line_num}: Non-hex character encountered"))?;
    }
    let len = usize::from(raw[0]);
    if len + 5 != n {
        return Err(format!(
            "Line {line_num}: truncated record or malformed length"
        ));
    }
    if raw[..n].iter().fold(0u8, |acc, &b| acc.wrapping_add(b)) != 0 {
        return Err(format!("Line {line_num}: Checksum verification failed"));
    }
    Ok(Record {
        rec_type: raw[3],
        offset: u16::from_be_bytes([raw[1], raw[2]]),
        len,
        raw,
    })
}

fn segment_end(seg: &(u32, Vec<u8>)) -> u64 {
    u64::from(seg.0) + seg.1.len() as u64
}

fn overlay_segment(segments: &mut Segments, start: u32, data: Vec<u8>) -> Result<(), String> {
    if data.is_empty() {
        return Ok(());
    }
    let start_64 = u64::from(start);
    let end_64 = start_64 + data.len() as u64;

    if let Some(last) = segments.last_mut() {
        if segment_end(last) == start_64 {
            last.1.extend_from_slice(&data);
            return Ok(());
        }
    }

    let left = segments.partition_point(|s| segment_end(s) < start_64);
    let right = segments.partition_point(|s| u64::from(s.0) <= end_64);

    if left == right {
        segments.insert(left, (start, data));
        return Ok(());
    }

    if right - left == 1 && start >= segments[left].0 {
        let (seg_start, seg_data) = &mut segments[left];
        let off = usize::try_from(start - *seg_start)
            .map_err(|_| "Segment offset exceeds host address space".to_string())?;
        let overlap = (seg_data.len() - off).min(data.len());
        seg_data[off..off + overlap].copy_from_slice(&data[..overlap]);
        seg_data.extend_from_slice(&data[overlap..]);
        return Ok(());
    }

    let merged_start = start.min(segments[left].0);
    let merged_end = end_64.max(segment_end(&segments[right - 1]));
    let merged_len = usize::try_from(merged_end - u64::from(merged_start))
        .map_err(|_| "Merged segment size exceeds host address space".to_string())?;
    let mut merged = vec![0u8; merged_len];
    for (seg_start, seg_data) in &segments[left..right] {
        let off = usize::try_from(seg_start - merged_start)
            .map_err(|_| "Segment offset exceeds host address space".to_string())?;
        merged[off..off + seg_data.len()].copy_from_slice(seg_data);
    }
    let off = usize::try_from(start - merged_start)
        .map_err(|_| "Segment offset exceeds host address space".to_string())?;
    merged[off..off + data.len()].copy_from_slice(&data);
    segments.splice(left..right, std::iter::once((merged_start, merged)));
    Ok(())
}

fn parse_hex(input: &[u8], require_eof: bool) -> Result<(Segments, Option<StartAddr>), String> {
    let mut segments = Segments::new();
    let mut run: Option<(u32, Vec<u8>)> = None;
    let mut base: u32 = 0;
    let mut start_addr: Option<StartAddr> = None;
    let mut saw_eof = false;

    for (idx, raw_line) in input.split(|&c| c == b'\n').enumerate() {
        let line_num = idx + 1;
        let line = trim_line(raw_line);
        if line.is_empty() {
            continue;
        }
        let rec = parse_record(line, line_num)?;
        match rec.rec_type {
            0x00 => {
                let data = rec.data();
                if data.is_empty() {
                    continue;
                }
                let addr64 = u64::from(base) + u64::from(rec.offset);
                let end64 = addr64 + data.len() as u64;
                if end64 > 0x1_0000_0000 {
                    return Err(format!(
                        "Line {line_num}: Data record exceeds 32-bit address space"
                    ));
                }
                let addr = u32::try_from(addr64).map_err(|_| {
                    format!("Line {line_num}: Data record exceeds 32-bit address space")
                })?;
                if let Some((_, run_data)) = run
                    .as_mut()
                    .filter(|(s, d)| u64::from(*s) + d.len() as u64 == addr64)
                {
                    run_data.extend_from_slice(data);
                    continue;
                }
                if let Some((run_start, run_data)) = run.replace((addr, data.to_vec())) {
                    overlay_segment(&mut segments, run_start, run_data)?;
                }
            }
            0x01 => {
                // Intel HEX EOF offsets are tolerated for compatibility with legacy toolchains.
                if rec.len != 0 {
                    return Err(format!("Line {line_num}: EOF record must have length 0"));
                }
                saw_eof = true;
                break;
            }
            0x02 | 0x04 => {
                if rec.offset != 0 {
                    return Err(format!(
                        "Line {line_num}: Type {:02X} record must have load offset 0000",
                        rec.rec_type
                    ));
                }
                let &[hi, lo] = rec.data() else {
                    return Err(format!(
                        "Line {line_num}: Type {:02X} record must have length 2",
                        rec.rec_type
                    ));
                };
                let value = u32::from(u16::from_be_bytes([hi, lo]));
                base = if rec.rec_type == 0x02 {
                    value << 4
                } else {
                    value << 16
                };
            }
            0x03 => {
                if rec.offset != 0 {
                    return Err(format!(
                        "Line {line_num}: Type 03 record must have load offset 0000"
                    ));
                }
                let &[cs_hi, cs_lo, ip_hi, ip_lo] = rec.data() else {
                    return Err(format!("Line {line_num}: Type 03 record must have length 4"));
                };
                if start_addr.is_some() {
                    return Err(format!("Line {line_num}: Duplicate start address record"));
                }
                start_addr = Some(StartAddr::Segment {
                    cs: u16::from_be_bytes([cs_hi, cs_lo]),
                    ip: u16::from_be_bytes([ip_hi, ip_lo]),
                });
            }
            0x05 => {
                if rec.offset != 0 {
                    return Err(format!(
                        "Line {line_num}: Type 05 record must have load offset 0000"
                    ));
                }
                let &[b0, b1, b2, b3] = rec.data() else {
                    return Err(format!("Line {line_num}: Type 05 record must have length 4"));
                };
                if start_addr.is_some() {
                    return Err(format!("Line {line_num}: Duplicate start address record"));
                }
                start_addr = Some(StartAddr::Linear(u32::from_be_bytes([b0, b1, b2, b3])));
            }
            other => {
                return Err(format!(
                    "Line {line_num}: Unsupported record type {other:02X}"
                ));
            }
        }
    }

    if require_eof && !saw_eof {
        return Err("missing EOF record (:00000001FF)".to_string());
    }

    if let Some((run_start, run_data)) = run {
        overlay_segment(&mut segments, run_start, run_data)?;
    }
    Ok((segments, start_addr))
}

#[derive(Debug, PartialEq)]
enum FormatError {
    RecordSize(usize),
    AddressOverflow(u64),
}

impl From<FormatError> for PyErr {
    fn from(err: FormatError) -> Self {
        match err {
            FormatError::RecordSize(size) => {
                PyValueError::new_err(format!("record_size must be between 1 and 255, got {size}"))
            }
            FormatError::AddressOverflow(addr) => PyOverflowError::new_err(format!(
                "Address 0x{addr:X} exceeds 32-bit limit for Intel HEX"
            )),
        }
    }
}

fn push_hex(out: &mut Vec<u8>, byte: u8) {
    out.push(HEX_UPPER[usize::from(byte >> 4)]);
    out.push(HEX_UPPER[usize::from(byte & 0x0F)]);
}

fn push_record(
    out: &mut Vec<u8>,
    rec_type: u8,
    offset: u16,
    data: &[u8],
    eol: &[u8],
) -> Result<(), FormatError> {
    let rec_len = u8::try_from(data.len()).map_err(|_| FormatError::RecordSize(data.len()))?;
    let [hi, lo] = offset.to_be_bytes();
    let mut sum = 0u8;
    out.push(b':');
    for &byte in [rec_len, hi, lo, rec_type].iter().chain(data) {
        sum = sum.wrapping_add(byte);
        push_hex(out, byte);
    }
    push_hex(out, sum.wrapping_neg());
    out.extend_from_slice(eol);
    Ok(())
}

fn format_hex<T: AsRef<[u8]>>(
    segments: &[(u32, T)],
    record_size: usize,
    eol: &[u8],
    start_addr: Option<StartAddr>,
) -> Result<Vec<u8>, FormatError> {
    if !(1..=255).contains(&record_size) {
        return Err(FormatError::RecordSize(record_size));
    }
    let payload: usize = segments.iter().fold(0usize, |acc, (_, data)| {
        acc.saturating_add(data.as_ref().len())
    });
    let extra_records = 1usize + usize::from(start_addr.is_some());
    let records = payload.div_ceil(record_size).saturating_add(extra_records);
    let cap = payload
        .saturating_mul(2)
        .saturating_add(records.saturating_mul(11usize.saturating_add(eol.len())));
    let mut out = Vec::with_capacity(cap);
    let mut page: u16 = 0;

    if let Some(sa) = start_addr {
        match sa {
            StartAddr::Segment { cs, ip } => {
                let [c0, c1] = cs.to_be_bytes();
                let [i0, i1] = ip.to_be_bytes();
                push_record(&mut out, 0x03, 0, &[c0, c1, i0, i1], eol)?;
            }
            StartAddr::Linear(eip) => {
                push_record(&mut out, 0x05, 0, &eip.to_be_bytes(), eol)?;
            }
        }
    }

    for (base, data) in segments {
        let data = data.as_ref();
        let mut off = 0;
        while off < data.len() {
            let abs = u64::from(*base) + off as u64;
            let addr = u32::try_from(abs).map_err(|_| FormatError::AddressOverflow(abs))?;
            let high = (addr >> 16) as u16;
            let low = addr as u16;
            if high != page {
                push_record(&mut out, 0x04, 0, &high.to_be_bytes(), eol)?;
                page = high;
            }
            let room = 0x1_0000 - usize::from(low);
            let n = record_size.min(room).min(data.len() - off);
            push_record(&mut out, 0x00, low, &data[off..off + n], eol)?;
            off += n;
        }
    }
    push_record(&mut out, 0x01, 0, &[], eol)?;
    Ok(out)
}

fn borrow_or_copy_bytes<'a, 'py>(
    py: Python<'py>,
    obj: &'a Bound<'py, PyAny>,
) -> PyResult<Cow<'a, [u8]>> {
    match obj.cast::<PyBytes>() {
        Ok(bytes) => Ok(Cow::Borrowed(bytes.as_bytes())),
        Err(_) => Ok(Cow::Owned(PyBuffer::<u8>::get(obj)?.to_vec(py)?)),
    }
}

fn extract_uint<'py, T>(dict: &Bound<'py, PyDict>, key: &str) -> PyResult<T>
where
    T: for<'a> pyo3::FromPyObject<'a, 'py>,
{
    let Some(val) = dict.get_item(key)? else {
        return Err(PyValueError::new_err(format!(
            "start_addr missing key {key:?}"
        )));
    };
    if val.is_instance_of::<PyBool>() {
        return Err(PyValueError::new_err(format!(
            "start_addr[{key:?}] must be an integer, not bool"
        )));
    }
    val.extract::<T>()
        .map_err(|_| PyValueError::new_err(format!("start_addr[{key:?}] is out of range")))
}

fn extract_start_addr(dict: Option<&Bound<'_, PyDict>>) -> PyResult<Option<StartAddr>> {
    let Some(dict) = dict else {
        return Ok(None);
    };
    if dict.len() == 1 && dict.contains("EIP")? {
        let eip = extract_uint::<u32>(dict, "EIP")?;
        Ok(Some(StartAddr::Linear(eip)))
    } else if dict.len() == 2 && dict.contains("CS")? && dict.contains("IP")? {
        let cs = extract_uint::<u16>(dict, "CS")?;
        let ip = extract_uint::<u16>(dict, "IP")?;
        Ok(Some(StartAddr::Segment { cs, ip }))
    } else {
        Err(PyValueError::new_err(
            "start_addr must be {'EIP': u32} or {'CS': u16, 'IP': u16}",
        ))
    }
}

fn start_addr_to_py<'py>(
    py: Python<'py>,
    start_addr: Option<StartAddr>,
) -> PyResult<Option<Bound<'py, PyDict>>> {
    let Some(sa) = start_addr else {
        return Ok(None);
    };
    let d = PyDict::new(py);
    match sa {
        StartAddr::Segment { cs, ip } => {
            d.set_item("CS", cs)?;
            d.set_item("IP", ip)?;
        }
        StartAddr::Linear(eip) => {
            d.set_item("EIP", eip)?;
        }
    }
    Ok(Some(d))
}

type ParsedPyResult<'py> = (Vec<(u32, Bound<'py, PyByteArray>)>, Option<Bound<'py, PyDict>>);

#[pyfunction]
#[pyo3(signature = (data, require_eof=false))]
fn fast_parse_hex<'py>(
    py: Python<'py>,
    data: &Bound<'py, PyAny>,
    require_eof: bool,
) -> PyResult<ParsedPyResult<'py>> {
    let (segments, start_addr) = match data.cast::<PyBytes>() {
        Ok(bytes) => {
            let view = bytes.as_bytes();
            py.detach(|| parse_hex(view, require_eof))
        }
        Err(_) => {
            let owned = PyBuffer::<u8>::get(data)?.to_vec(py)?;
            py.detach(|| parse_hex(&owned, require_eof))
        }
    }
    .map_err(PyValueError::new_err)?;
    let py_segments = segments
        .into_iter()
        .map(|(addr, seg)| (addr, PyByteArray::new(py, &seg)))
        .collect();
    let py_start = start_addr_to_py(py, start_addr)?;
    Ok((py_segments, py_start))
}

#[pyfunction]
#[pyo3(signature = (segments, record_size=16, eol=None, start_addr=None))]
fn fast_format_hex<'py>(
    py: Python<'py>,
    segments: Vec<(u32, Bound<'py, PyAny>)>,
    record_size: usize,
    eol: Option<&[u8]>,
    start_addr: Option<&Bound<'py, PyDict>>,
) -> PyResult<Bound<'py, PyBytes>> {
    let borrowed: Vec<(u32, Cow<'_, [u8]>)> = segments
        .iter()
        .map(|(addr, obj)| Ok((*addr, borrow_or_copy_bytes(py, obj)?)))
        .collect::<PyResult<_>>()?;
    let sa = extract_start_addr(start_addr)?;
    let eol = eol.unwrap_or(b"\r\n");
    let out = py.detach(|| format_hex(&borrowed, record_size, eol, sa))?;
    Ok(PyBytes::new(py, &out))
}

#[pymodule]
fn _accel(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(fast_parse_hex, m)?)?;
    m.add_function(wrap_pyfunction!(fast_format_hex, m)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(addr: u32, data: &[u8]) -> (u32, Vec<u8>) {
        (addr, data.to_vec())
    }

    #[test]
    fn decode_byte_rejects_non_hex() {
        assert_eq!(decode_byte(b'a', b'F'), Some(0xAF));
        assert_eq!(decode_byte(b'G', b'0'), None);
        assert_eq!(decode_byte(b'0', b' '), None);
    }

    #[test]
    fn parse_spec_example_with_ela() {
        let input =
            b":020000040800F2\r\n:10010000214601360121470136003E030040000030\r\n:00000001FF\r\n";
        let expected = [
            0x21, 0x46, 0x01, 0x36, 0x01, 0x21, 0x47, 0x01, 0x36, 0x00, 0x3E, 0x03, 0x00, 0x40,
            0x00, 0x00,
        ];
        assert_eq!(
            parse_hex(input, false).unwrap(),
            (vec![seg(0x0800_0100, &expected)], None)
        );
        assert_eq!(
            parse_hex(input, true).unwrap(),
            (vec![seg(0x0800_0100, &expected)], None)
        );
    }

    #[test]
    fn parse_esa_linear_addressing() {
        let input = b":02000002FFFFFE\n:01001000AA45\n:00000001FF\n";
        assert_eq!(
            parse_hex(input, false).unwrap(),
            (vec![seg(0x0010_0000, &[0xAA])], None)
        );
    }

    #[test]
    fn parse_rejects_32bit_overflow() {
        let ok = b":02000004FFFFFC\n:01FFFF005AA7\n:00000001FF\n";
        assert_eq!(
            parse_hex(ok, false).unwrap(),
            (vec![seg(0xFFFF_FFFF, &[0x5A])], None)
        );
        let overflow = b":02000004FFFFFC\n:02FFFF005A5A4C\n:00000001FF\n";
        assert!(parse_hex(overflow, false).unwrap_err().contains("32-bit"));
    }

    #[test]
    fn parse_start_addresses_and_strict_validation() {
        let sla = b":0400000508000101ED\n:00000001FF\n";
        assert_eq!(
            parse_hex(sla, false).unwrap(),
            (Segments::new(), Some(StartAddr::Linear(0x0800_0101)))
        );

        let ssa = b":0400000310000200E7\n:00000001FF\n";
        assert_eq!(
            parse_hex(ssa, false).unwrap(),
            (
                Segments::new(),
                Some(StartAddr::Segment {
                    cs: 0x1000,
                    ip: 0x0200,
                })
            )
        );

        assert!(parse_hex(b":020000031000EB\n", false).unwrap_err().contains("Type 03"));
        assert!(parse_hex(b":020000051000E9\n", false).unwrap_err().contains("Type 05"));

        assert!(parse_hex(b":020001021000EB\n", false).unwrap_err().contains("load offset"));
        assert!(parse_hex(b":0400010310000200E6\n", false)
            .unwrap_err()
            .contains("load offset"));
        assert!(parse_hex(b":020001040800F1\n", false).unwrap_err().contains("load offset"));
        assert!(parse_hex(b":0400010508000101EC\n", false)
            .unwrap_err()
            .contains("load offset"));

        assert!(parse_hex(b":0400000508000101ED\n:0400000508000101ED\n", false)
            .unwrap_err()
            .contains("Duplicate"));
        assert!(parse_hex(b":0400000310000200E7\n:0400000508000101ED\n", false)
            .unwrap_err()
            .contains("Duplicate"));
    }

    #[test]
    fn parse_rejects_bad_checksum_with_line_number() {
        let err = parse_hex(b"\n:0100000000FE\n", false).unwrap_err();
        assert_eq!(err, "Line 2: Checksum verification failed");
    }

    #[test]
    fn parse_rejects_length_mismatch_and_odd_digits() {
        assert!(parse_hex(b":0200000000FE", false)
            .unwrap_err()
            .contains("malformed length"));
        assert!(parse_hex(b":00000001F", false)
            .unwrap_err()
            .contains("malformed record"));
        assert!(parse_hex(b":00000001FF00", false)
            .unwrap_err()
            .contains("malformed length"));
    }

    #[test]
    fn parse_rejects_oversized_records() {
        let valid_hex = [b":", [b'0'; 522].as_slice()].concat();
        assert!(parse_hex(&valid_hex, false)
            .unwrap_err()
            .contains("malformed length"));

        let trailing_non_hex = [b":", [b'0'; 520].as_slice(), b"ZZ"].concat();
        assert!(parse_hex(&trailing_non_hex, false)
            .unwrap_err()
            .contains("malformed length"));
    }

    #[test]
    fn parse_rejects_embedded_whitespace_and_missing_prefix() {
        assert!(parse_hex(b":00 0000 01FF", false)
            .unwrap_err()
            .contains("Non-hex"));
        assert!(parse_hex(b"00000001FF", false)
            .unwrap_err()
            .contains("invalid prefix"));
    }

    #[test]
    fn parse_trims_space_tab_and_cr_only() {
        assert_eq!(
            parse_hex(b" \t:0100000055AA \t\r\n", false).unwrap(),
            (vec![seg(0, &[0x55])], None)
        );
        assert!(parse_hex(b":0100000055AA\x0c\n", false).is_err());
    }

    #[test]
    fn parse_validates_eof_and_address_record_lengths() {
        assert!(parse_hex(b":01000001AA54", false).unwrap_err().contains("EOF"));
        assert!(parse_hex(b":0100000400FB", false)
            .unwrap_err()
            .contains("Type 04"));
        assert!(parse_hex(b":0100000200FD", false)
            .unwrap_err()
            .contains("Type 02"));
        assert!(parse_hex(b":00000006FA", false)
            .unwrap_err()
            .contains("Unsupported record type 06"));
    }

    #[test]
    fn parse_stops_at_eof_record() {
        let input = b":00000001FF\n:0100000055AA\nnot hex";
        assert_eq!(parse_hex(input, true).unwrap(), (Segments::new(), None));
    }

    #[test]
    fn parse_require_eof_rejects_missing_eof() {
        let truncated = b":0100000055AA\n";
        assert_eq!(
            parse_hex(truncated, false).unwrap(),
            (vec![seg(0, &[0x55])], None)
        );
        assert!(parse_hex(truncated, true).unwrap_err().contains("EOF"));
        assert!(parse_hex(b"", true).unwrap_err().contains("EOF"));
        assert_eq!(
            parse_hex(b":00000001FF\n", true).unwrap(),
            (Segments::new(), None)
        );
    }

    #[test]
    fn parse_later_records_overwrite_earlier() {
        let input = b":040000001122334452\n:01000100FFFF\n:00000001FF\n";
        assert_eq!(
            parse_hex(input, false).unwrap(),
            (vec![seg(0, &[0x11, 0xFF, 0x33, 0x44])], None)
        );
    }

    #[test]
    fn overlay_coalesces_touching_and_bridges_gaps() {
        let mut segments = Segments::new();
        overlay_segment(&mut segments, 0x20, vec![2; 4]).unwrap();
        overlay_segment(&mut segments, 0x00, vec![1; 4]).unwrap();
        overlay_segment(&mut segments, 0x24, vec![3; 2]).unwrap();
        assert_eq!(
            segments,
            vec![seg(0x00, &[1; 4]), seg(0x20, &[2, 2, 2, 2, 3, 3])]
        );
        overlay_segment(&mut segments, 0x02, vec![9; 0x20]).unwrap();
        assert_eq!(segments.len(), 1);
        assert_eq!(segments[0].0, 0);
        assert_eq!(segments[0].1.len(), 0x26);
        assert_eq!(&segments[0].1[..3], &[1, 1, 9]);
        assert_eq!(&segments[0].1[0x21..], &[9, 2, 2, 3, 3]);
    }

    #[test]
    fn format_omits_ela_for_first_page_and_splits_on_64k() {
        let out = format_hex(&[seg(0xFFFE, &[0xAA, 0xBB, 0xCC])], 16, b"\n", None).unwrap();
        assert_eq!(
            out,
            b":02FFFE00AABB9C\n:020000040001F9\n:01000000CC33\n:00000001FF\n".to_vec()
        );
    }

    #[test]
    fn format_emits_start_address_records() {
        let out_sla = format_hex(
            &Segments::new(),
            16,
            b"\n",
            Some(StartAddr::Linear(0x0800_0101)),
        )
        .unwrap();
        assert_eq!(out_sla, b":0400000508000101ED\n:00000001FF\n".to_vec());

        let out_ssa = format_hex(
            &Segments::new(),
            16,
            b"\n",
            Some(StartAddr::Segment {
                cs: 0x1000,
                ip: 0x0200,
            }),
        )
        .unwrap();
        assert_eq!(out_ssa, b":0400000310000200E7\n:00000001FF\n".to_vec());
    }

    #[test]
    fn format_respects_record_size_bounds() {
        assert_eq!(
            format_hex(&Segments::new(), 0, b"\n", None),
            Err(FormatError::RecordSize(0))
        );
        assert_eq!(
            format_hex(&Segments::new(), 256, b"\n", None),
            Err(FormatError::RecordSize(256))
        );
        let out = format_hex(&[seg(0, &[0u8; 255])], 255, b"", None).unwrap();
        assert_eq!(&out[..9], b":FF000000");
    }

    #[test]
    fn format_rejects_addresses_past_32_bits() {
        let ok = format_hex(&[seg(0xFFFF_FFFF, &[0x5A])], 16, b"\n", None).unwrap();
        assert_eq!(
            ok,
            b":02000004FFFFFC\n:01FFFF005AA7\n:00000001FF\n".to_vec()
        );
        assert_eq!(
            format_hex(&[seg(0xFFFF_FFFF, &[0x5A, 0x5A])], 16, b"\n", None),
            Err(FormatError::AddressOverflow(0x1_0000_0000))
        );
    }

    #[test]
    fn format_then_parse_round_trips() {
        let original = vec![seg(0x0001_FFF0, &[7u8; 40]), seg(0x0800_0000, &[1, 2, 3])];
        let sa = Some(StartAddr::Linear(0x0800_0001));
        let text = format_hex(&original, 16, b"\r\n", sa).unwrap();
        assert_eq!(parse_hex(&text, true).unwrap(), (original, sa));
    }
}
