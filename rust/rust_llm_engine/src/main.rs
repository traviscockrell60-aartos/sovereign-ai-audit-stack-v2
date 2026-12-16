use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::env;
use std::error::Error;
use std::fs::File;
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;

const GGUF_MAGIC: u32 = 0x46554747;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
enum GgmlType {
    F32 = 0,
    F16 = 1,
    Q4_0 = 2,
    Q4_1 = 3,
    Q8_0 = 8,
    Q4K = 12,
    Q6K = 14,
}

impl GgmlType {
    fn from_u32(v: u32) -> Result<Self, Box<dyn Error + Send + Sync>> {
        match v {
            0 => Ok(Self::F32),
            1 => Ok(Self::F16),
            2 => Ok(Self::Q4_0),
            3 => Ok(Self::Q4_1),
            8 => Ok(Self::Q8_0),
            12 => Ok(Self::Q4K),
            14 => Ok(Self::Q6K),
            other => Err(format!("Unsupported GGML quantization type: {}", other).into()),
        }
    }

    fn block_size(&self) -> usize {
        match self {
            Self::F32 | Self::F16 => 1,
            Self::Q4_0 | Self::Q4_1 | Self::Q8_0 => 32,
            Self::Q4K | Self::Q6K => 256,
        }
    }

    fn type_size_bytes(&self) -> usize {
        match self {
            Self::F32 => 4,
            Self::F16 => 2,
            Self::Q4_0 => 18,
            Self::Q4_1 => 20,
            Self::Q8_0 => 34,
            Self::Q4K => 144,
            Self::Q6K => 210,
        }
    }
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
enum GgufValue {
    U8(u8),
    I8(i8),
    U16(u16),
    I16(i16),
    U32(u32),
    I32(i32),
    F32(f32),
    Bool(bool),
    String(String),
    Array(Vec<GgufValue>),
    U64(u64),
    I64(i64),
    F64(f64),
}

impl GgufValue {
    fn as_u32(&self) -> Option<u32> {
        match self {
            Self::U32(v) => Some(*v),
            Self::I32(v) if *v >= 0 => Some(*v as u32),
            Self::U64(v) => Some(*v as u32),
            _ => None,
        }
    }
    fn as_f32(&self) -> Option<f32> {
        match self {
            Self::F32(v) => Some(*v),
            Self::F64(v) => Some(*v as f32),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s.as_str()),
            _ => None,
        }
    }
    fn as_string_array(&self) -> Option<Vec<String>> {
        match self {
            Self::Array(arr) => arr.iter().map(|v| v.as_str().map(String::from)).collect(),
            _ => None,
        }
    }
}

struct TensorMeta {
    dims: Vec<usize>,
    ggml_type: GgmlType,
    offset: u64,
}

#[derive(Clone)]
struct QuantizedTensor {
    ggml_type: GgmlType,
    rows: usize,
    cols: usize,
    raw_bytes: Arc<Vec<u8>>,
}

struct GgufFile {
    metadata: HashMap<String, GgufValue>,
    tensors: HashMap<String, QuantizedTensor>,
}
fn read_u32<R: Read>(r: &mut R) -> Result<u32, Box<dyn Error + Send + Sync>> {
    let mut buf = [0u8; 4];
    r.read_exact(&mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

fn read_u64<R: Read>(r: &mut R) -> Result<u64, Box<dyn Error + Send + Sync>> {
    let mut buf = [0u8; 8];
    r.read_exact(&mut buf)?;
    Ok(u64::from_le_bytes(buf))
}

fn read_gguf_string<R: Read>(r: &mut R) -> Result<String, Box<dyn Error + Send + Sync>> {
    let len = read_u64(r)? as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn read_gguf_value<R: Read>(
    r: &mut R,
    vtype: u32,
) -> Result<GgufValue, Box<dyn Error + Send + Sync>> {
    match vtype {
        0 => {
            let mut b = [0u8; 1];
            r.read_exact(&mut b)?;
            Ok(GgufValue::U8(b[0]))
        }
        1 => {
            let mut b = [0u8; 1];
            r.read_exact(&mut b)?;
            Ok(GgufValue::I8(b[0] as i8))
        }
        2 => {
            let mut b = [0u8; 2];
            r.read_exact(&mut b)?;
            Ok(GgufValue::U16(u16::from_le_bytes(b)))
        }
        3 => {
            let mut b = [0u8; 2];
            r.read_exact(&mut b)?;
            Ok(GgufValue::I16(i16::from_le_bytes(b)))
        }
        4 => Ok(GgufValue::U32(read_u32(r)?)),
        5 => Ok(GgufValue::I32(read_u32(r)? as i32)),
        6 => Ok(GgufValue::F32(f32::from_bits(read_u32(r)?))),
        7 => {
            let mut b = [0u8; 1];
            r.read_exact(&mut b)?;
            Ok(GgufValue::Bool(b[0] != 0))
        }
        8 => Ok(GgufValue::String(read_gguf_string(r)?)),
        9 => {
            let elem_type = read_u32(r)?;
            let count = read_u64(r)? as usize;
            let mut out = Vec::with_capacity(count);
            for _ in 0..count {
                out.push(read_gguf_value(r, elem_type)?);
            }
            Ok(GgufValue::Array(out))
        }
        10 => Ok(GgufValue::U64(read_u64(r)?)),
        11 => Ok(GgufValue::I64(read_u64(r)? as i64)),
        12 => Ok(GgufValue::F64(f64::from_bits(read_u64(r)?))),
        other => Err(format!("Unknown GGUF metadata type: {}", other).into()),
    }
}

impl GgufFile {
    fn load(path: &str) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let file = File::open(path)?;
        let mut reader = BufReader::new(file);

        if read_u32(&mut reader)? != GGUF_MAGIC {
            return Err("Invalid file: missing GGUF magic header".into());
        }
        let version = read_u32(&mut reader)?;
        if !(2..=3).contains(&version) {
            return Err(format!("Unsupported GGUF version: {}", version).into());
        }

        let tensor_count = read_u64(&mut reader)? as usize;
        let kv_count = read_u64(&mut reader)? as usize;

        let mut metadata = HashMap::with_capacity(kv_count);
        for _ in 0..kv_count {
            let key = read_gguf_string(&mut reader)?;
            let vtype = read_u32(&mut reader)?;
            let val = read_gguf_value(&mut reader, vtype)?;
            metadata.insert(key, val);
        }

        let mut tensor_metas = Vec::with_capacity(tensor_count);
        for _ in 0..tensor_count {
            let name = read_gguf_string(&mut reader)?;
            let n_dims = read_u32(&mut reader)? as usize;
            let mut dims = Vec::with_capacity(n_dims);
            for _ in 0..n_dims {
                dims.push(read_u64(&mut reader)? as usize);
            }
            let ggml_type = GgmlType::from_u32(read_u32(&mut reader)?)?;
            let offset = read_u64(&mut reader)?;
            tensor_metas.push((
                name,
                TensorMeta {
                    dims,
                    ggml_type,
                    offset,
                },
            ));
        }

        let alignment = metadata
            .get("general.alignment")
            .and_then(|v| v.as_u32())
            .unwrap_or(32) as u64;
        let current_pos = reader.stream_position()?;
        let data_start = current_pos.div_ceil(alignment) * alignment;

        let mut tensors = HashMap::with_capacity(tensor_count);
        for (name, meta) in tensor_metas {
            let num_elements: usize = meta.dims.iter().product();
            let cols = meta.dims[0];
            let rows = num_elements / cols.max(1);
            let num_blocks = num_elements / meta.ggml_type.block_size();
            let byte_len = num_blocks * meta.ggml_type.type_size_bytes();

            reader.seek(SeekFrom::Start(data_start + meta.offset))?;
            let mut raw_bytes = vec![0u8; byte_len];
            reader.read_exact(&mut raw_bytes)?;

            tensors.insert(
                name,
                QuantizedTensor {
                    ggml_type: meta.ggml_type,
                    rows,
                    cols,
                    raw_bytes: Arc::new(raw_bytes),
                },
            );
        }

        Ok(Self { metadata, tensors })
    }
}
#[inline]
fn f16_to_f32(bits: u16) -> f32 {
    let sign = ((bits & 0x8000) as u32) << 16;
    let exp = ((bits & 0x7C00) >> 10) as u32;
    let mant = (bits & 0x03FF) as u32;
    if exp == 0 {
        if mant == 0 {
            f32::from_bits(sign)
        } else {
            let mut m = mant;
            let mut e = 127 - 14;
            while (m & 0x0400) == 0 {
                m <<= 1;
                e -= 1;
            }
            f32::from_bits(sign | (e << 23) | ((m & 0x03FF) << 13))
        }
    } else if exp == 31 {
        f32::from_bits(sign | 0x7F80_0000 | (mant << 13))
    } else {
        f32::from_bits(sign | ((exp + 112) << 23) | (mant << 13))
    }
}

#[inline]
fn get_scale_min_k4(j: usize, q: &[u8]) -> (u8, u8) {
    if j < 4 {
        (q[j] & 63, q[j + 4] & 63)
    } else {
        (
            (q[j + 4] & 0x0F) | ((q[j - 4] >> 6) << 4),
            (q[j + 4] >> 4) | ((q[j] >> 6) << 4),
        )
    }
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn dot_f32_neon(a: &[f32], b: &[f32]) -> f32 {
    use std::arch::aarch64::*;
    let len = a.len();
    let mut sum0 = vdupq_n_f32(0.0);
    let mut sum1 = vdupq_n_f32(0.0);
    let mut i = 0;
    while i + 8 <= len {
        sum0 = vfmaq_f32(
            sum0,
            vld1q_f32(a.as_ptr().add(i)),
            vld1q_f32(b.as_ptr().add(i)),
        );
        sum1 = vfmaq_f32(
            sum1,
            vld1q_f32(a.as_ptr().add(i + 4)),
            vld1q_f32(b.as_ptr().add(i + 4)),
        );
        i += 8;
    }
    let mut total = vaddvq_f32(vaddq_f32(sum0, sum1));
    while i < len {
        total += *a.get_unchecked(i) * *b.get_unchecked(i);
        i += 1;
    }
    total
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn dot_q8_0_block_neon(q_ptr: *const i8, x_ptr: *const f32) -> f32 {
    use std::arch::aarch64::*;
    let mut acc0 = vdupq_n_f32(0.0);
    let mut acc1 = vdupq_n_f32(0.0);
    for chunk in 0..4 {
        let q16 = vmovl_s8(vld1_s8(q_ptr.add(chunk * 8)));
        let qf_lo = vcvtq_f32_s32(vmovl_s16(vget_low_s16(q16)));
        let qf_hi = vcvtq_f32_s32(vmovl_s16(vget_high_s16(q16)));
        acc0 = vfmaq_f32(acc0, qf_lo, vld1q_f32(x_ptr.add(chunk * 8)));
        acc1 = vfmaq_f32(acc1, qf_hi, vld1q_f32(x_ptr.add(chunk * 8 + 4)));
    }
    vaddvq_f32(vaddq_f32(acc0, acc1))
}
#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn dot_q4_0_block_neon(q_ptr: *const u8, x_ptr: *const f32) -> f32 {
    use std::arch::aarch64::*;
    let q_bytes = vld1q_u8(q_ptr);
    let mask_lo = vdupq_n_u8(0x0F);
    let eight = vdupq_n_s8(8);
    let lo_s8 = vsubq_s8(vreinterpretq_s8_u8(vandq_u8(q_bytes, mask_lo)), eight);
    let hi_s8 = vsubq_s8(vreinterpretq_s8_u8(vshrq_n_u8(q_bytes, 4)), eight);
    let mut acc0 = vdupq_n_f32(0.0);
    let mut acc1 = vdupq_n_f32(0.0);
    let lo_16_a = vmovl_s8(vget_low_s8(lo_s8));
    let lo_16_b = vmovl_s8(vget_high_s8(lo_s8));
    acc0 = vfmaq_f32(
        acc0,
        vcvtq_f32_s32(vmovl_s16(vget_low_s16(lo_16_a))),
        vld1q_f32(x_ptr),
    );
    acc1 = vfmaq_f32(
        acc1,
        vcvtq_f32_s32(vmovl_s16(vget_high_s16(lo_16_a))),
        vld1q_f32(x_ptr.add(4)),
    );
    acc0 = vfmaq_f32(
        acc0,
        vcvtq_f32_s32(vmovl_s16(vget_low_s16(lo_16_b))),
        vld1q_f32(x_ptr.add(8)),
    );
    acc1 = vfmaq_f32(
        acc1,
        vcvtq_f32_s32(vmovl_s16(vget_high_s16(lo_16_b))),
        vld1q_f32(x_ptr.add(12)),
    );
    let hi_16_a = vmovl_s8(vget_low_s8(hi_s8));
    let hi_16_b = vmovl_s8(vget_high_s8(hi_s8));
    acc0 = vfmaq_f32(
        acc0,
        vcvtq_f32_s32(vmovl_s16(vget_low_s16(hi_16_a))),
        vld1q_f32(x_ptr.add(16)),
    );
    acc1 = vfmaq_f32(
        acc1,
        vcvtq_f32_s32(vmovl_s16(vget_high_s16(hi_16_a))),
        vld1q_f32(x_ptr.add(20)),
    );
    acc0 = vfmaq_f32(
        acc0,
        vcvtq_f32_s32(vmovl_s16(vget_low_s16(hi_16_b))),
        vld1q_f32(x_ptr.add(24)),
    );
    acc1 = vfmaq_f32(
        acc1,
        vcvtq_f32_s32(vmovl_s16(vget_high_s16(hi_16_b))),
        vld1q_f32(x_ptr.add(28)),
    );
    vaddvq_f32(vaddq_f32(acc0, acc1))
}

#[inline]
fn quantized_row_dot(row_bytes: &[u8], ggml_type: GgmlType, x: &[f32]) -> f32 {
    match ggml_type {
        GgmlType::F32 => {
            #[cfg(target_arch = "aarch64")]
            if row_bytes.as_ptr().align_offset(4) == 0 {
                let w = unsafe {
                    std::slice::from_raw_parts(row_bytes.as_ptr() as *const f32, x.len())
                };
                return unsafe { dot_f32_neon(w, x) };
            }
            x.iter()
                .enumerate()
                .map(|(i, &xv)| {
                    let o = i * 4;
                    f32::from_le_bytes([
                        row_bytes[o],
                        row_bytes[o + 1],
                        row_bytes[o + 2],
                        row_bytes[o + 3],
                    ]) * xv
                })
                .sum()
        }
        GgmlType::F16 => x
            .iter()
            .enumerate()
            .map(|(i, &xv)| {
                f16_to_f32(u16::from_le_bytes([row_bytes[i * 2], row_bytes[i * 2 + 1]])) * xv
            })
            .sum(),
        GgmlType::Q4_1 => {
            let mut sum = 0.0f32;
            for b in 0..(x.len() / 32) {
                let block = &row_bytes[b * 20..(b + 1) * 20];
                let d = f16_to_f32(u16::from_le_bytes([block[0], block[1]]));
                let m = f16_to_f32(u16::from_le_bytes([block[2], block[3]]));
                let xb = &x[b * 32..(b + 1) * 32];
                for i in 0..16 {
                    let byte = block[4 + i];
                    sum += (d * ((byte & 0x0F) as f32) + m) * xb[i]
                        + (d * ((byte >> 4) as f32) + m) * xb[i + 16];
                }
            }
            sum
        }
        GgmlType::Q8_0 => {
            let mut sum = 0.0f32;
            for b in 0..(x.len() / 32) {
                let block = &row_bytes[b * 34..(b + 1) * 34];
                let scale = f16_to_f32(u16::from_le_bytes([block[0], block[1]]));
                let xb = &x[b * 32..(b + 1) * 32];
                #[cfg(target_arch = "aarch64")]
                let bs =
                    unsafe { dot_q8_0_block_neon(block[2..34].as_ptr() as *const i8, xb.as_ptr()) };
                #[cfg(not(target_arch = "aarch64"))]
                let bs: f32 = (0..32).map(|i| (block[2 + i] as i8 as f32) * xb[i]).sum();
                sum += scale * bs;
            }
            sum
        }
        GgmlType::Q4_0 => {
            let mut sum = 0.0f32;
            for b in 0..(x.len() / 32) {
                let block = &row_bytes[b * 18..(b + 1) * 18];
                let scale = f16_to_f32(u16::from_le_bytes([block[0], block[1]]));
                let xb = &x[b * 32..(b + 1) * 32];
                #[cfg(target_arch = "aarch64")]
                let bs = unsafe { dot_q4_0_block_neon(block[2..18].as_ptr(), xb.as_ptr()) };
                #[cfg(not(target_arch = "aarch64"))]
                let bs: f32 = (0..16)
                    .map(|i| {
                        let byte = block[2 + i];
                        (((byte & 0x0F) as i32 - 8) as f32) * xb[i]
                            + ((((byte >> 4) & 0x0F) as i32 - 8) as f32) * xb[i + 16]
                    })
                    .sum();
                sum += scale * bs;
            }
            sum
        }
        GgmlType::Q4K => {
            let mut sum = 0.0f32;
            for b in 0..(x.len() / 256) {
                let block = &row_bytes[b * 144..(b + 1) * 144];
                let d = f16_to_f32(u16::from_le_bytes([block[0], block[1]]));
                let dmin = f16_to_f32(u16::from_le_bytes([block[2], block[3]]));
                let (scales, qs, xb) = (&block[4..16], &block[16..144], &x[b * 256..(b + 1) * 256]);
                for chunk in 0..4 {
                    let (sc1, m1) = get_scale_min_k4(chunk * 2, scales);
                    let (sc2, m2) = get_scale_min_k4(chunk * 2 + 1, scales);
                    let (d1, min1, d2, min2) = (
                        d * sc1 as f32,
                        dmin * m1 as f32,
                        d * sc2 as f32,
                        dmin * m2 as f32,
                    );
                    for l in 0..32 {
                        let byte = qs[chunk * 32 + l];
                        sum += (d1 * (byte & 0x0F) as f32 - min1) * xb[chunk * 64 + l]
                            + (d2 * (byte >> 4) as f32 - min2) * xb[chunk * 64 + 32 + l];
                    }
                }
            }
            sum
        }
        GgmlType::Q6K => {
            let mut sum = 0.0f32;
            for b in 0..(x.len() / 256) {
                let block = &row_bytes[b * 210..(b + 1) * 210];
                let (ql, qh, scales) = (&block[0..128], &block[128..192], &block[192..208]);
                let d = f16_to_f32(u16::from_le_bytes([block[208], block[209]]));
                let xb = &x[b * 256..(b + 1) * 256];
                for n in 0..2 {
                    for l in 0..32 {
                        let is = l / 16;
                        let q1 =
                            ((ql[n * 64 + l] & 0x0F) | ((qh[n * 32 + l] & 0x03) << 4)) as i8 - 32;
                        let q2 = ((ql[n * 64 + l + 32] & 0x0F)
                            | (((qh[n * 32 + l] >> 2) & 0x03) << 4))
                            as i8
                            - 32;
                        let q3 = ((ql[n * 64 + l] >> 4) | (((qh[n * 32 + l] >> 4) & 0x03) << 4))
                            as i8
                            - 32;
                        let q4 = ((ql[n * 64 + l + 32] >> 4)
                            | (((qh[n * 32 + l] >> 6) & 0x03) << 4))
                            as i8
                            - 32;
                        sum += d
                            * ((scales[n * 8 + is] as i8 as f32) * (q1 as f32) * xb[n * 128 + l]
                                + (scales[n * 8 + is + 2] as i8 as f32)
                                    * (q2 as f32)
                                    * xb[n * 128 + l + 32]
                                + (scales[n * 8 + is + 4] as i8 as f32)
                                    * (q3 as f32)
                                    * xb[n * 128 + l + 64]
                                + (scales[n * 8 + is + 6] as i8 as f32)
                                    * (q4 as f32)
                                    * xb[n * 128 + l + 96]);
                    }
                }
            }
            sum
        }
    }
}

#[derive(Copy, Clone)]
struct MatmulJob {
    raw_ptr: usize,
    gtype: GgmlType,
    row_bytes_len: usize,
    x_ptr: usize,
    x_len: usize,
    out_ptr: usize,
    total_rows: usize,
    num_workers: usize,
}

struct PersistentPool {
    job: std::sync::Mutex<Option<MatmulJob>>,
    gen_id: std::sync::atomic::AtomicUsize,
    done_count: std::sync::atomic::AtomicUsize,
    num_workers: usize,
}

static POOL: std::sync::OnceLock<PersistentPool> = std::sync::OnceLock::new();

fn get_pool() -> &'static PersistentPool {
    POOL.get_or_init(|| {
        let num_workers = 4usize;
        let pool = PersistentPool {
            job: std::sync::Mutex::new(None),
            gen_id: std::sync::atomic::AtomicUsize::new(0),
            done_count: std::sync::atomic::AtomicUsize::new(0),
            num_workers,
        };
        for worker_id in 1..num_workers {
            std::thread::spawn(move || {
                let p = get_pool();
                let mut last_gen = 0usize;
                loop {
                    let mut g = p.gen_id.load(std::sync::atomic::Ordering::Acquire);
                    let mut spins = 0u32;
                    while g == last_gen {
                        if spins < 50_000 {
                            std::hint::spin_loop();
                            spins += 1;
                        } else {
                            std::thread::yield_now();
                        }
                        g = p.gen_id.load(std::sync::atomic::Ordering::Acquire);
                    }
                    last_gen = g;
                    if let Some(job) = *p.job.lock().unwrap() {
                        run_worker_slice(&job, worker_id);
                    }
                    p.done_count
                        .fetch_add(1, std::sync::atomic::Ordering::Release);
                }
            });
        }
        pool
    })
}

#[inline]
fn run_worker_slice(job: &MatmulJob, worker_id: usize) {
    let chunk = job.total_rows.div_ceil(job.num_workers).max(1);
    let start = worker_id * chunk;
    if start >= job.total_rows {
        return;
    }
    let end = (start + chunk).min(job.total_rows);
    unsafe {
        let raw = std::slice::from_raw_parts(
            job.raw_ptr as *const u8,
            job.total_rows * job.row_bytes_len,
        );
        let x = std::slice::from_raw_parts(job.x_ptr as *const f32, job.x_len);
        let out = std::slice::from_raw_parts_mut(job.out_ptr as *mut f32, job.total_rows);
        for r in start..end {
            let off = r * job.row_bytes_len;
            *out.get_unchecked_mut(r) =
                quantized_row_dot(&raw[off..off + job.row_bytes_len], job.gtype, x);
        }
    }
}

fn matmul_parallel(w: &QuantizedTensor, x: &[f32], out: &mut [f32]) {
    let row_bytes_len = (w.cols / w.ggml_type.block_size()) * w.ggml_type.type_size_bytes();
    let pool = get_pool();
    let job = MatmulJob {
        raw_ptr: w.raw_bytes.as_ptr() as usize,
        gtype: w.ggml_type,
        row_bytes_len,
        x_ptr: x.as_ptr() as usize,
        x_len: x.len(),
        out_ptr: out.as_mut_ptr() as usize,
        total_rows: out.len(),
        num_workers: pool.num_workers,
    };
    *pool.job.lock().unwrap() = Some(job);
    pool.done_count
        .store(0, std::sync::atomic::Ordering::Release);
    pool.gen_id
        .fetch_add(1, std::sync::atomic::Ordering::Release);
    run_worker_slice(&job, 0);
    while pool.done_count.load(std::sync::atomic::Ordering::Acquire) < pool.num_workers - 1 {
        std::hint::spin_loop();
    }
}

fn dequantize_row(w: &QuantizedTensor, row: usize, dst: &mut [f32]) {
    let blocks_per_row = w.cols / w.ggml_type.block_size();
    let row_bytes_len = blocks_per_row * w.ggml_type.type_size_bytes();
    let rb = &w.raw_bytes[row * row_bytes_len..(row + 1) * row_bytes_len];
    match w.ggml_type {
        GgmlType::F32 => {
            for (i, d) in dst.iter_mut().enumerate() {
                *d = f32::from_le_bytes([rb[i * 4], rb[i * 4 + 1], rb[i * 4 + 2], rb[i * 4 + 3]]);
            }
        }
        GgmlType::F16 => {
            for (i, d) in dst.iter_mut().enumerate() {
                *d = f16_to_f32(u16::from_le_bytes([rb[i * 2], rb[i * 2 + 1]]));
            }
        }
        GgmlType::Q4_1 => {
            for b in 0..blocks_per_row {
                let block = &rb[b * 20..(b + 1) * 20];
                let d = f16_to_f32(u16::from_le_bytes([block[0], block[1]]));
                let m = f16_to_f32(u16::from_le_bytes([block[2], block[3]]));
                for i in 0..16 {
                    let byte = block[4 + i];
                    dst[b * 32 + i] = d * ((byte & 0x0F) as f32) + m;
                    dst[b * 32 + i + 16] = d * ((byte >> 4) as f32) + m;
                }
            }
        }
        GgmlType::Q8_0 => {
            for b in 0..blocks_per_row {
                let block = &rb[b * 34..(b + 1) * 34];
                let scale = f16_to_f32(u16::from_le_bytes([block[0], block[1]]));
                for i in 0..32 {
                    dst[b * 32 + i] = (block[2 + i] as i8 as f32) * scale;
                }
            }
        }
        GgmlType::Q4_0 => {
            for b in 0..blocks_per_row {
                let block = &rb[b * 18..(b + 1) * 18];
                let scale = f16_to_f32(u16::from_le_bytes([block[0], block[1]]));
                for i in 0..16 {
                    let byte = block[2 + i];
                    dst[b * 32 + i] = ((byte & 0x0F) as i32 - 8) as f32 * scale;
                    dst[b * 32 + i + 16] = (((byte >> 4) & 0x0F) as i32 - 8) as f32 * scale;
                }
            }
        }
        GgmlType::Q4K => {
            for b in 0..blocks_per_row {
                let block = &rb[b * 144..(b + 1) * 144];
                let d = f16_to_f32(u16::from_le_bytes([block[0], block[1]]));
                let dmin = f16_to_f32(u16::from_le_bytes([block[2], block[3]]));
                let (scales, qs) = (&block[4..16], &block[16..144]);
                for chunk in 0..4 {
                    let (sc1, m1) = get_scale_min_k4(chunk * 2, scales);
                    let (sc2, m2) = get_scale_min_k4(chunk * 2 + 1, scales);
                    let (d1, min1, d2, min2) = (
                        d * sc1 as f32,
                        dmin * m1 as f32,
                        d * sc2 as f32,
                        dmin * m2 as f32,
                    );
                    for l in 0..32 {
                        let byte = qs[chunk * 32 + l];
                        dst[b * 256 + chunk * 64 + l] = d1 * (byte & 0x0F) as f32 - min1;
                        dst[b * 256 + chunk * 64 + 32 + l] = d2 * (byte >> 4) as f32 - min2;
                    }
                }
            }
        }
        GgmlType::Q6K => {
            for b in 0..blocks_per_row {
                let block = &rb[b * 210..(b + 1) * 210];
                let (ql, qh, scales) = (&block[0..128], &block[128..192], &block[192..208]);
                let d = f16_to_f32(u16::from_le_bytes([block[208], block[209]]));
                for n in 0..2 {
                    for l in 0..32 {
                        let is = l / 16;
                        let q1 =
                            ((ql[n * 64 + l] & 0x0F) | ((qh[n * 32 + l] & 0x03) << 4)) as i8 - 32;
                        let q2 = ((ql[n * 64 + l + 32] & 0x0F)
                            | (((qh[n * 32 + l] >> 2) & 0x03) << 4))
                            as i8
                            - 32;
                        let q3 = ((ql[n * 64 + l] >> 4) | (((qh[n * 32 + l] >> 4) & 0x03) << 4))
                            as i8
                            - 32;
                        let q4 = ((ql[n * 64 + l + 32] >> 4)
                            | (((qh[n * 32 + l] >> 6) & 0x03) << 4))
                            as i8
                            - 32;
                        dst[b * 256 + n * 128 + l] =
                            d * (scales[n * 8 + is] as i8 as f32) * (q1 as f32);
                        dst[b * 256 + n * 128 + l + 32] =
                            d * (scales[n * 8 + is + 2] as i8 as f32) * (q2 as f32);
                        dst[b * 256 + n * 128 + l + 64] =
                            d * (scales[n * 8 + is + 4] as i8 as f32) * (q3 as f32);
                        dst[b * 256 + n * 128 + l + 96] =
                            d * (scales[n * 8 + is + 6] as i8 as f32) * (q4 as f32);
                    }
                }
            }
        }
    }
}
struct Tokenizer {
    vocab: Vec<String>,
    token_to_id: HashMap<String, u32>,
    merges: HashMap<(String, String), usize>,
    bos_id: u32,
    eos_id: u32,
    eot_id: Option<u32>,
    use_gpt2_spaces: bool,
}

impl Tokenizer {
    fn from_gguf(gguf: &GgufFile) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let vocab = gguf
            .metadata
            .get("tokenizer.ggml.tokens")
            .and_then(|v| v.as_string_array())
            .ok_or("Missing `tokenizer.ggml.tokens` in GGUF metadata")?;

        let mut token_to_id = HashMap::with_capacity(vocab.len());
        let mut use_gpt2_spaces = false;
        for (id, tok) in vocab.iter().enumerate() {
            if tok.contains('\u{0120}') {
                use_gpt2_spaces = true;
            }
            token_to_id.insert(tok.clone(), id as u32);
        }

        let mut merges = HashMap::new();
        if let Some(merge_list) = gguf
            .metadata
            .get("tokenizer.ggml.merges")
            .and_then(|v| v.as_string_array())
        {
            for (rank, pair_str) in merge_list.into_iter().enumerate() {
                if let Some((a, b)) = pair_str.split_once(' ') {
                    merges.insert((a.to_string(), b.to_string()), rank);
                }
            }
        }

        let bos_id = gguf
            .metadata
            .get("tokenizer.ggml.bos_token_id")
            .and_then(|v| v.as_u32())
            .unwrap_or(1);
        let eos_id = gguf
            .metadata
            .get("tokenizer.ggml.eos_token_id")
            .and_then(|v| v.as_u32())
            .unwrap_or(2);
        let eot_id = token_to_id
            .get("<|im_end|>")
            .or_else(|| token_to_id.get("<|eot_id|>"))
            .copied();

        Ok(Self {
            vocab,
            token_to_id,
            merges,
            bos_id,
            eos_id,
            eot_id,
            use_gpt2_spaces,
        })
    }

    fn is_stop_token(&self, id: u32) -> bool {
        id == self.eos_id || self.eot_id == Some(id)
    }

    fn encode(&self, text: &str, add_bos: bool) -> Vec<u32> {
        let mut ids = Vec::new();
        if add_bos {
            ids.push(self.bos_id);
        }
        if text.is_empty() {
            return ids;
        }

        let space_char = if self.use_gpt2_spaces {
            '\u{0120}'
        } else {
            '\u{2581}'
        };
        let normalized = text
            .replace(' ', &space_char.to_string())
            .replace('\n', "\u{010A}");
        let mut symbols: Vec<String> = normalized.chars().map(|c| c.to_string()).collect();

        loop {
            let mut best_rank = usize::MAX;
            let mut best_idx = None;
            for i in 0..symbols.len().saturating_sub(1) {
                if let Some(&rank) = self
                    .merges
                    .get(&(symbols[i].clone(), symbols[i + 1].clone()))
                {
                    if rank < best_rank {
                        best_rank = rank;
                        best_idx = Some(i);
                    }
                }
            }
            match best_idx {
                Some(idx) => {
                    symbols[idx] = format!("{}{}", symbols[idx], symbols[idx + 1]);
                    symbols.remove(idx + 1);
                }
                None => break,
            }
        }

        for sym in symbols {
            if let Some(&id) = self.token_to_id.get(&sym) {
                ids.push(id);
            } else {
                for b in sym.as_bytes() {
                    if let Some(&id) = self.token_to_id.get(&format!("<0x{:02X}>", b)) {
                        ids.push(id);
                    }
                }
            }
        }
        ids
    }

    fn decode_token(&self, id: u32) -> String {
        let Some(tok) = self.vocab.get(id as usize) else {
            return String::new();
        };
        if tok.starts_with("<0x") && tok.ends_with('>') && tok.len() == 6 {
            if let Ok(byte) = u8::from_str_radix(&tok[3..5], 16) {
                return String::from_utf8_lossy(&[byte]).into_owned();
            }
        }
        tok.replace(['\u{2581}', '\u{0120}'], " ")
            .replace('\u{010A}', "\n")
    }
}
struct TransformerConfig {
    dim: usize,
    hidden_dim: usize,
    n_layers: usize,
    n_heads: usize,
    n_kv_heads: usize,
    vocab_size: usize,
    max_seq_len: usize,
    rms_norm_eps: f32,
    rope_freq_base: f32,
    neox_rope: bool,
}

struct LayerWeights {
    attn_norm: Vec<f32>,
    wq: QuantizedTensor,
    wk: QuantizedTensor,
    wv: QuantizedTensor,
    bq: Option<Vec<f32>>,
    bk: Option<Vec<f32>>,
    bv: Option<Vec<f32>>,
    wo: QuantizedTensor,
    ffn_norm: Vec<f32>,
    w_gate: QuantizedTensor,
    w_up: QuantizedTensor,
    w_down: QuantizedTensor,
}

struct TransformerModel {
    cfg: TransformerConfig,
    tokenizer: Tokenizer,
    token_embd: QuantizedTensor,
    output_norm: Vec<f32>,
    output_weight: QuantizedTensor,
    layers: Vec<LayerWeights>,
}

struct KvCache {
    k_cache: Vec<Vec<f32>>,
    v_cache: Vec<Vec<f32>>,
}

impl KvCache {
    fn new(cfg: &TransformerConfig) -> Self {
        let kv_dim = (cfg.dim / cfg.n_heads) * cfg.n_kv_heads;
        let size = cfg.max_seq_len * kv_dim;
        Self {
            k_cache: vec![vec![0.0; size]; cfg.n_layers],
            v_cache: vec![vec![0.0; size]; cfg.n_layers],
        }
    }
}

fn load_f32_vector(gguf: &GgufFile, name: &str) -> Result<Vec<f32>, Box<dyn Error + Send + Sync>> {
    let t = gguf
        .tensors
        .get(name)
        .ok_or_else(|| format!("Missing tensor: {}", name))?;
    let mut out = vec![0.0f32; t.rows * t.cols];
    dequantize_row(t, 0, &mut out);
    Ok(out)
}

fn try_load_f32_vector(gguf: &GgufFile, name: &str) -> Option<Vec<f32>> {
    let t = gguf.tensors.get(name)?;
    let mut out = vec![0.0f32; t.rows * t.cols];
    dequantize_row(t, 0, &mut out);
    Some(out)
}

impl TransformerModel {
    fn from_gguf(gguf: GgufFile) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let arch = gguf
            .metadata
            .get("general.architecture")
            .and_then(|v| v.as_str())
            .unwrap_or("llama")
            .to_string();
        let get_u32 = |suffix: &str| -> Result<usize, Box<dyn Error + Send + Sync>> {
            let key = format!("{}.{}", arch, suffix);
            gguf.metadata
                .get(&key)
                .and_then(|v| v.as_u32())
                .map(|v| v as usize)
                .ok_or_else(|| format!("Missing: {}", key).into())
        };

        let dim = get_u32("embedding_length")?;
        let hidden_dim = get_u32("feed_forward_length")?;
        let n_layers = get_u32("block_count")?;
        let n_heads = get_u32("attention.head_count")?;
        let n_kv_heads = get_u32("attention.head_count_kv").unwrap_or(n_heads);
        let max_seq_len = get_u32("context_length").unwrap_or(4096).min(2048);
        let rms_norm_eps = gguf
            .metadata
            .get(&format!("{}.attention.layer_norm_rms_epsilon", arch))
            .and_then(|v| v.as_f32())
            .unwrap_or(1e-5);
        let rope_freq_base = gguf
            .metadata
            .get(&format!("{}.rope.freq_base", arch))
            .and_then(|v| v.as_f32())
            .unwrap_or(10000.0);
        let neox_rope =
            arch.contains("qwen") || arch.contains("stablelm") || arch.contains("gpt_neox");

        let tokenizer = Tokenizer::from_gguf(&gguf)?;
        let vocab_size = tokenizer.vocab.len();
        let token_embd = gguf
            .tensors
            .get("token_embd.weight")
            .cloned()
            .ok_or("Missing token_embd.weight")?;
        let output_norm = load_f32_vector(&gguf, "output_norm.weight")?;
        let output_weight = gguf
            .tensors
            .get("output.weight")
            .cloned()
            .unwrap_or_else(|| token_embd.clone());

        let mut layers = Vec::with_capacity(n_layers);
        for l in 0..n_layers {
            let get_t = |suffix: &str| -> Result<QuantizedTensor, Box<dyn Error + Send + Sync>> {
                let name = format!("blk.{}.{}", l, suffix);
                gguf.tensors
                    .get(&name)
                    .cloned()
                    .ok_or_else(|| format!("Missing: {}", name).into())
            };
            layers.push(LayerWeights {
                attn_norm: load_f32_vector(&gguf, &format!("blk.{}.attn_norm.weight", l))?,
                wq: get_t("attn_q.weight")?,
                wk: get_t("attn_k.weight")?,
                wv: get_t("attn_v.weight")?,
                bq: try_load_f32_vector(&gguf, &format!("blk.{}.attn_q.bias", l)),
                bk: try_load_f32_vector(&gguf, &format!("blk.{}.attn_k.bias", l)),
                bv: try_load_f32_vector(&gguf, &format!("blk.{}.attn_v.bias", l)),
                wo: get_t("attn_output.weight")?,
                ffn_norm: load_f32_vector(&gguf, &format!("blk.{}.ffn_norm.weight", l))?,
                w_gate: get_t("ffn_gate.weight")?,
                w_up: get_t("ffn_up.weight")?,
                w_down: get_t("ffn_down.weight")?,
            });
        }

        Ok(Self {
            cfg: TransformerConfig {
                dim,
                hidden_dim,
                n_layers,
                n_heads,
                n_kv_heads,
                vocab_size,
                max_seq_len,
                rms_norm_eps,
                rope_freq_base,
                neox_rope,
            },
            tokenizer,
            token_embd,
            output_norm,
            output_weight,
            layers,
        })
    }

    fn rms_norm(out: &mut [f32], x: &[f32], weight: &[f32], eps: f32) {
        let ss: f32 = x.iter().map(|&v| v * v).sum::<f32>() / (x.len() as f32);
        let inv_rms = 1.0 / (ss + eps).sqrt();
        for i in 0..x.len() {
            out[i] = weight[i] * (inv_rms * x[i]);
        }
    }

    fn apply_rope(vec: &mut [f32], pos: usize, head_dim: usize, freq_base: f32, neox: bool) {
        let half = head_dim / 2;
        for h_start in (0..vec.len()).step_by(head_dim) {
            if neox {
                for i in 0..half {
                    let freq = 1.0 / freq_base.powf(((2 * i) as f32) / (head_dim as f32));
                    let (sin_v, cos_v) = ((pos as f32) * freq).sin_cos();
                    let (v0, v1) = (vec[h_start + i], vec[h_start + i + half]);
                    vec[h_start + i] = v0 * cos_v - v1 * sin_v;
                    vec[h_start + i + half] = v0 * sin_v + v1 * cos_v;
                }
            } else {
                for i in (0..head_dim).step_by(2) {
                    let freq = 1.0 / freq_base.powf((i as f32) / (head_dim as f32));
                    let (sin_v, cos_v) = ((pos as f32) * freq).sin_cos();
                    let (v0, v1) = (vec[h_start + i], vec[h_start + i + 1]);
                    vec[h_start + i] = v0 * cos_v - v1 * sin_v;
                    vec[h_start + i + 1] = v0 * sin_v + v1 * cos_v;
                }
            }
        }
    }
}
impl TransformerModel {
    fn forward_token(&self, token: u32, pos: usize, kv: &mut KvCache) -> Vec<f32> {
        let dim = self.cfg.dim;
        let head_dim = dim / self.cfg.n_heads;
        let kv_dim = head_dim * self.cfg.n_kv_heads;
        let kv_mul = self.cfg.n_heads / self.cfg.n_kv_heads;

        let mut x = vec![0.0f32; dim];
        dequantize_row(&self.token_embd, token as usize, &mut x);
        let (mut xb, mut q, mut attn_out, mut proj_out) = (
            vec![0.0; dim],
            vec![0.0; dim],
            vec![0.0; dim],
            vec![0.0; dim],
        );
        let (mut k, mut v) = (vec![0.0; kv_dim], vec![0.0; kv_dim]);
        let (mut hb, mut hb2) = (
            vec![0.0; self.cfg.hidden_dim],
            vec![0.0; self.cfg.hidden_dim],
        );

        for (l, layer) in self.layers.iter().enumerate() {
            Self::rms_norm(&mut xb, &x, &layer.attn_norm, self.cfg.rms_norm_eps);
            matmul_parallel(&layer.wq, &xb, &mut q);
            matmul_parallel(&layer.wk, &xb, &mut k);
            matmul_parallel(&layer.wv, &xb, &mut v);

            if let Some(bq) = &layer.bq {
                for i in 0..dim {
                    q[i] += bq[i];
                }
            }
            if let Some(bk) = &layer.bk {
                for i in 0..kv_dim {
                    k[i] += bk[i];
                }
            }
            if let Some(bv) = &layer.bv {
                for i in 0..kv_dim {
                    v[i] += bv[i];
                }
            }

            Self::apply_rope(
                &mut q,
                pos,
                head_dim,
                self.cfg.rope_freq_base,
                self.cfg.neox_rope,
            );
            Self::apply_rope(
                &mut k,
                pos,
                head_dim,
                self.cfg.rope_freq_base,
                self.cfg.neox_rope,
            );

            let cache_offset = pos * kv_dim;
            kv.k_cache[l][cache_offset..cache_offset + kv_dim].copy_from_slice(&k);
            kv.v_cache[l][cache_offset..cache_offset + kv_dim].copy_from_slice(&v);

            attn_out.fill(0.0);
            let scale = 1.0 / (head_dim as f32).sqrt();
            let mut att_scores = vec![0.0f32; pos + 1];

            for h in 0..self.cfg.n_heads {
                let q_head = &q[h * head_dim..(h + 1) * head_dim];
                let kv_h = h / kv_mul;
                for (t, att) in att_scores.iter_mut().enumerate().take(pos + 1) {
                    let k_off = t * kv_dim + kv_h * head_dim;
                    let dot: f32 = q_head
                        .iter()
                        .zip(&kv.k_cache[l][k_off..k_off + head_dim])
                        .map(|(a, b)| a * b)
                        .sum();
                    *att = dot * scale;
                }
                let max_s = att_scores.iter().copied().fold(f32::NEG_INFINITY, f32::max);
                let mut sum_exp = 0.0f32;
                for s in &mut att_scores {
                    *s = (*s - max_s).exp();
                    sum_exp += *s;
                }
                for s in &mut att_scores {
                    *s /= sum_exp;
                }

                let out_head = &mut attn_out[h * head_dim..(h + 1) * head_dim];
                for (t, &w_att) in att_scores.iter().enumerate().take(pos + 1) {
                    let v_off = t * kv_dim + kv_h * head_dim;
                    let v_head = &kv.v_cache[l][v_off..v_off + head_dim];
                    for d in 0..head_dim {
                        out_head[d] += w_att * v_head[d];
                    }
                }
            }

            matmul_parallel(&layer.wo, &attn_out, &mut proj_out);
            for i in 0..dim {
                x[i] += proj_out[i];
            }

            Self::rms_norm(&mut xb, &x, &layer.ffn_norm, self.cfg.rms_norm_eps);
            matmul_parallel(&layer.w_gate, &xb, &mut hb);
            matmul_parallel(&layer.w_up, &xb, &mut hb2);
            for i in 0..self.cfg.hidden_dim {
                hb[i] = (hb[i] / (1.0 + (-hb[i]).exp())) * hb2[i];
            }
            matmul_parallel(&layer.w_down, &hb, &mut proj_out);
            for i in 0..dim {
                x[i] += proj_out[i];
            }
        }

        Self::rms_norm(&mut xb, &x, &self.output_norm, self.cfg.rms_norm_eps);
        let mut logits = vec![0.0f32; self.cfg.vocab_size];
        matmul_parallel(&self.output_weight, &xb, &mut logits);
        logits
    }
    fn sample_token(
        logits: &mut [f32],
        recent: &[u32],
        temp: f32,
        top_k: usize,
        top_p: f32,
        rep_pen: f32,
    ) -> u32 {
        if rep_pen > 1.0 {
            for &tok in recent.iter().rev().take(64) {
                if let Some(l) = logits.get_mut(tok as usize) {
                    if *l > 0.0 {
                        *l /= rep_pen;
                    } else {
                        *l *= rep_pen;
                    }
                }
            }
        }
        if temp <= 0.05 {
            return logits
                .iter()
                .enumerate()
                .max_by(|a, b| a.1.total_cmp(b.1))
                .map(|(i, _)| i as u32)
                .unwrap_or(0);
        }
        let mut indexed: Vec<(usize, f32)> = logits
            .iter()
            .enumerate()
            .map(|(i, &l)| (i, l / temp))
            .collect();
        indexed.sort_unstable_by(|a, b| b.1.total_cmp(&a.1));
        if top_k > 0 && top_k < indexed.len() {
            indexed.truncate(top_k);
        }

        let max_l = indexed[0].1;
        let mut sum_exp = 0.0f32;
        for (_, v) in &mut indexed {
            *v = (*v - max_l).exp();
            sum_exp += *v;
        }
        for (_, v) in &mut indexed {
            *v /= sum_exp;
        }

        let (mut cum_prob, mut cutoff) = (0.0f32, indexed.len());
        for (i, (_, p)) in indexed.iter().enumerate() {
            cum_prob += *p;
            if cum_prob >= top_p {
                cutoff = i + 1;
                break;
            }
        }
        indexed.truncate(cutoff);

        let norm: f32 = indexed.iter().map(|(_, p)| *p).sum();
        let mut seed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as u64 | 1)
            .unwrap_or(88172645463325252);
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let r = ((seed as f32) / (u64::MAX as f32)) * norm;

        let mut cdf = 0.0f32;
        for &(id, p) in &indexed {
            cdf += p;
            if r <= cdf {
                return id as u32;
            }
        }
        indexed[0].0 as u32
    }
}

#[derive(Deserialize)]
struct ApiChatRequest {
    messages: Vec<ApiMessage>,
    #[serde(default = "default_temp")]
    temperature: f32,
    #[serde(default = "default_max_tokens")]
    max_tokens: usize,
    #[serde(default)]
    stream: bool,
    #[serde(default = "default_top_k")]
    top_k: usize,
    #[serde(default = "default_top_p")]
    top_p: f32,
    #[serde(default = "default_rep_pen")]
    repeat_penalty: f32,
}
fn default_temp() -> f32 {
    0.2
}
fn default_max_tokens() -> usize {
    1024
}
fn default_top_k() -> usize {
    40
}
fn default_top_p() -> f32 {
    0.9
}
fn default_rep_pen() -> f32 {
    1.1
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum ApiContent {
    Text(String),
    Parts(Vec<ApiContentPart>),
}

#[derive(Deserialize, Serialize)]
struct ApiContentPart {
    #[serde(default)]
    text: String,
}

impl ApiContent {
    fn as_text(&self) -> String {
        match self {
            ApiContent::Text(s) => s.clone(),
            ApiContent::Parts(parts) => parts
                .iter()
                .map(|p| p.text.as_str())
                .collect::<Vec<_>>()
                .join(""),
        }
    }
}

#[derive(Deserialize, Serialize)]
struct ApiMessage {
    role: String,
    content: ApiContent,
}

fn format_chatml_prompt(messages: &[ApiMessage]) -> String {
    let mut prompt = String::new();
    for m in messages {
        prompt.push_str(&format!(
            "<|im_start|>{}\n{}<|im_end|>\n",
            m.role,
            m.content.as_text()
        ));
    }
    prompt.push_str("<|im_start|>assistant\n");
    prompt
}

async fn read_full_http_body(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let (mut raw, mut tmp) = (Vec::with_capacity(8192), [0u8; 4096]);
    let header_end;
    loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if raw.len() > 65536 {
            return None;
        }
    }
    let headers = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let content_length = headers
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    if content_length > 2 * 1024 * 1024 {
        return None;
    }
    while raw.len() < header_end + content_length {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
    }
    Some((
        headers,
        raw[header_end..raw.len().min(header_end + content_length)].to_vec(),
    ))
}
async fn handle_http_client(
    mut stream: TcpStream,
    model: Arc<TransformerModel>,
    infer_lock: Arc<Mutex<()>>,
) {
    let Some((headers, body_bytes)) = read_full_http_body(&mut stream).await else {
        return;
    };
    if !headers.starts_with("POST /v1/chat/completions") {
        let _ = stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nNot Found")
            .await;
        return;
    }
    let req: ApiChatRequest = match serde_json::from_slice(&body_bytes) {
        Ok(r) => r,
        Err(e) => {
            let err = json!({ "error": { "message": format!("Invalid JSON: {}", e) } }).to_string();
            let _ = stream.write_all(format!("HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}", err.len(), err).as_bytes()).await;
            return;
        }
    };

    let _guard = infer_lock.lock().await;
    let mut history_tokens = model
        .tokenizer
        .encode(&format_chatml_prompt(&req.messages), true);
    println!(
        "[ENGINE] Request received: {} prompt tokens, max_tokens={}, stream={}",
        history_tokens.len(),
        req.max_tokens,
        req.stream
    );

    if req.stream {
        if stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\n\r\n").await.is_err() {
            return;
        }
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
        let model_clone = Arc::clone(&model);

        let gen_handle = tokio::task::spawn_blocking(move || {
            let t0 = std::time::Instant::now();
            let (mut kv, mut next_token) = (KvCache::new(&model_clone.cfg), 0u32);
            let max_ctx = model_clone.cfg.max_seq_len.saturating_sub(1);
            for (pos, &tok) in history_tokens.iter().take(max_ctx).enumerate() {
                let mut logits = model_clone.forward_token(tok, pos, &mut kv);
                next_token = TransformerModel::sample_token(
                    &mut logits,
                    &history_tokens,
                    req.temperature,
                    req.top_k,
                    req.top_p,
                    req.repeat_penalty,
                );
            }
            println!(
                "[ENGINE] Prefill finished in {:.1}s",
                t0.elapsed().as_secs_f32()
            );
            let start_gen = history_tokens.len().min(max_ctx);
            for step in 0..req.max_tokens {
                let pos = start_gen + step;
                if pos >= max_ctx || model_clone.tokenizer.is_stop_token(next_token) {
                    break;
                }
                history_tokens.push(next_token);
                let piece = model_clone.tokenizer.decode_token(next_token);
                if tx.send(piece).is_err() {
                    break;
                }
                let mut logits = model_clone.forward_token(next_token, pos, &mut kv);
                next_token = TransformerModel::sample_token(
                    &mut logits,
                    &history_tokens,
                    req.temperature,
                    req.top_k,
                    req.top_p,
                    req.repeat_penalty,
                );
            }
            println!(
                "[ENGINE] Generation complete in {:.1}s",
                t0.elapsed().as_secs_f32()
            );
        });

        while let Some(piece) = rx.recv().await {
            let sse = format!(
                "data: {}\n\n",
                json!({ "choices": [{ "delta": { "content": piece } }] })
            );
            if stream.write_all(sse.as_bytes()).await.is_err() {
                break;
            }
            let _ = stream.flush().await;
        }
        let _ = gen_handle.await;
        let _ = stream.write_all(b"data: [DONE]\n\n").await;
        let _ = stream.flush().await;
    } else {
        let model_clone = Arc::clone(&model);
        let generated = tokio::task::spawn_blocking(move || {
            let t0 = std::time::Instant::now();
            let (mut kv, mut next_token, mut out_text) =
                (KvCache::new(&model_clone.cfg), 0u32, String::new());
            let max_ctx = model_clone.cfg.max_seq_len.saturating_sub(1);
            for (pos, &tok) in history_tokens.iter().take(max_ctx).enumerate() {
                let mut logits = model_clone.forward_token(tok, pos, &mut kv);
                next_token = TransformerModel::sample_token(
                    &mut logits,
                    &history_tokens,
                    req.temperature,
                    req.top_k,
                    req.top_p,
                    req.repeat_penalty,
                );
            }
            let start_gen = history_tokens.len().min(max_ctx);
            for step in 0..req.max_tokens {
                let pos = start_gen + step;
                if pos >= max_ctx || model_clone.tokenizer.is_stop_token(next_token) {
                    break;
                }
                history_tokens.push(next_token);
                out_text.push_str(&model_clone.tokenizer.decode_token(next_token));
                let mut logits = model_clone.forward_token(next_token, pos, &mut kv);
                next_token = TransformerModel::sample_token(
                    &mut logits,
                    &history_tokens,
                    req.temperature,
                    req.top_k,
                    req.top_p,
                    req.repeat_penalty,
                );
            }
            println!(
                "[ENGINE] Non-stream generation complete in {:.1}s",
                t0.elapsed().as_secs_f32()
            );
            out_text
        })
        .await
        .unwrap_or_default();

        let body =
            json!({ "choices": [{ "message": { "role": "assistant", "content": generated } }] })
                .to_string();
        let _ = stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}", body.len(), body).as_bytes()).await;
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let args: Vec<String> = env::args().collect();
    let (mut model_path, mut port) = (String::from("model.gguf"), 8080u16);
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--model" | "-m" if i + 1 < args.len() => {
                model_path = args[i + 1].clone();
                i += 1;
            }
            "--port" | "-p" if i + 1 < args.len() => {
                port = args[i + 1].parse().unwrap_or(8080);
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }

    println!(
        "Loading GGUF model from `{}` into ARM64-optimized Rust engine...",
        model_path
    );
    let model = Arc::new(TransformerModel::from_gguf(GgufFile::load(&model_path)?)?);
    println!(
        "Loaded Transformer: dim={}, layers={}, heads={}, kv_heads={}, vocab={}, neox_rope={}",
        model.cfg.dim,
        model.cfg.n_layers,
        model.cfg.n_heads,
        model.cfg.n_kv_heads,
        model.cfg.vocab_size,
        model.cfg.neox_rope
    );

    let addr = format!("127.0.0.1:{}", port);
    let listener = TcpListener::bind(&addr).await?;
    let infer_lock = Arc::new(Mutex::new(()));
    println!(
        "Pure-Rust OpenAI-compatible server listening on http://{}/v1",
        addr
    );
    loop {
        let (stream, _) = listener.accept().await?;
        let (m, lock) = (Arc::clone(&model), Arc::clone(&infer_lock));
        tokio::spawn(async move {
            handle_http_client(stream, m, lock).await;
        });
    }
}
