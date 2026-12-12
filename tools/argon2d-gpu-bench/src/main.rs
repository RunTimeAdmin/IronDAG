//! Stream B Argon2d hash rate on a GPU (roadmap 3.5).
//!
//! Runs Argon2d with the consensus parameters (64 MiB, one pass, one lane, version
//! 0x13, 32-byte tag, the Stream B salt) on the first OpenCL GPU. The 64 MiB memory
//! fill runs on the GPU, one 32-wide work-group per hash. The host does H0, the two
//! seed blocks and the tag: a few Blake2b calls per hash, about 0.1% of the work.
//! Before timing, every hash of the first batch is checked against the `argon2`
//! crate the node uses.
//!
//! Usage: argon2d-gpu-bench [seconds per size] [batch sizes...]
//! Defaults: 30 seconds, batches of 28 56 84 112 128 hashes.
//! Needs only the GPU driver's OpenCL.dll / libOpenCL.so, no SDK.

use blake2::digest::{Update, VariableOutput};
use blake2::{Blake2b512, Blake2bVar, Digest};
use std::ffi::{c_char, c_void, CString};
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Same as `STREAM_B_MEMORY_KIB` in irondag-blockchain/src/pow.rs.
const BLOCKS: u32 = 64 * 1024;
/// Same as `STREAM_B_SALT` in irondag-blockchain/src/pow.rs.
const SALT: &[u8] = b"IronDAG Stream B PoW v1";
const TAG_LEN: usize = 32;
const BLOCK_BYTES: usize = 1024;
const BLOCK_WORDS: usize = 128;
/// Blocks per kernel launch, to keep each launch well under the Windows display
/// driver's 2-second watchdog.
const CHUNK: u32 = 16 * 1024;
const BUFFERS: usize = 4;

type Handle = *mut c_void;

const CL_SUCCESS: i32 = 0;
const CL_DEVICE_TYPE_GPU: u64 = 1 << 2;
const CL_DEVICE_NAME: u32 = 0x102B;
const CL_DEVICE_MAX_MEM_ALLOC_SIZE: u32 = 0x1010;
const CL_DEVICE_GLOBAL_MEM_SIZE: u32 = 0x101F;
const CL_DEVICE_MAX_COMPUTE_UNITS: u32 = 0x1002;
const CL_DRIVER_VERSION: u32 = 0x102D;
const CL_MEM_READ_WRITE: u64 = 1;
const CL_PROGRAM_BUILD_LOG: u32 = 0x1183;
const CL_TRUE: u32 = 1;

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryA(name: *const c_char) -> Handle;
    fn GetProcAddress(module: Handle, name: *const c_char) -> Handle;
}

#[cfg(unix)]
extern "C" {
    fn dlopen(name: *const c_char, flags: i32) -> Handle;
    fn dlsym(module: Handle, name: *const c_char) -> Handle;
}

/// Opens the system OpenCL loader, which the GPU driver installs.
fn open_library(name: &str) -> Handle {
    let c = CString::new(name).expect("no nul");
    // SAFETY: plain library load by name.
    #[cfg(windows)]
    let h = unsafe { LoadLibraryA(c.as_ptr()) };
    // SAFETY: as above; 2 is RTLD_NOW.
    #[cfg(unix)]
    let h = unsafe { dlopen(c.as_ptr(), 2) };
    assert!(
        !h.is_null(),
        "could not load {name}; is a GPU driver with OpenCL installed?"
    );
    h
}

fn symbol(lib: Handle, name: &str) -> Handle {
    let c = CString::new(name).expect("no nul");
    // SAFETY: symbol lookup in a loaded library.
    #[cfg(windows)]
    let p = unsafe { GetProcAddress(lib, c.as_ptr()) };
    // SAFETY: as above.
    #[cfg(unix)]
    let p = unsafe { dlsym(lib, c.as_ptr()) };
    assert!(!p.is_null(), "OpenCL loader has no {name}");
    p
}

/// A non-null entry point from `lib` as the function pointer type `F`.
///
/// # Safety
/// `F` must be an `extern "system"` function pointer type matching the symbol.
unsafe fn entry<F: Copy>(lib: Handle, name: &str) -> F {
    assert_eq!(
        size_of::<F>(),
        size_of::<Handle>(),
        "{name}: not a function pointer type"
    );
    let p = symbol(lib, name);
    // SAFETY: same size, checked above; the caller vouches for the signature.
    unsafe { std::mem::transmute_copy::<Handle, F>(&p) }
}

/// The OpenCL 1.2 entry points this tool uses, loaded at run time. The library
/// stays loaded for the life of the process.
struct Cl {
    get_platform_ids: unsafe extern "system" fn(u32, *mut Handle, *mut u32) -> i32,
    get_device_ids: unsafe extern "system" fn(Handle, u64, u32, *mut Handle, *mut u32) -> i32,
    get_device_info: unsafe extern "system" fn(Handle, u32, usize, *mut c_void, *mut usize) -> i32,
    create_context: unsafe extern "system" fn(
        *const isize,
        u32,
        *const Handle,
        *const c_void,
        *mut c_void,
        *mut i32,
    ) -> Handle,
    create_command_queue: unsafe extern "system" fn(Handle, Handle, u64, *mut i32) -> Handle,
    create_program_with_source: unsafe extern "system" fn(
        Handle,
        u32,
        *const *const c_char,
        *const usize,
        *mut i32,
    ) -> Handle,
    build_program: unsafe extern "system" fn(
        Handle,
        u32,
        *const Handle,
        *const c_char,
        *const c_void,
        *mut c_void,
    ) -> i32,
    get_program_build_info:
        unsafe extern "system" fn(Handle, Handle, u32, usize, *mut c_void, *mut usize) -> i32,
    create_kernel: unsafe extern "system" fn(Handle, *const c_char, *mut i32) -> Handle,
    create_buffer: unsafe extern "system" fn(Handle, u64, usize, *mut c_void, *mut i32) -> Handle,
    release_mem_object: unsafe extern "system" fn(Handle) -> i32,
    set_kernel_arg: unsafe extern "system" fn(Handle, u32, usize, *const c_void) -> i32,
    enqueue_nd_range_kernel: unsafe extern "system" fn(
        Handle,
        Handle,
        u32,
        *const usize,
        *const usize,
        *const usize,
        u32,
        *const Handle,
        *mut Handle,
    ) -> i32,
    enqueue_write_buffer: unsafe extern "system" fn(
        Handle,
        Handle,
        u32,
        usize,
        usize,
        *const c_void,
        u32,
        *const Handle,
        *mut Handle,
    ) -> i32,
    enqueue_read_buffer: unsafe extern "system" fn(
        Handle,
        Handle,
        u32,
        usize,
        usize,
        *mut c_void,
        u32,
        *const Handle,
        *mut Handle,
    ) -> i32,
    finish: unsafe extern "system" fn(Handle) -> i32,
}

fn check(code: i32, what: &str) {
    if code != CL_SUCCESS {
        panic!("{what} failed with OpenCL error {code}");
    }
}

impl Cl {
    fn load() -> Cl {
        let name = if cfg!(windows) {
            "OpenCL.dll"
        } else {
            "libOpenCL.so.1"
        };
        let lib = open_library(name);
        macro_rules! sym {
            ($name:literal) => {
                // SAFETY: the field's type matches the entry point's signature in
                // the OpenCL 1.2 headers.
                unsafe { entry(lib, $name) }
            };
        }
        Cl {
            get_platform_ids: sym!("clGetPlatformIDs"),
            get_device_ids: sym!("clGetDeviceIDs"),
            get_device_info: sym!("clGetDeviceInfo"),
            create_context: sym!("clCreateContext"),
            create_command_queue: sym!("clCreateCommandQueue"),
            create_program_with_source: sym!("clCreateProgramWithSource"),
            build_program: sym!("clBuildProgram"),
            get_program_build_info: sym!("clGetProgramBuildInfo"),
            create_kernel: sym!("clCreateKernel"),
            create_buffer: sym!("clCreateBuffer"),
            release_mem_object: sym!("clReleaseMemObject"),
            set_kernel_arg: sym!("clSetKernelArg"),
            enqueue_nd_range_kernel: sym!("clEnqueueNDRangeKernel"),
            enqueue_write_buffer: sym!("clEnqueueWriteBuffer"),
            enqueue_read_buffer: sym!("clEnqueueReadBuffer"),
            finish: sym!("clFinish"),
        }
    }

    fn device_bytes(&self, dev: Handle, param: u32) -> Vec<u8> {
        let mut len = 0usize;
        // SAFETY: size query, then a read into a buffer of that size.
        unsafe {
            check(
                (self.get_device_info)(dev, param, 0, std::ptr::null_mut(), &mut len),
                "clGetDeviceInfo",
            );
            let mut v = vec![0u8; len];
            check(
                (self.get_device_info)(
                    dev,
                    param,
                    len,
                    v.as_mut_ptr().cast(),
                    std::ptr::null_mut(),
                ),
                "clGetDeviceInfo",
            );
            v
        }
    }

    fn device_string(&self, dev: Handle, param: u32) -> String {
        let v = self.device_bytes(dev, param);
        String::from_utf8_lossy(&v)
            .trim_end_matches('\0')
            .trim()
            .to_string()
    }

    fn device_u64(&self, dev: Handle, param: u32) -> u64 {
        let v = self.device_bytes(dev, param);
        let mut b = [0u8; 8];
        b[..v.len().min(8)].copy_from_slice(&v[..v.len().min(8)]);
        u64::from_le_bytes(b)
    }

    fn arg<T>(&self, kernel: Handle, index: u32, value: &T) {
        // SAFETY: value points to a live T of the size passed.
        check(
            unsafe {
                (self.set_kernel_arg)(kernel, index, size_of::<T>(), (value as *const T).cast())
            },
            "clSetKernelArg",
        );
    }
}

/// RFC 9106 H': variable-length Blake2b.
fn h_prime(out: &mut [u8], parts: &[&[u8]]) {
    let len = (out.len() as u32).to_le_bytes();
    if out.len() <= 64 {
        let mut h = Blake2bVar::new(out.len()).expect("blake2b output length");
        h.update(&len);
        for p in parts {
            h.update(p);
        }
        h.finalize_variable(out).expect("blake2b output length");
        return;
    }
    let r = out.len().div_ceil(32) - 2;
    let mut h = Blake2b512::new();
    Digest::update(&mut h, len);
    for p in parts {
        Digest::update(&mut h, p);
    }
    let mut v: [u8; 64] = h.finalize().into();
    out[..32].copy_from_slice(&v[..32]);
    for i in 1..r {
        v = Blake2b512::digest(v).into();
        out[32 * i..32 * i + 32].copy_from_slice(&v[..32]);
    }
    let mut h = Blake2bVar::new(out.len() - 32 * r).expect("blake2b output length");
    h.update(&v);
    h.finalize_variable(&mut out[32 * r..])
        .expect("blake2b output length");
}

/// The two seed blocks of one hash, as little-endian words.
fn seed_blocks(password: &[u8], words: &mut [u64]) {
    let le = |x: u32| x.to_le_bytes();
    let mut h = Blake2b512::new();
    for field in [1u32, TAG_LEN as u32, BLOCKS, 1, 0x13, 0] {
        // lanes, tag length, memory, passes, version, type (0 = Argon2d)
        Digest::update(&mut h, le(field));
    }
    Digest::update(&mut h, le(password.len() as u32));
    Digest::update(&mut h, password);
    Digest::update(&mut h, le(SALT.len() as u32));
    Digest::update(&mut h, SALT);
    Digest::update(&mut h, le(0)); // no secret
    Digest::update(&mut h, le(0)); // no associated data
    let h0: [u8; 64] = h.finalize().into();
    let mut block = [0u8; BLOCK_BYTES];
    for j in 0..2u32 {
        h_prime(&mut block, &[&h0, &le(j), &le(0)]);
        for (w, c) in words[j as usize * BLOCK_WORDS..][..BLOCK_WORDS]
            .iter_mut()
            .zip(block.as_chunks::<8>().0)
        {
            *w = u64::from_le_bytes(*c);
        }
    }
}

fn tag(last_block: &[u64]) -> [u8; TAG_LEN] {
    let bytes: Vec<u8> = last_block.iter().flat_map(|w| w.to_le_bytes()).collect();
    let mut out = [0u8; TAG_LEN];
    h_prime(&mut out, &[&bytes]);
    out
}

/// A stand-in PoW preimage: fixed bytes plus an 8-byte nonce. Its length only
/// changes H0, which is negligible next to the fill.
fn preimage(nonce: u64) -> Vec<u8> {
    let mut p = vec![0x5au8; 160];
    p.extend_from_slice(&nonce.to_le_bytes());
    p
}

fn reference(password: &[u8]) -> [u8; TAG_LEN] {
    let params = argon2::Params::new(BLOCKS, 1, 1, Some(TAG_LEN)).expect("params");
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2d, argon2::Version::V0x13, params);
    let mut out = [0u8; TAG_LEN];
    a.hash_password_into(password, SALT, &mut out)
        .expect("argon2");
    out
}

/// Samples `nvidia-smi` power and clocks while a measurement runs, if present.
struct PowerSampler {
    child: Option<std::process::Child>,
    samples: Arc<Mutex<Vec<(f64, f64, f64)>>>,
}

impl PowerSampler {
    fn start() -> PowerSampler {
        let samples = Arc::new(Mutex::new(Vec::new()));
        let child = Command::new("nvidia-smi")
            .args([
                "--query-gpu=power.draw,clocks.mem,utilization.gpu",
                "--format=csv,noheader,nounits",
                "-lms",
                "500",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok();
        let mut child = child;
        if let Some(out) = child.as_mut().and_then(|c| c.stdout.take()) {
            let s = Arc::clone(&samples);
            std::thread::spawn(move || {
                for line in BufReader::new(out).lines().map_while(Result::ok) {
                    let f: Vec<f64> = line
                        .split(',')
                        .filter_map(|x| x.trim().parse().ok())
                        .collect();
                    if f.len() == 3 {
                        s.lock().expect("lock").push((f[0], f[1], f[2]));
                    }
                }
            });
        }
        PowerSampler { child, samples }
    }

    /// Mean watts, memory clock (MHz) and GPU utilisation (%), skipping the first
    /// two seconds of ramp-up.
    fn stop(mut self) -> Option<(f64, f64, f64)> {
        if let Some(c) = self.child.as_mut() {
            let _ = c.kill();
            let _ = c.wait();
        }
        let s = self.samples.lock().expect("lock");
        let s: Vec<_> = s.iter().skip(4).collect();
        if s.is_empty() {
            return None;
        }
        let n = s.len() as f64;
        Some((
            s.iter().map(|x| x.0).sum::<f64>() / n,
            s.iter().map(|x| x.1).sum::<f64>() / n,
            s.iter().map(|x| x.2).sum::<f64>() / n,
        ))
    }
}

struct Gpu {
    cl: Cl,
    ctx: Handle,
    queue: Handle,
    kernel: Handle,
    device: Handle,
}

impl Gpu {
    fn open() -> Gpu {
        let cl = Cl::load();
        // SAFETY: standard OpenCL setup; every pointer passed is valid for the call.
        unsafe {
            let mut n = 0u32;
            check(
                (cl.get_platform_ids)(0, std::ptr::null_mut(), &mut n),
                "clGetPlatformIDs",
            );
            let mut platforms = vec![std::ptr::null_mut(); n as usize];
            check(
                (cl.get_platform_ids)(n, platforms.as_mut_ptr(), std::ptr::null_mut()),
                "clGetPlatformIDs",
            );
            let device = platforms
                .iter()
                .find_map(|&p| {
                    let mut d: Handle = std::ptr::null_mut();
                    let mut nd = 0u32;
                    ((cl.get_device_ids)(p, CL_DEVICE_TYPE_GPU, 1, &mut d, &mut nd) == CL_SUCCESS
                        && nd > 0)
                        .then_some(d)
                })
                .expect("no OpenCL GPU found");
            let mut err = 0i32;
            let ctx = (cl.create_context)(
                std::ptr::null(),
                1,
                &device,
                std::ptr::null(),
                std::ptr::null_mut(),
                &mut err,
            );
            check(err, "clCreateContext");
            let queue = (cl.create_command_queue)(ctx, device, 0, &mut err);
            check(err, "clCreateCommandQueue");
            let src = include_str!("argon2d.cl");
            let src_ptr = src.as_ptr().cast::<c_char>();
            let src_len = src.len();
            let program = (cl.create_program_with_source)(ctx, 1, &src_ptr, &src_len, &mut err);
            check(err, "clCreateProgramWithSource");
            let opts = CString::new("-cl-std=CL1.2").expect("no nul");
            let built = (cl.build_program)(
                program,
                1,
                &device,
                opts.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
            );
            if built != CL_SUCCESS {
                let mut len = 0usize;
                (cl.get_program_build_info)(
                    program,
                    device,
                    CL_PROGRAM_BUILD_LOG,
                    0,
                    std::ptr::null_mut(),
                    &mut len,
                );
                let mut log = vec![0u8; len];
                (cl.get_program_build_info)(
                    program,
                    device,
                    CL_PROGRAM_BUILD_LOG,
                    len,
                    log.as_mut_ptr().cast(),
                    std::ptr::null_mut(),
                );
                panic!(
                    "kernel build failed ({built}):\n{}",
                    String::from_utf8_lossy(&log)
                );
            }
            let name = CString::new("argon2d_fill").expect("no nul");
            let kernel = (cl.create_kernel)(program, name.as_ptr(), &mut err);
            check(err, "clCreateKernel");
            Gpu {
                cl,
                ctx,
                queue,
                kernel,
                device,
            }
        }
    }

    fn buffer(&self, bytes: usize) -> Handle {
        let mut err = 0i32;
        // SAFETY: device allocation with no host pointer.
        let b = unsafe {
            (self.cl.create_buffer)(
                self.ctx,
                CL_MEM_READ_WRITE,
                bytes,
                std::ptr::null_mut(),
                &mut err,
            )
        };
        check(err, "clCreateBuffer");
        b
    }
}

/// Device memory for `n` concurrent hashes.
struct Batch<'a> {
    gpu: &'a Gpu,
    n: usize,
    lanes: Vec<Handle>,
    per_buf: u32,
    seeds: Handle,
    out: Handle,
}

impl<'a> Batch<'a> {
    fn new(gpu: &'a Gpu, n: usize) -> Batch<'a> {
        let lane_bytes = BLOCKS as usize * BLOCK_BYTES;
        let per_buf = n.div_ceil(BUFFERS);
        let lanes = (0..BUFFERS)
            .map(|b| {
                let here = per_buf.min(n.saturating_sub(b * per_buf)).max(1);
                gpu.buffer(here * lane_bytes)
            })
            .collect();
        Batch {
            gpu,
            n,
            lanes,
            per_buf: per_buf as u32,
            seeds: gpu.buffer(n * 2 * BLOCK_BYTES),
            out: gpu.buffer(n * BLOCK_BYTES),
        }
    }

    /// Hashes `passwords` (exactly `n`) and returns their tags.
    fn run(&self, passwords: &[Vec<u8>]) -> Vec<[u8; TAG_LEN]> {
        assert_eq!(passwords.len(), self.n);
        let cl = &self.gpu.cl;
        let mut seeds = vec![0u64; self.n * 2 * BLOCK_WORDS];
        for (p, s) in passwords
            .iter()
            .zip(seeds.as_chunks_mut::<{ 2 * BLOCK_WORDS }>().0)
        {
            seed_blocks(p, s);
        }
        let k = self.gpu.kernel;
        // SAFETY: buffers are sized for n hashes; the host vectors outlive the
        // blocking reads and writes.
        unsafe {
            check(
                (cl.enqueue_write_buffer)(
                    self.gpu.queue,
                    self.seeds,
                    CL_TRUE,
                    0,
                    seeds.len() * 8,
                    seeds.as_ptr().cast(),
                    0,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                ),
                "clEnqueueWriteBuffer",
            );
            for (i, b) in self.lanes.iter().enumerate() {
                cl.arg(k, i as u32, b);
            }
            cl.arg(k, 4, &self.per_buf);
            cl.arg(k, 5, &self.seeds);
            cl.arg(k, 6, &self.out);
            let global = self.n * 32;
            let local = 32usize;
            let mut start = 0u32;
            while start < BLOCKS {
                let end = (start + CHUNK).min(BLOCKS);
                cl.arg(k, 7, &start);
                cl.arg(k, 8, &end);
                check(
                    (cl.enqueue_nd_range_kernel)(
                        self.gpu.queue,
                        k,
                        1,
                        std::ptr::null(),
                        &global,
                        &local,
                        0,
                        std::ptr::null(),
                        std::ptr::null_mut(),
                    ),
                    "clEnqueueNDRangeKernel",
                );
                start = end;
            }
            let mut last = vec![0u64; self.n * BLOCK_WORDS];
            check(
                (cl.enqueue_read_buffer)(
                    self.gpu.queue,
                    self.out,
                    CL_TRUE,
                    0,
                    last.len() * 8,
                    last.as_mut_ptr().cast(),
                    0,
                    std::ptr::null(),
                    std::ptr::null_mut(),
                ),
                "clEnqueueReadBuffer",
            );
            check((cl.finish)(self.gpu.queue), "clFinish");
            last.as_chunks::<BLOCK_WORDS>()
                .0
                .iter()
                .map(|b| tag(b))
                .collect()
        }
    }
}

impl Drop for Batch<'_> {
    fn drop(&mut self) {
        for b in self.lanes.iter().chain([&self.seeds, &self.out]) {
            // SAFETY: each handle was created by clCreateBuffer and is released once.
            unsafe { (self.gpu.cl.release_mem_object)(*b) };
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let secs: f64 = args
        .next()
        .map(|s| s.parse().expect("seconds"))
        .unwrap_or(30.0);
    let sizes: Vec<usize> = {
        let v: Vec<usize> = args.map(|s| s.parse().expect("batch size")).collect();
        if v.is_empty() {
            vec![28, 56, 84, 112, 128]
        } else {
            v
        }
    };

    let gpu = Gpu::open();
    let cl = &gpu.cl;
    println!("device: {}", cl.device_string(gpu.device, CL_DEVICE_NAME));
    println!(
        "driver: {}",
        cl.device_string(gpu.device, CL_DRIVER_VERSION)
    );
    println!(
        "compute units: {}, global memory: {} MiB, largest allocation: {} MiB",
        cl.device_u64(gpu.device, CL_DEVICE_MAX_COMPUTE_UNITS) & 0xFFFF_FFFF,
        cl.device_u64(gpu.device, CL_DEVICE_GLOBAL_MEM_SIZE) >> 20,
        cl.device_u64(gpu.device, CL_DEVICE_MAX_MEM_ALLOC_SIZE) >> 20
    );
    println!(
        "params: Argon2d v0x13, {BLOCKS} KiB, t=1, p=1, {TAG_LEN}-byte tag, salt {:?}",
        std::str::from_utf8(SALT).unwrap_or("?")
    );

    let mut nonce = 0u64;
    for &n in &sizes {
        let batch = Batch::new(&gpu, n);
        let passwords: Vec<Vec<u8>> = (0..n as u64).map(|i| preimage(nonce + i)).collect();
        nonce += n as u64;

        // Check every hash of this first batch against the argon2 crate.
        let got = batch.run(&passwords);
        // Four CPU threads, so at most 256 MiB of reference memory at once.
        let want: Vec<[u8; TAG_LEN]> = std::thread::scope(|s| {
            let handles: Vec<_> = passwords
                .chunks(n.div_ceil(4))
                .map(|chunk| {
                    s.spawn(move || chunk.iter().map(|p| reference(p)).collect::<Vec<_>>())
                })
                .collect();
            handles
                .into_iter()
                .flat_map(|h| h.join().expect("reference thread"))
                .collect()
        });
        let bad = got.iter().zip(&want).filter(|(a, b)| a != b).count();
        if bad > 0 {
            eprintln!("batch {n}: {bad} of {n} GPU hashes differ from the argon2 crate");
            std::process::exit(1);
        }

        let power = PowerSampler::start();
        let t0 = Instant::now();
        let mut hashes = 0u64;
        while t0.elapsed().as_secs_f64() < secs {
            let passwords: Vec<Vec<u8>> = (0..n as u64).map(|i| preimage(nonce + i)).collect();
            nonce += n as u64;
            batch.run(&passwords);
            hashes += n as u64;
        }
        let took = t0.elapsed().as_secs_f64();
        let rate = hashes as f64 / took;
        // One hash writes 64 MiB and reads about 64 MiB of reference blocks.
        let traffic_gb = rate * 2.0 * (BLOCKS as f64 * BLOCK_BYTES as f64) / 1e9;
        match power.stop() {
            Some((watts, mem_mhz, util)) => println!(
                "batch {n:>4}: {n} of {n} match argon2 crate; {rate:8.1} H/s over {took:.0} s, ~{traffic_gb:.0} GB/s, {watts:.0} W, {:.1} H/J, mem clock {mem_mhz:.0} MHz, util {util:.0}%",
                rate / watts
            ),
            None => println!(
                "batch {n:>4}: {n} of {n} match argon2 crate; {rate:8.1} H/s over {took:.0} s, ~{traffic_gb:.0} GB/s (no power reading)"
            ),
        }
    }
}
