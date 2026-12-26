//! Минимальная `fake`-приманка для TLS ClientHello (Linux/Android).
//!
//! Портировано из `net_surgeon/src/bypass/socket.rs` (приём ByeDPI:
//! `mmap` + `pipe2` + `vmsplice` + `splice` + `IP_TTL` + `TCP_MD5SIG`,
//! без raw-сокетов и без root).

#[cfg(any(target_os = "linux", target_os = "android"))]
mod imp {
    use std::io;
    use std::net::TcpStream;
    use std::os::fd::AsRawFd;
    use std::thread;
    use std::time::Duration;

    const SEND_WAIT: Duration = Duration::from_millis(40);

    struct FakePage {
        ptr: *mut libc::c_void,
        len: usize,
    }

    impl FakePage {
        fn new(data: &[u8]) -> Option<Self> {
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    data.len(),
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                return None;
            }
            let page = Self { ptr, len: data.len() };
            page.overwrite(data);
            Some(page)
        }

        fn overwrite(&self, data: &[u8]) {
            let n = data.len().min(self.len);
            unsafe {
                std::ptr::copy_nonoverlapping(data.as_ptr(), self.ptr.cast::<u8>(), n);
            }
        }
    }

    impl Drop for FakePage {
        fn drop(&mut self) {
            unsafe { libc::munmap(self.ptr, self.len) };
        }
    }

    fn get_ttl(fd: libc::c_int) -> Option<u32> {
        let mut ttl: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_TTL,
                (&mut ttl as *mut libc::c_int).cast(),
                &mut len,
            )
        };
        (rc == 0 && ttl > 0).then_some(ttl as u32)
    }

    fn set_ttl(fd: libc::c_int, ttl: u32) -> bool {
        let v = ttl as libc::c_int;
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_TTL,
                (&v as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        rc == 0
    }

    fn set_md5sig(fd: libc::c_int, key_len: u16) -> bool {
        #[repr(C)]
        struct TcpMd5Sig {
            addr: libc::sockaddr_storage,
            flags: u8,
            prefixlen: u8,
            keylen: u16,
            ifindex: libc::c_int,
            key: [u8; 80],
        }
        let mut md5: TcpMd5Sig = unsafe { std::mem::zeroed() };
        md5.keylen = key_len;
        let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        let rc = unsafe {
            libc::getpeername(
                fd,
                (&mut md5.addr as *mut libc::sockaddr_storage).cast(),
                &mut len,
            )
        };
        if rc != 0 {
            return false;
        }
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_MD5SIG,
                (&md5 as *const TcpMd5Sig).cast(),
                std::mem::size_of::<TcpMd5Sig>() as libc::socklen_t,
            )
        };
        rc == 0
    }

    fn splice_page(fd: libc::c_int, page: &FakePage) -> io::Result<()> {
        let mut pipe = [0 as libc::c_int; 2];
        if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        struct Close([libc::c_int; 2]);
        impl Drop for Close {
            fn drop(&mut self) {
                unsafe {
                    libc::close(self.0[0]);
                    libc::close(self.0[1]);
                }
            }
        }
        let _close = Close(pipe);

        let iov = libc::iovec {
            iov_base: page.ptr,
            iov_len: page.len,
        };
        let queued = unsafe { libc::vmsplice(pipe[1], &iov, 1, libc::SPLICE_F_GIFT) };
        if queued < 0 {
            return Err(io::Error::last_os_error());
        }
        if queued as usize != page.len {
            return Err(io::Error::other("incomplete vmsplice"));
        }

        let mut left = page.len;
        for _ in 0..100 {
            let n = unsafe {
                libc::splice(pipe[0], std::ptr::null_mut(), fd, std::ptr::null_mut(), left, 0)
            };
            if n > 0 {
                left -= n as usize;
                if left == 0 {
                    return Ok(());
                }
                continue;
            }
            if n == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                thread::sleep(Duration::from_millis(1));
                continue;
            }
            return Err(err);
        }
        Err(io::Error::other("incomplete splice"))
    }

    /// Строит TLS ClientHello с поддельным SNI, добитый до ровно `target_len` байт.
    pub fn build_decoy_hello(sni: &str, target_len: usize) -> Option<Vec<u8>> {
        let host = sni.as_bytes();
        // SNI extension
        let mut sni_ext = Vec::with_capacity(host.len() + 9);
        let name_list_len = (host.len() + 3) as u16;
        sni_ext.extend_from_slice(&[0x00, 0x00]); // type: server_name
        sni_ext.extend_from_slice(&(name_list_len + 2).to_be_bytes());
        sni_ext.extend_from_slice(&name_list_len.to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        // Supported versions (TLS 1.3 + 1.2)
        let sv_ext = [0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03];

        // Минимальный ClientHello без padding: 5 (record) + 4 (handshake) + 2 (ver) + 32 (rand)
        // + 1 (sid len=0) + 4 (ciphers: 2 bytes len + 1 suite) + 2 (comp) + 2 (exts len) + exts
        let base_exts_len = sni_ext.len() + sv_ext.len();
        let min_len = 5 + 4 + 2 + 32 + 1 + 4 + 2 + 2 + base_exts_len;
        if target_len < min_len {
            return None;
        }
        let pad_total = target_len - min_len;
        let mut pad_ext = Vec::new();
        if pad_total >= 4 {
            let pad_data = pad_total - 4;
            pad_ext.extend_from_slice(&[0x00, 0x15]); // type: padding
            pad_ext.extend_from_slice(&(pad_data as u16).to_be_bytes());
            pad_ext.resize(pad_ext.len() + pad_data, 0);
        } else if pad_total > 0 {
            return None;
        }

        let exts_len = (base_exts_len + pad_ext.len()) as u16;
        let body_len = 2 + 32 + 1 + 4 + 2 + 2 + exts_len as usize;
        let record_len = 4 + body_len;

        let mut out = Vec::with_capacity(target_len);
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&(record_len as u16).to_be_bytes());
        out.push(0x01); // ClientHello
        out.extend_from_slice(&[
            ((body_len >> 16) & 0xff) as u8,
            ((body_len >> 8) & 0xff) as u8,
            (body_len & 0xff) as u8,
        ]);
        out.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        out.extend_from_slice(&[0x42; 32]); // random
        out.push(0x00); // session id len
        out.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // TLS_AES_128_GCM_SHA256
        out.extend_from_slice(&[0x01, 0x00]); // compression: null
        out.extend_from_slice(&exts_len.to_be_bytes());
        out.extend_from_slice(&sni_ext);
        out.extend_from_slice(&sv_ext);
        out.extend_from_slice(&pad_ext);
        debug_assert_eq!(out.len(), target_len);
        Some(out)
    }

    /// Отправляет `decoy` с низким TTL (и опционально `TCP_MD5SIG`), ждёт `SEND_WAIT`,
    /// подменяет страницу на `real` и возвращает TTL/подпись обратно.
    pub fn send_fake_hello(
        stream: &TcpStream,
        real: &[u8],
        fake_sni: &str,
        ttl: u32,
        use_md5sig: bool,
    ) -> io::Result<bool> {
        let Some(decoy) = build_decoy_hello(fake_sni, real.len()) else {
            return Ok(false);
        };
        let Some(page) = FakePage::new(&decoy) else {
            return Ok(false);
        };
        let fd = stream.as_raw_fd();
        let original_ttl = get_ttl(fd).unwrap_or(64);
        if !set_ttl(fd, ttl) {
            return Ok(false);
        }
        let signed = use_md5sig && set_md5sig(fd, 5);
        if use_md5sig && !signed {
            // Ядро не даёт MD5SIG — продолжаем только на TTL.
            if std::env::var("AGROUTE_VERBOSE").is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true")) {
                eprintln!("agroute fake: TCP_MD5SIG недоступен, пробую только TTL={ttl}");
            }
        }

        let sent = splice_page(fd, &page);
        if sent.is_ok() {
            thread::sleep(SEND_WAIT);
        }
        page.overwrite(real);
        if signed {
            let _ = set_md5sig(fd, 0);
        }
        let restored = set_ttl(fd, original_ttl);
        sent?;
        if !restored {
            return Err(io::Error::other("failed to restore IP_TTL"));
        }
        Ok(true)
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub use imp::send_fake_hello;

#[cfg(any(target_os = "linux", target_os = "android"))]
#[cfg(test)]
mod tests {
    use super::imp::build_decoy_hello;

    #[test]
    fn decoy_matches_exact_length() {
        let d = build_decoy_hello("www.google.com", 512).expect("should build");
        assert_eq!(d.len(), 512);
        assert_eq!(&d[..3], &[0x16, 0x03, 0x01]);
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn send_fake_hello(
    _stream: &std::net::TcpStream,
    _real: &[u8],
    _fake_sni: &str,
    _ttl: u32,
    _use_md5sig: bool,
) -> std::io::Result<bool> {
    Ok(false)
}
