use crate::api::{get_api, get_trampoline, hook, log};
use std::collections::HashSet;
use std::ffi::c_void;
use std::ptr::null;
use std::sync::{LazyLock, RwLock};

pub fn init() {
    #[cfg(target_os = "windows")]
    windows_hook::init();

    #[cfg(target_os = "android")]
    android_hook::init();

    LibNative_Tempest_Downloader::init();
}

#[allow(non_snake_case)]
pub mod LibNative_Tempest_Downloader {
    use std::collections::HashSet;
    use std::ffi::c_void;
    use std::sync::{LazyLock, RwLock};
    use crate::api::{get_api, get_trampoline, hook, log};

    static mut RESTART_ADDR: usize = 0;

    type RestartFn = extern "C" fn(this: *const c_void, immediately: bool);

    type DisposeFn = extern "C" fn(this: *const c_void, disposing: bool);

    type StartFn = extern "C" fn(this: *const c_void, handler: *const c_void) -> *const c_void;

    static DOWNLOADER_INSTANCES: LazyLock<RwLock<HashSet<usize>>> =
        LazyLock::new(|| RwLock::new(HashSet::new()));

    extern "C" fn dispose(this: *const c_void, disposing: bool) {
        if let Ok(mut instances) = DOWNLOADER_INSTANCES.write() {
            instances.remove(&(this as usize));
        }
        let orig_fn: DisposeFn =
            unsafe { std::mem::transmute(get_trampoline(dispose as *const () as _)) };
        orig_fn(this, disposing);
    }

    extern "C" fn start(this: *const c_void, handler: *const c_void) -> *const c_void {
        if let Ok(mut instances) = DOWNLOADER_INSTANCES.write() {
            instances.insert(this as usize);
        }
        let orig_fn: StartFn =
            unsafe { std::mem::transmute(get_trampoline(start as *const () as _)) };
        orig_fn(this, handler)
    }

    pub fn restart() {
        unsafe {
            if RESTART_ADDR == 0 {
                return;
            }
        }
        let restart_fn: RestartFn = unsafe { std::mem::transmute(RESTART_ADDR) };
        if let Ok(guard) = DOWNLOADER_INSTANCES.read() {
            for inst in &*guard {
                restart_fn(inst.clone() as _, true);
            }
        }
    }

    pub fn init(){
        if let Some(api) = get_api() {
            unsafe {
                let native = (api.il2cpp_get_assembly_image)(c"LibNative.Runtime".as_ptr());
                if native.is_null() {
                    log("Not found LibNative.Runtime Image".to_string());
                    return;
                }
                let downloader = (api.il2cpp_get_class)(
                    native,
                    c"LibNative.Tempest".as_ptr(),
                    c"Downloader".as_ptr(),
                );
                if downloader.is_null() {
                    log("Not found LibNative.Tempest.Downloader Class".to_string());
                    return;
                }
                let _start = (api.il2cpp_get_method_addr)(downloader, c"Start".as_ptr(), 1);
                let _dispose = (api.il2cpp_get_method_addr)(downloader, c"Dispose".as_ptr(), 1);
                RESTART_ADDR = (api.il2cpp_get_method_addr)(downloader, c"Restart".as_ptr(), 1) as _;
                if !_start.is_null() {
                    hook(_start as _, start as *const () as _);
                } else {
                    log("Not found Start Method".to_string());
                }
                if !_dispose.is_null() {
                    hook(_dispose as _, dispose as *const () as _);
                } else {
                    log("Not found Dispose Method".to_string());
                }
            }
        }
    }
}

#[cfg(target_os = "windows")]
mod windows_hook {
    use crate::api::{get_trampoline, hook};
    use crate::common;
    use std::ffi::c_int;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use windows_sys::Win32::Networking::WinSock::{
        ADDRINFOW, AF_INET, AF_INET6, IN_ADDR, IN6_ADDR, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6,
        SOCKET, SOCKET_ERROR, bind, getsockname,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows_sys::{s, w};

    type GetAddrInfoWFn = extern "system" fn(
        p_node_name: *const u16,
        p_service_name: *const u16,
        p_hints: *const ADDRINFOW,
        pp_result: *mut *mut ADDRINFOW,
    ) -> c_int;

    #[allow(non_camel_case_types)]
    type connectFn =
        unsafe extern "system" fn(s: SOCKET, name: *const SOCKADDR, name_len: c_int) -> c_int;

    pub fn init() {
        unsafe {
            let ws2_32_module = GetModuleHandleW(w!("ws2_32.dll"));
            if !ws2_32_module.is_null() {
                if let Some(get_addr_info_w_addr) =
                    GetProcAddress(ws2_32_module, s!("GetAddrInfoW"))
                {
                    hook(
                        get_addr_info_w_addr as usize,
                        get_addr_info_w as *const () as usize,
                    );
                }
                if let Some(connect_addr) = GetProcAddress(ws2_32_module, s!("connect")) {
                    hook(connect_addr as usize, connect as *const () as usize);
                }
            }
        }
    }

    unsafe fn pcwstr_to_string(p: *const u16) -> Option<String> {
        if p.is_null() {
            return None;
        }
        const MAX_LEN: usize = 4096;
        let mut len = 0usize;
        while len < MAX_LEN {
            if unsafe { std::ptr::read(p.add(len)) } == 0 {
                break;
            }
            len += 1;
        }

        let slice = unsafe { std::slice::from_raw_parts(p, len) };
        Some(String::from_utf16_lossy(slice))
    }

    unsafe extern "system" fn get_addr_info_w(
        node_name: *const u16,
        service_name: *const u16,
        hints: *const ADDRINFOW,
        result: *mut *mut ADDRINFOW,
    ) -> c_int {
        let orig_fn: GetAddrInfoWFn =
            unsafe { std::mem::transmute(get_trampoline(get_addr_info_w as *const () as usize)) };
        let rc = orig_fn(node_name, service_name, hints, result);
        if rc == 0 && !node_name.is_null() && !result.is_null() {
            let domain = unsafe { pcwstr_to_string(node_name) }.unwrap();
            if !common::is_host_matched(&domain) {
                return rc;
            }
            let mut cur = unsafe { *result };
            let mut ips: Vec<IpAddr> = Vec::new();
            while !cur.is_null() {
                let addr = unsafe { *cur };
                if let Some(ip) = get_addr(addr.ai_addr, addr.ai_addrlen as i32) {
                    ips.push(ip.ip());
                }
                cur = addr.ai_next;
            }
            common::add_dns_record(domain, ips);
        }
        rc
    }

    unsafe extern "system" fn connect(s: SOCKET, name: *mut SOCKADDR, name_len: c_int) -> c_int {
        let orig_fn: connectFn =
            unsafe { std::mem::transmute(get_trampoline(connect as *const () as _)) };
        if let Some(addr) = get_addr(name, name_len) {
            if let common::ConnectDecision::Redirect { sockaddr } = common::decide(addr) {
                let (win_sockaddr, size) = make_sockaddr(sockaddr);
                if let Some(target) = ensure_local_port(s) {
                    common::insert_bridge_target_info(target, addr);
                }
                let res = unsafe { orig_fn(s, &win_sockaddr as *const _, size as _) };
                return res;
            }
        }
        unsafe { orig_fn(s, name, name_len) }
    }

    fn ensure_local_port(s: SOCKET) -> Option<u16> {
        if let Some(port) = get_local_port(s) {
            if port != 0 {
                return Some(port);
            }
        }

        let mut local_addr: SOCKADDR_IN = unsafe { std::mem::zeroed() };
        local_addr.sin_family = AF_INET;
        local_addr.sin_port = 0;
        local_addr.sin_addr.S_un.S_addr = u32::from(Ipv4Addr::LOCALHOST).to_be();

        let ret = unsafe {
            bind(
                s,
                &local_addr as *const SOCKADDR_IN as *const SOCKADDR,
                size_of::<SOCKADDR_IN>() as i32,
            )
        };
        if ret == SOCKET_ERROR {
            return None;
        }
        get_local_port(s)
    }

    fn get_local_port(s: SOCKET) -> Option<u16> {
        let mut addr: SOCKADDR_IN = unsafe { std::mem::zeroed() };
        let mut len = size_of::<SOCKADDR_IN>() as i32;

        let ret =
            unsafe { getsockname(s, &mut addr as *mut SOCKADDR_IN as *mut SOCKADDR, &mut len) };
        if ret == SOCKET_ERROR {
            return None;
        }

        if addr.sin_family == AF_INET {
            Some(u16::from_be(addr.sin_port))
        } else {
            None
        }
    }
    fn make_sockaddr(addr: SocketAddr) -> (SOCKADDR, usize) {
        match addr {
            SocketAddr::V4(addr) => {
                let sin = SOCKADDR_IN {
                    sin_family: AF_INET,
                    sin_port: addr.port().to_be(),
                    sin_addr: IN_ADDR {
                        S_un: unsafe {
                            std::mem::transmute::<u32, _>(u32::from_ne_bytes(addr.ip().octets()))
                        },
                    },
                    sin_zero: [0; 8],
                };
                (
                    unsafe { *(&sin as *const SOCKADDR_IN as *const SOCKADDR) },
                    size_of::<SOCKADDR_IN>(),
                )
            }
            SocketAddr::V6(addr) => {
                let mut sin6 = SOCKADDR_IN6 {
                    sin6_family: AF_INET6,
                    sin6_port: addr.port().to_be(),
                    sin6_flowinfo: addr.flowinfo(),
                    sin6_addr: IN6_ADDR {
                        u: unsafe { std::mem::transmute::<[u8; 16], _>(addr.ip().octets()) },
                    },
                    Anonymous: Default::default(),
                };
                sin6.Anonymous.sin6_scope_id = addr.scope_id();
                (
                    unsafe { *(&sin6 as *const SOCKADDR_IN6 as *const SOCKADDR) },
                    size_of::<SOCKADDR_IN6>(),
                )
            }
        }
    }

    fn get_addr(addr: *const SOCKADDR, len: i32) -> Option<SocketAddr> {
        if addr.is_null() {
            return None;
        }
        unsafe {
            match (*addr).sa_family as u16 {
                AF_INET => {
                    if len < size_of::<SOCKADDR_IN>() as i32
                        || (addr as usize) % align_of::<SOCKADDR_IN>() != 0
                    {
                        return None;
                    }
                    let sin = &*(addr as *const SOCKADDR_IN);
                    let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.S_un.S_addr));
                    let port = u16::from_be(sin.sin_port);
                    Some(SocketAddr::new(IpAddr::from(ip), port))
                }
                AF_INET6 => {
                    if len < size_of::<SOCKADDR_IN6>() as i32
                        || (addr as usize) % align_of::<SOCKADDR_IN6>() != 0
                    {
                        return None;
                    }
                    let sin6 = &*(addr as *const SOCKADDR_IN6);
                    let ip = Ipv6Addr::from(sin6.sin6_addr.u.Byte);
                    let port = u16::from_be(sin6.sin6_port);
                    Some(SocketAddr::new(IpAddr::from(ip), port))
                }
                _ => None,
            }
        }
    }
}

#[cfg(target_os = "android")]
mod android_hook {
    use crate::api::{get_trampoline, hook};
    use crate::common::{self, BridgeTargetInfo, ConnectDecision};
    use libc::{
        AF_INET, AF_INET6, RTLD_DEFAULT, SO_TYPE, SOCK_STREAM, SOL_SOCKET, addrinfo, bind, c_char,
        c_int, c_void, dlsym, getsockname, getsockopt, in_addr, sockaddr, sockaddr_in,
        sockaddr_in6, sockaddr_storage, socklen_t,
    };
    use std::ffi::CStr;
    use std::mem::{size_of, zeroed};
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    type GetAddrInfoFn = unsafe extern "C" fn(
        node: *const c_char,
        service: *const c_char,
        hints: *const addrinfo,
        res: *mut *mut addrinfo,
    ) -> c_int;

    type ConnectFn =
        unsafe extern "C" fn(sockfd: c_int, addr: *const sockaddr, addrlen: socklen_t) -> c_int;

    pub fn init() {
        unsafe {
            let dns_sym = dlsym(RTLD_DEFAULT, c"getaddrinfo".as_ptr());
            if !dns_sym.is_null() {
                let _ = hook(dns_sym as usize, get_addr_info as *const () as usize);
            }
            let conn_sym = dlsym(RTLD_DEFAULT, c"connect".as_ptr());
            if !conn_sym.is_null() {
                let _ = hook(conn_sym as usize, connect as *const () as usize);
            }
        }
    }

    unsafe extern "C" fn get_addr_info(
        node: *const c_char,
        service: *const c_char,
        hints: *const addrinfo,
        res: *mut *mut addrinfo,
    ) -> c_int {
        let tramp = get_trampoline(get_addr_info as *const () as usize);
        if tramp == 0 {
            return -1;
        }
        let orig_fn: GetAddrInfoFn = std::mem::transmute(tramp);
        let rc = orig_fn(node, service, hints, res);

        if rc == 0 && !node.is_null() && !res.is_null() {
            if let Ok(domain) = unsafe { CStr::from_ptr(node) }.to_str() {
                if common::is_host_matched(&domain.to_string()) {
                    let mut cur = unsafe { *res };
                    let mut ips = Vec::new();
                    let mut guard = 0usize;
                    while !cur.is_null() && guard < 64 {
                        guard += 1;
                        let info = unsafe { &*cur };
                        if let Some(sa) = unsafe { parse_sockaddr(info.ai_addr, info.ai_addrlen) } {
                            ips.push(sa.ip());
                        }
                        cur = info.ai_next;
                    }
                    if !ips.is_empty() {
                        common::add_dns_record(domain.to_string(), ips);
                    }
                }
            }
        }
        rc
    }

    unsafe extern "C" fn connect(
        sockfd: c_int,
        addr: *const sockaddr,
        addrlen: socklen_t,
    ) -> c_int {
        let tramp = get_trampoline(connect as *const () as usize);
        if tramp == 0 {
            return -1;
        }
        let orig_fn: ConnectFn = std::mem::transmute(tramp);

        if let Some(target_addr) = parse_sockaddr(addr, addrlen) {
            if let ConnectDecision::Redirect { sockaddr } = common::decide(target_addr) {
                let (storage, size) = make_sockaddr_storage(sockaddr);
                let family = if sockaddr.is_ipv4() {
                    AF_INET
                } else {
                    AF_INET6
                };
                if let Some(local_port) = ensure_local_port(sockfd, family) {
                    common::insert_bridge_target_info(
                        local_port,
                        BridgeTargetInfo {
                            addr: target_addr,
                            domain,
                        },
                    );
                }
                return orig_fn(
                    sockfd,
                    &storage as *const sockaddr_storage as *const sockaddr,
                    size,
                );
            }
        }

        orig_fn(sockfd, addr, addrlen)
    }

    unsafe fn get_local_port(sockfd: c_int) -> Option<u16> {
        let mut storage: sockaddr_storage = zeroed();
        let mut len = size_of::<sockaddr_storage>() as socklen_t;
        if getsockname(sockfd, &mut storage as *mut _ as *mut sockaddr, &mut len) != 0 {
            return None;
        }
        match storage.ss_family as c_int {
            AF_INET => {
                let sin = &*(&storage as *const _ as *const sockaddr_in);
                let port = u16::from_be(sin.sin_port);
                (port != 0).then_some(port)
            }
            AF_INET6 => {
                let sin6 = &*(&storage as *const _ as *const sockaddr_in6);
                let port = u16::from_be(sin6.sin6_port);
                (port != 0).then_some(port)
            }
            _ => None,
        }
    }

    unsafe fn ensure_local_port(sockfd: c_int, family: c_int) -> Option<u16> {
        if let Some(port) = get_local_port(sockfd) {
            return Some(port);
        }

        let mut sock_type: c_int = 0;
        let mut opt_len = size_of::<c_int>() as socklen_t;
        if unsafe {
            getsockopt(
                sockfd,
                SOL_SOCKET,
                SO_TYPE,
                &mut sock_type as *mut _ as *mut c_void,
                &mut opt_len,
            )
        } != 0
            || sock_type != SOCK_STREAM
        {
            return None;
        }

        let rc = if family == AF_INET {
            let mut local: sockaddr_in = zeroed();
            local.sin_family = AF_INET as libc::sa_family_t;
            local.sin_port = 0;
            local.sin_addr = in_addr {
                s_addr: u32::from(Ipv4Addr::LOCALHOST).to_be(),
            };
            unsafe {
                bind(
                    sockfd,
                    &local as *const sockaddr_in as *const sockaddr,
                    size_of::<sockaddr_in>() as socklen_t,
                )
            }
        } else {
            let mut local: sockaddr_in6 = zeroed();
            local.sin6_family = AF_INET6 as libc::sa_family_t;
            local.sin6_port = 0;
            local.sin6_addr.s6_addr = Ipv6Addr::LOCALHOST.octets();
            unsafe {
                bind(
                    sockfd,
                    &local as *const sockaddr_in6 as *const sockaddr,
                    size_of::<sockaddr_in6>() as socklen_t,
                )
            }
        };

        if rc != 0 {
            return None;
        }
        get_local_port(sockfd)
    }

    unsafe fn parse_sockaddr(addr: *const sockaddr, len: socklen_t) -> Option<SocketAddr> {
        if addr.is_null() {
            return None;
        }
        match (*addr).sa_family as c_int {
            AF_INET => {
                if (len as usize) < size_of::<sockaddr_in>() {
                    return None;
                }
                let sin = &*(addr as *const sockaddr_in);
                let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
                let port = u16::from_be(sin.sin_port);
                Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
            }
            AF_INET6 => {
                if (len as usize) < size_of::<sockaddr_in6>() {
                    return None;
                }
                let sin6 = &*(addr as *const sockaddr_in6);
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                let port = u16::from_be(sin6.sin6_port);
                Some(SocketAddr::V6(SocketAddrV6::new(
                    ip,
                    port,
                    sin6.sin6_flowinfo,
                    sin6.sin6_scope_id,
                )))
            }
            _ => None,
        }
    }

    fn make_sockaddr_storage(addr: SocketAddr) -> (sockaddr_storage, socklen_t) {
        let mut storage: sockaddr_storage = unsafe { zeroed() };
        match addr {
            SocketAddr::V4(v4) => {
                let sin = sockaddr_in {
                    sin_family: AF_INET as libc::sa_family_t,
                    sin_port: v4.port().to_be(),
                    sin_addr: in_addr {
                        s_addr: u32::from_ne_bytes(v4.ip().octets()),
                    },
                    sin_zero: [0; 8],
                };
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        &sin as *const sockaddr_in as *const u8,
                        &mut storage as *mut sockaddr_storage as *mut u8,
                        size_of::<sockaddr_in>(),
                    );
                }
                (storage, size_of::<sockaddr_in>() as socklen_t)
            }
            SocketAddr::V6(v6) => {
                let mut sin6: sockaddr_in6 = unsafe { zeroed() };
                sin6.sin6_family = AF_INET6 as libc::sa_family_t;
                sin6.sin6_port = v6.port().to_be();
                sin6.sin6_flowinfo = v6.flowinfo();
                sin6.sin6_addr.s6_addr = v6.ip().octets();
                sin6.sin6_scope_id = v6.scope_id();
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        &sin6 as *const sockaddr_in6 as *const u8,
                        &mut storage as *mut sockaddr_storage as *mut u8,
                        size_of::<sockaddr_in6>(),
                    );
                }
                (storage, size_of::<sockaddr_in6>() as socklen_t)
            }
        }
    }
}
