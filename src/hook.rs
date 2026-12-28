pub fn init() {
    #[cfg(target_os = "windows")]
    windows_hook::init();

    #[cfg(target_os = "android")]
    android_hook::init();
}

#[cfg(target_os = "windows")]
mod windows_hook {
    use crate::api::{get_trampoline, hook};
    use crate::common;
    use crate::common::BridgeTargetInfo;
    use std::ffi::c_int;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use windows_sys::Win32::Networking::WinSock::{bind, getsockname, ADDRINFOW, AF_INET, AF_INET6, IN6_ADDR, IN_ADDR, SOCKADDR, SOCKADDR_IN, SOCKADDR_IN6, SOCKET, SOCKET_ERROR};
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleHandleW, GetProcAddress,
    };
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
                    hook(get_addr_info_w_addr as usize, get_addr_info_w as *const () as usize);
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
            let domain = unsafe{ pcwstr_to_string(node_name) }.unwrap();
            if !common::is_host_match(&domain) {
                return rc;
            }
            let mut cur = unsafe{ *result };
            let mut ips: Vec<IpAddr> = Vec::new();
            while !cur.is_null() {
                let addr = unsafe{ *cur };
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
        let orig_fn: connectFn = unsafe{ std::mem::transmute(get_trampoline(connect as *const () as _)) };
        if let Some(ip) = get_addr(name, name_len) {
            if let common::ConnectDecision::Redirect { sockaddr, domain } = common::decide(ip)
            {
                let (win_sockaddr, size) = make_sockaddr(sockaddr);
                if let Some(target) = ensure_local_port(s) {
                    common::insert_bridge_target_info(
                        target,
                        BridgeTargetInfo { addr: ip, domain },
                    );
                }
                let res = unsafe{ orig_fn(s, &win_sockaddr as *const _, size as _) };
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

        let ret = unsafe { getsockname(s, &mut addr as *mut SOCKADDR_IN as *mut SOCKADDR, &mut len) };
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
                    let sin =  &*(addr as *const SOCKADDR_IN);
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
                    let sin6 = &*(addr as *const SOCKADDR_IN6) ;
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
    use crate::api::Api;
    use std::ffi::c_void;

    pub fn init() {}
}
