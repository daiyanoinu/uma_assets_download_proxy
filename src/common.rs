use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, LazyLock, OnceLock, RwLock};
use crate::api::log;

pub struct Config{
    pub port: u16,
    pub socks_ip:String,
    pub socks_port:u16,
    pub target_hosts:HashSet<String>,
}

pub static CONFIG:OnceLock<RwLock<Config>>=OnceLock::new();

pub fn init_config()->bool{
    CONFIG.set(RwLock::new(Config {
        port: 10888,
        socks_ip: "127.0.0.1".to_string(),
        socks_port: 10808,
        target_hosts: HashSet::from(["prd-storage-app-umamusume.akamaized.net".to_string()]),
    })).is_ok()
}

pub fn get_config() -> &'static RwLock<Config>{
    CONFIG.get().unwrap()
}

#[derive(Debug)]
pub struct BridgeTargetInfo{
    pub addr:SocketAddr,
    pub domain:Option<String>,
}

static BRIDGE_TARGET_INFO_MAP:LazyLock<RwLock<HashMap<u16,Arc<BridgeTargetInfo>>>> = LazyLock::new(||RwLock::new(HashMap::new()));

pub fn take_bridge_target_info(port:u16) -> Option<Arc<BridgeTargetInfo>>{
    let res=BRIDGE_TARGET_INFO_MAP.write().ok()?.remove(&port);
    log(format!("Bridge target info removed: {}, {:?}", port,res));
    res
}

pub fn insert_bridge_target_info(port:u16, target:BridgeTargetInfo){
    log(format!("Inserting bridge target info for {}, {:?}", port,target));
    if let Ok(mut guard)=BRIDGE_TARGET_INFO_MAP.write(){
        guard.insert(port, Arc::new(target));
    }
}

static DNS_RECORD: LazyLock<RwLock<HashMap<IpAddr,String>>> =
    LazyLock::new(|| RwLock::new(HashMap::new()));

pub fn add_dns_record(domain: String, ips: Vec<IpAddr>) {
    if let Ok(mut guard) = DNS_RECORD.write() {
        guard.extend(ips.iter().map(|ip|(ip.clone(),domain.clone())));
    }
}

pub enum ConnectDecision {
    Passthrough,
    Redirect {
        sockaddr: SocketAddr,
        domain: Option<String>,
    },
}

pub fn decide(dst_ip: SocketAddr) -> ConnectDecision {
    if dst_ip.ip().is_loopback() || dst_ip.ip().is_unspecified() {
        return ConnectDecision::Passthrough;
    }

    if let Ok(guard)=get_config().read(){
        if let Some(domain)=get_domain(&dst_ip.ip()){
            return ConnectDecision::Redirect {
                sockaddr: SocketAddr::new(IpAddr::from(guard.socks_ip.parse::<Ipv4Addr>().unwrap()), guard.port),
                domain: Some(domain),
            };
        }

    }
    ConnectDecision::Passthrough
}

pub fn is_host_match(host: &String) -> bool {
    if let Ok(guard) = get_config().read(){
        return guard.target_hosts.contains(host);
    }
    false
}

fn get_domain(ip: &IpAddr) -> Option<String> {
    if let Ok(guard) = DNS_RECORD.read() {
        return guard.get(ip).cloned();
    }
    None
}
