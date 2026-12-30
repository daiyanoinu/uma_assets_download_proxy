use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex, OnceLock, RwLock};
use serde::{Deserialize, Serialize};
use crate::{api, common, hook};
use crate::api::{get_api, log};

#[derive(Debug,Serialize,Deserialize,Clone)]
pub struct Config{
    pub enable: bool,
    pub ip:String,
    pub port: u16,
    pub socks_ip:String,
    pub socks_port:u16,
    pub target_hosts:HashSet<String>,
}

pub static CONFIG:OnceLock<RwLock<Config>>=OnceLock::new();

static CONFIG_FILENAME:&str="download_proxy.json";


fn default_config()->Config{
    Config {
        enable:false,
        ip:"127.0.0.1".to_string(),
        port: 10888,
        socks_ip: "127.0.0.1".to_string(),
        socks_port: 10808,
        target_hosts: HashSet::from([
            "prd-storage-app-umamusume.akamaized.net".to_string(),
            "prd-storage-game-umamusume.akamaized.net".to_string(),
        ]),
    }
}

fn load_and_save_default_config()->Config{
    let config=default_config();
    save_config_to_file(&config);
    config
}

pub fn load_config() ->bool{
    let config=match get_config_path(){
        Some(config_path)=> {
            match fs::read_to_string(config_path) {
                Ok(json) => {
                    match serde_json::from_str::<Config>(&json)
                    { Ok(config) =>
                        Some(config),
                        Err(e)=>{
                            log(format!("Failed to parse config file: {}", e));
                            None
                        }
                    }
                }
                Err(_e) => None,
            }
        },
        None=>None
    };
    CONFIG.set(RwLock::new(config.unwrap_or_else(load_and_save_default_config))).is_ok()
}

pub fn register_gui(){
    if let Some(api)=get_api(){
        unsafe { (api.gui_register_menu_section)(Some(gui), std::ptr::null_mut()) ; }
    }
}
extern "C" fn gui(ui: *mut c_void, _: *mut c_void) {
    let Some(api) = get_api() else {
        return;
    };

    let mut enabled = match get_config().read() {
        Ok(g) => g.enable,
        Err(_) => return,
    };

    let changed = unsafe {
        (api.gui_ui_checkbox)(
            ui,
            c"启用下载代理".as_ptr(),
            &mut enabled as *mut bool,
        )
    };

    if changed {
        let next = {
            let Ok(mut guard) = get_config().write() else {
                return;
            };
            guard.enable = enabled;
            guard.clone()
        };
        save_config(next);
        hook::LibNative_Tempest_Downloader::restart();
    }
}


pub fn get_config() -> &'static RwLock<Config>{
    CONFIG.get().unwrap()
}

fn save_config_to_file(config: &Config){

    match get_config_path(){
        Some(config_path)=> {
            if let Some(parent) = config_path.parent() {
                if let Err(e)=fs::create_dir_all(parent){
                    log(format!("Failed to create {}: {e}", parent.display()));
                    return;
                }
            }
            match serde_json::to_string(&config){
                Ok(json_string)=>{
                    fs::write(config_path, json_string).inspect_err(|e|{log(format!("Failed to save config file: {}", e)) }).ok();
                },
                Err(e)=>log(format!("Failed to serialize config: {}", e)),
            }
        },
        None=>{}
    };
}
pub fn save_config(config: Config){
    save_config_to_file(&config);
    *get_config().write().unwrap()=config;
}

pub fn get_config_path()->Option<PathBuf>{
    Some(PathBuf::from(api::get_base_dir()?).join(CONFIG_FILENAME))
}

// #[derive(Debug)]
// pub struct BridgeTargetInfo{
//     pub addr:SocketAddr,
//     pub domain:Option<String>,
// }

static BRIDGE_TARGET_MAP:LazyLock<Mutex<HashMap<u16,SocketAddr>>> = LazyLock::new(||Mutex::new(HashMap::new()));

pub fn take_bridge_target_info(port:u16) -> Option<SocketAddr>{
    BRIDGE_TARGET_MAP.lock().ok()?.remove(&port)
}

pub fn insert_bridge_target_info(port:u16, target:SocketAddr){
    if let Ok(mut guard)= BRIDGE_TARGET_MAP.lock(){
        guard.insert(port, target);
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
    },
}

pub fn decide(dst_addr: SocketAddr) -> ConnectDecision {
    if dst_addr.ip().is_loopback() || dst_addr.ip().is_unspecified() {
        return ConnectDecision::Passthrough;
    }

    if let Ok(guard)=get_config().read(){
        if !guard.enable{
            return ConnectDecision::Passthrough;
        }
        if let Some(domain)=get_domain(&dst_addr.ip()){
            return ConnectDecision::Redirect {
                sockaddr: SocketAddr::new(IpAddr::from(guard.ip.parse::<Ipv4Addr>().unwrap()), guard.port),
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
