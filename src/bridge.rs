use crate::api::log;
use crate::common;
use crate::common::get_config;
use fast_socks5::client::Socks5Stream;
use fast_socks5::SocksError;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

pub fn start_bridge()->Result<(),String> {
    if let Err(e)=std::thread::Builder::new()
        .name("hachimi-download-bridge".to_string())
        .spawn(|| {
            let runtime = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(e) => {
                    log(format!("Failed to start runtime: {}", e));
                    return;
                }
            };
            runtime.block_on(async {
                run_bridge().await.unwrap_or_else(|e| log(format!("Failed to start bridge: {}", e)))
            })
        }){ 
         return Err(format!("Failed to start bridge: {}", e));
    }
    Ok(())
}
async fn run_bridge()->Result<(),String> {
    if let Ok(config)=get_config().read(){
        let addr=format!("{}:{}",config.ip,config.port);
        drop(config);
        if let Ok(listener) = TcpListener::bind(addr)
            .await{
            loop {
                let (stream, addr) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    if let Err(e)=handle_client(stream, addr).await{
                        log(e.to_string())
                    }
                });
            }
        }
    }
    Ok(())
}

async fn handle_client(
    mut client: TcpStream,
    target: SocketAddr,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let addr = match common::take_bridge_target_info(target.port()) {
        Some(addr) => addr,
        None => return Err(format!("bridge target {} not found",target.port()).into()),
    };
    let config=common::get_config();
    let (socks_ip,socks_port)=if let Ok(guard)=config.read(){
        (guard.socks_ip.clone(),guard.socks_port)
    }else {
        return Err("Config read failed".into());
    };
    let mut upstream =
        socks5_connect(socks_ip, socks_port, addr.ip().to_string(), addr.port()).await?;
    if let Err(e)=tokio::io::copy_bidirectional(&mut client, &mut upstream).await{
        log(format!("copy_bidirectional error {}",&e.to_string()))
    }
    Ok(())
}

async fn socks5_connect(socks_ip:String,socks_port:u16,target_domain: String,target_port:u16)->Result<TcpStream,SocksError>
{
    let mut config = fast_socks5::client::Config::default();
    config.set_connect_timeout(Duration::from_secs(5));
    Ok(Socks5Stream::connect(SocketAddr::new(socks_ip.parse().unwrap(),socks_port),target_domain,target_port,config).await?.get_socket())
}