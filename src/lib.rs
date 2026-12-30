use crate::api::log;

mod api;
mod common;
mod hook;
mod bridge;
#[unsafe(no_mangle)]
pub extern "C" fn hachimi_init_v3(get_api: api::HachimiGetApiFn, _version: i32) -> i32{
    api::init(get_api);
    common::load_config();
    if let Err(e)=bridge::start_bridge(){
        log(e.to_string());
        return 1;
    }
    common::register_gui();
    hook::init();
    1
}