mod api;
mod common;
mod hook;
mod bridge;
#[unsafe(no_mangle)]
pub extern "C" fn hachimi_init_v3(get_api: api::HachimiGetApiFn, _version: i32) -> i32{
    api::init(get_api);
    common::load_config();
    common::register_gui();
    bridge::start_bridge();
    hook::init();
    1
}