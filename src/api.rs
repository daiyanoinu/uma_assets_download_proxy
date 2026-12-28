use std::ffi::{c_char, c_void, CString};
use std::sync::OnceLock;



pub type HachimiGetApiFn = extern "C" fn(name: *const c_char) -> *mut c_void;
pub type HachimiInitFn = extern "C" fn(vtable: *const c_void, version: i32) -> i32;
pub type HachimiInitV3Fn = extern "C" fn(get_api: HachimiGetApiFn, version: i32) -> i32;
pub type GuiMenuCallback = extern "C" fn(userdata: *mut c_void);
pub type GuiMenuSectionCallback = extern "C" fn(ui: *mut c_void, userdata: *mut c_void);
pub type GuiUiCallback = extern "C" fn(ui: *mut c_void, userdata: *mut c_void);
pub type GameInitializedCallback = unsafe extern "C" fn(userdata: *mut c_void);
pub type PresentCallback = unsafe extern "C" fn(swapchain: *mut c_void, userdata: *mut c_void);
pub type GuiWindowCallback = extern "C" fn(ui: *mut c_void, userdata: *mut c_void);
pub type GuiWindowCloseCallback = extern "C" fn(userdata: *mut c_void);


static API: OnceLock<Api> = OnceLock::new();

pub fn get_api()->Option<&'static Api>{
    API.get()
}

pub struct Api{
    pub interceptor: usize,
    pub get_trampoline:unsafe extern "C" fn(
        this: usize, hook_addr: *mut c_void
    ) -> *mut c_void,
    pub get_base_dir:unsafe extern "C" fn() -> *const c_char,
    pub unhook: unsafe extern "C" fn(this: usize, hook_addr: *mut c_void) -> *mut c_void,
    pub hook: unsafe extern "C" fn(
        this: usize, orig_addr: *mut c_void, hook_addr: *mut c_void
    ) -> *mut c_void,
    pub log: unsafe extern "C" fn(level: i32, target: *const c_char, message: *const c_char),
}

pub fn log(message: String){
    if let Some(api) = get_api() {
        unsafe { (api.log)(3, CString::new("bridge").unwrap().into_raw() as _, CString::new(message).unwrap().into_raw()) };
    }

}

pub fn hook(orig_addr: usize, hook_addr: usize) -> bool {
    let Some(api) = get_api() else {
        return false;
    };
    if orig_addr == 0 || hook_addr == 0 {
        return false;
    }

    unsafe { !(api.hook)(api.interceptor, orig_addr as *mut _, hook_addr as *mut _).is_null() }
}

pub fn get_trampoline(hook_addr: usize) -> usize {
    let Some(api) = get_api() else {
        return 0;
    };
    if hook_addr == 0 {
        return 0;
    }

    unsafe { (api.get_trampoline)(api.interceptor, hook_addr as *mut _) as usize }
}

pub fn unhook(hook_addr: usize) -> bool {
    let Some(api) = get_api() else {
        return false;
    };
    if hook_addr == 0 {
        return false;
    }

    unsafe { !(api.unhook)(api.interceptor, hook_addr as *mut _).is_null() }
}

fn hachimi_get_api<T:Copy>(get_api_fn: HachimiGetApiFn, name:&str) ->Option<T>{
    let name=CString::new(name).ok()?;
    let addr=get_api_fn(name.as_ptr());
    if addr.is_null() {
        None
    }else {
        Some(unsafe { std::mem::transmute_copy(&addr) })
    }
}
type HachimiInstanceFn=extern "C" fn()->*const c_void;
type HachimiGetInterceptorFn=extern "C" fn(this: *const c_void) -> *const c_void;
pub fn init(get_api_fn: HachimiGetApiFn)->bool{
    let hachimi_instance:HachimiInstanceFn= hachimi_get_api(get_api_fn, "hachimi_instance").unwrap();
    let hachimi_get_interceptor:HachimiGetInterceptorFn= hachimi_get_api(get_api_fn, "hachimi_get_interceptor").unwrap();
    API.set(Api{
        interceptor:hachimi_get_interceptor(hachimi_instance()) as usize,
        get_base_dir: hachimi_get_api(get_api_fn, "hachimi_get_base_dir").unwrap(),
        get_trampoline: hachimi_get_api(get_api_fn, "interceptor_get_trampoline_addr").unwrap(),
        hook: hachimi_get_api(get_api_fn, "interceptor_hook").unwrap(),
        unhook: hachimi_get_api(get_api_fn, "interceptor_unhook").unwrap(),
        log: hachimi_get_api(get_api_fn, "log").unwrap(),
    }).is_ok()
}