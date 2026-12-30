#![no_std]
#![no_main]

use core::{ffi::c_void, mem::MaybeUninit, ptr::{null, null_mut}};
type Handle = *mut c_void;
type WindowProc = unsafe extern "system" fn(Handle, u32, usize, isize) -> isize;

#[repr(C)]
struct WindowClass {
    style: u32,
    procedure: Option<WindowProc>,
    class_extra: i32,
    window_extra: i32,
    instance: Handle,
    icon: Handle,
    cursor: Handle,
    background: Handle,
    menu: *const u16,
    name: *const u16,
}
#[repr(C)]
struct Message {
    window: Handle,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    x: i32,
    y: i32,
    private: u32,
}
#[link(name="kernel32", kind="raw-dylib")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn ExitProcess(code: u32) -> !;
}
#[link(name="user32", kind="raw-dylib")]
unsafe extern "system" {
    fn RegisterClassW(class: *const WindowClass) -> u16;
    fn LoadCursorW(instance: Handle, name: *const u16) -> Handle;
    fn CreateWindowExW(ex_style: u32, class: *const u16, title: *const u16,
        style: u32, x: i32, y: i32, width: i32, height: i32,
        parent: Handle, menu: Handle, instance: Handle, parameter: *mut c_void) -> Handle;
    fn DefWindowProcW(window: Handle, message: u32, wp: usize, lp: isize) -> isize;
    fn DestroyWindow(window: Handle) -> i32;
    fn PostQuitMessage(code: i32);
    fn GetMessageW(message: *mut Message, window: Handle, first: u32, last: u32) -> i32;
    fn TranslateMessage(message: *const Message) -> i32;
    fn DispatchMessageW(message: *const Message) -> isize;
    fn SetFocus(window: Handle) -> Handle;
}
const fn wide<const N: usize>(ascii: &[u8; N]) -> [u16; N] {
    let mut result = [0; N];
    let mut index = 0;
    while index < N {
        result[index] = ascii[index] as u16;
        index += 1;
    }
    result
}
static CLASS: [u16; 29] = wide(b"AIWRestrictedOperatorControl\0");
static TITLE: [u16; 32] = wide(b"AIW restricted operator control\0");
static EDIT: [u16; 5] = wide(b"EDIT\0");
static EMPTY: [u16; 1] = [0];
unsafe extern "system" fn window_proc(window: Handle, message: u32, wp: usize, lp: isize) -> isize {
    unsafe {
        match message {
            0x0010 => { DestroyWindow(window); 0 } // WM_CLOSE
            0x0002 => { PostQuitMessage(0); 0 } // WM_DESTROY
            _ => DefWindowProcW(window, message, wp, lp),
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn fixture_entry() -> ! {
    unsafe {
        let instance = GetModuleHandleW(null());
        if instance.is_null() { ExitProcess(10); }
        let class = WindowClass {
            style: 0, procedure: Some(window_proc), class_extra: 0, window_extra: 0,
            instance, icon: null_mut(), cursor: LoadCursorW(null_mut(), 32512 as *const u16),
            background: 6 as Handle, menu: null(), name: CLASS.as_ptr(),
        };
        if RegisterClassW(&class) == 0 { ExitProcess(11); }
        // WS_OVERLAPPEDWINDOW | WS_VISIBLE.
        let window = CreateWindowExW(0, CLASS.as_ptr(), TITLE.as_ptr(), 0x10cf0000,
            i32::MIN, i32::MIN, 440, 180, null_mut(), null_mut(), instance, null_mut());
        if window.is_null() { ExitProcess(12); }
        // WS_CHILD | WS_VISIBLE | WS_TABSTOP | WS_BORDER | ES_AUTOHSCROLL.
        let edit = CreateWindowExW(0, EDIT.as_ptr(), EMPTY.as_ptr(), 0x50810080,
            16, 25, 380, 28, window, null_mut(), instance, null_mut());
        if edit.is_null() { ExitProcess(13); }
        SetFocus(edit);
        // No timer or automatic close. The ordinary operator closes the window.
        let mut message = MaybeUninit::<Message>::uninit();
        loop {
            match GetMessageW(message.as_mut_ptr(), null_mut(), 0, 0) {
                -1 => ExitProcess(14),
                0 => ExitProcess(0),
                _ => {
                    TranslateMessage(message.as_ptr());
                    DispatchMessageW(message.as_ptr());
                }
            }
        }
    }
}
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! { unsafe { ExitProcess(1) } }
