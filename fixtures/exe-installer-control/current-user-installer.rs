//! Test-only offline installer; not included in AIW or an app recipe.
//! Explicit current-user variant: only LocalAppData\\Programs in the ordinary guest.
#![no_std]
#![no_main]

use core::{
    ffi::c_void,
    mem::MaybeUninit,
    ptr::{null, null_mut},
};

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

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetModuleFileNameW(module: Handle, name: *mut u16, size: u32) -> u32;
    fn GetFileAttributesW(path: *const u16) -> u32;
    fn GetLastError() -> u32;
    fn CreateDirectoryW(path: *const u16, security: *mut c_void) -> i32;
    fn CreateFileW(
        path: *const u16,
        access: u32,
        sharing: u32,
        security: *mut c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn WriteFile(
        file: Handle,
        data: *const u8,
        size: u32,
        written: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn FlushFileBuffers(file: Handle) -> i32;
    fn CloseHandle(file: Handle) -> i32;
    fn ExitProcess(code: u32) -> !;
}
#[repr(C)]
struct Guid {
    a: u32,
    b: u16,
    c: u16,
    d: [u8; 8],
}
const LOCAL_APP_DATA: Guid = Guid {
    a: 0xf1b32785,
    b: 0x6fba,
    c: 0x4fcf,
    d: [0x9d, 0x55, 0x7b, 0x8e, 0x7f, 0x15, 0x70, 0x91],
};
#[link(name = "shell32", kind = "raw-dylib")]
unsafe extern "system" {
    fn SHGetKnownFolderPath(id: *const Guid, flags: u32, token: Handle, path: *mut *mut u16)
    -> i32;
}
#[link(name = "ole32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CoTaskMemFree(memory: *mut c_void);
}
#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn RegisterClassW(class: *const WindowClass) -> u16;
    fn LoadCursorW(instance: Handle, name: *const u16) -> Handle;
    fn CreateWindowExW(
        ex_style: u32,
        class: *const u16,
        title: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: Handle,
        menu: Handle,
        instance: Handle,
        parameter: *mut c_void,
    ) -> Handle;
    fn DefWindowProcW(window: Handle, message: u32, wp: usize, lp: isize) -> isize;
    fn GetMessageW(message: *mut Message, window: Handle, first: u32, last: u32) -> i32;
    fn TranslateMessage(message: *const Message) -> i32;
    fn DispatchMessageW(message: *const Message) -> isize;
    fn MessageBoxW(window: Handle, text: *const u16, title: *const u16, kind: u32) -> i32;
    fn SetFocus(window: Handle) -> Handle;
}

const fn wide<const N: usize>(ascii: &[u8; N]) -> [u16; N] {
    let mut text = [0; N];
    let mut i = 0;
    while i < N {
        text[i] = ascii[i] as u16;
        i += 1;
    }
    text
}

const PAYLOAD: &[u8] = include_bytes!(env!("AIW_FIXTURE_PAYLOAD"));
const COMPANION: &[u8] = b"AIW EXE installer capture companion\r\n";
const STAGED: &[u8] = b"C:\\AIW\\ExeInstallCapture\\installer.exe";
const INSTALL_ID: usize = 1;
const CANCEL_ID: usize = 2;

// Accidental native host invocation is refused. AIW's guest workflow uses this
// fixed staging path. This is a fixture sanity check, not VM attestation.
fn staged_image() -> bool {
    let mut buf = [0u16; 260];
    let n = unsafe { GetModuleFileNameW(null_mut(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    n == STAGED.len()
        && buf[..n]
            .iter()
            .zip(STAGED)
            .all(|(&a, &b)| a <= 127 && (a as u8).eq_ignore_ascii_case(&b))
}

fn create_new_file(path: &[u16; 512], data: &[u8]) -> bool {
    // One exact bounded payload, CREATE_NEW (1), GENERIC_WRITE, no sharing;
    // never replace an existing file; the guest tears down even partial failure.
    if data.is_empty() || data.len() > 128 * 1024 {
        return false;
    }
    let file = unsafe {
        CreateFileW(
            path.as_ptr(),
            0x40000000,
            0,
            null_mut(),
            1,
            0x80,
            null_mut(),
        )
    };
    if file as isize == -1 {
        return false;
    }
    let mut written = 0;
    let good = unsafe {
        WriteFile(
            file,
            data.as_ptr(),
            data.len() as u32,
            &mut written,
            null_mut(),
        )
    } != 0
        && written as usize == data.len()
        && unsafe { FlushFileBuffers(file) } != 0;
    let closed = unsafe { CloseHandle(file) } != 0;
    good && closed
}

fn ordinary_directory(path: &[u16; 512]) -> bool {
    let attrs = unsafe { GetFileAttributesW(path.as_ptr()) };
    attrs != u32::MAX && attrs & 0x10 != 0 && attrs & 0x400 == 0
}

// No caller-supplied path or fallback to machine Program Files. Read the
// actual ordinary token's known LocalAppData and append only fixed leaves.
fn local_app_data(path: &mut [u16; 512]) -> Option<usize> {
    let mut allocated: *mut u16 = null_mut();
    let hr = unsafe { SHGetKnownFolderPath(&LOCAL_APP_DATA, 0, null_mut(), &mut allocated) };
    if allocated.is_null() {
        return None;
    }
    let mut n = 0;
    if hr >= 0 {
        while n < 400 {
            let word = unsafe { *allocated.add(n) };
            path[n] = word;
            if word == 0 {
                break;
            }
            n += 1;
        }
    }
    unsafe {
        CoTaskMemFree(allocated.cast());
    }
    if hr < 0
        || n < 4
        || n == 400
        || path[0] != b'C' as u16
        || path[1] != b':' as u16
        || path[2] != b'\\' as u16
        || path[n - 1] == b'\\' as u16
        || !ordinary_directory(path)
    {
        return None;
    }
    Some(n)
}

fn append(path: &mut [u16; 512], index: usize, suffix: &[u8]) -> Option<usize> {
    let end = index.checked_add(suffix.len())?;
    if end >= path.len() {
        return None;
    }
    for (i, &byte) in suffix.iter().enumerate() {
        path[index + i] = byte as u16;
    }
    path[end] = 0;
    Some(end)
}

fn install() -> bool {
    let mut path = [0u16; 512];
    let Some(local_len) = local_app_data(&mut path) else {
        return false;
    };
    let Some(programs_len) = append(&mut path, local_len, b"\\Programs") else {
        return false;
    };
    // Programs may legitimately not exist in a fresh profile; create just
    // that parent if absent, never replace an existing object.
    if !ordinary_directory(&path) {
        if unsafe { CreateDirectoryW(path.as_ptr(), null_mut()) } == 0
            && unsafe { GetLastError() } != 183
        {
            return false;
        }
        if !ordinary_directory(&path) {
            return false;
        }
    }
    let Some(root_len) = append(&mut path, programs_len, b"\\AIW-ExeInstallerUserControl") else {
        return false;
    };
    if unsafe { CreateDirectoryW(path.as_ptr(), null_mut()) } == 0 {
        return false;
    }
    append(&mut path, root_len, b"\\control.exe").is_some()
        && create_new_file(&path, PAYLOAD)
        && append(&mut path, root_len, b"\\companion.txt").is_some()
        && create_new_file(&path, COMPANION)
}
unsafe extern "system" fn procedure(window: Handle, message: u32, wp: usize, lp: isize) -> isize {
    match message {
        0x0111 if wp & 0xffff == INSTALL_ID && wp >> 16 == 0 && lp != 0 => {
            if install() {
                unsafe { ExitProcess(0) }
            } else {
                let title = wide(b"AIW current-user EXE installer fixture\0");
                let error = wide(b"Cannot create fresh test payload; nothing was overwritten.\0");
                unsafe {
                    MessageBoxW(window, error.as_ptr(), title.as_ptr(), 0x10);
                    ExitProcess(2)
                }
            }
        }
        0x0111 if wp & 0xffff == CANCEL_ID && wp >> 16 == 0 && lp != 0 => unsafe { ExitProcess(1) },
        0x0010 | 0x0002 => unsafe { ExitProcess(1) },
        _ => unsafe { DefWindowProcW(window, message, wp, lp) },
    }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    unsafe { ExitProcess(90) }
}
#[unsafe(no_mangle)]
extern "system" fn fixture_entry() -> ! {
    if !staged_image() {
        unsafe { ExitProcess(15) }
    }
    let class = wide(b"AIWExeInstallerUserControl\0");
    let title = wide(b"AIW current-user EXE installer fixture\0");
    let static_class = wide(b"STATIC\0");
    let button_class = wide(b"BUTTON\0");
    let details = wide(b"Install two harmless files into the guest user Programs test folder?\0");
    let install = wide(b"Install\0");
    let cancel = wide(b"Cancel\0");
    let instance = unsafe { GetModuleHandleW(null()) };
    let wc = WindowClass {
        style: 0,
        procedure: Some(procedure),
        class_extra: 0,
        window_extra: 0,
        instance,
        icon: null_mut(),
        cursor: unsafe { LoadCursorW(null_mut(), 32512usize as *const u16) },
        background: 6usize as Handle,
        menu: null(),
        name: class.as_ptr(),
    };
    if unsafe { RegisterClassW(&wc) } == 0 {
        unsafe { ExitProcess(3) }
    }
    let window = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            0x10ca0000,
            140,
            160,
            530,
            165,
            null_mut(),
            null_mut(),
            instance,
            null_mut(),
        )
    };
    if window.is_null() {
        unsafe { ExitProcess(4) }
    }
    let label = unsafe {
        CreateWindowExW(
            0,
            static_class.as_ptr(),
            details.as_ptr(),
            0x50000000,
            18,
            20,
            480,
            35,
            window,
            null_mut(),
            instance,
            null_mut(),
        )
    };
    let go = unsafe {
        CreateWindowExW(
            0,
            button_class.as_ptr(),
            install.as_ptr(),
            0x50010000,
            248,
            72,
            110,
            37,
            window,
            INSTALL_ID as Handle,
            instance,
            null_mut(),
        )
    };
    let no = unsafe {
        CreateWindowExW(
            0,
            button_class.as_ptr(),
            cancel.as_ptr(),
            0x50010000,
            370,
            72,
            110,
            37,
            window,
            CANCEL_ID as Handle,
            instance,
            null_mut(),
        )
    };
    if label.is_null() || go.is_null() || no.is_null() {
        unsafe { ExitProcess(5) }
    }
    // No default action or automatic install on startup.
    unsafe {
        SetFocus(no);
    }
    let mut message = MaybeUninit::<Message>::uninit();
    loop {
        let n = unsafe { GetMessageW(message.as_mut_ptr(), null_mut(), 0, 0) };
        if n <= 0 {
            unsafe { ExitProcess(6) }
        }
        unsafe {
            TranslateMessage(message.as_ptr());
            DispatchMessageW(message.as_ptr());
        }
    }
}
