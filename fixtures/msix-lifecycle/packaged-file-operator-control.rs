//! First-party qualification control only. No application recipe or product
//! dependency. The signed worker supplies its ordinary package LocalState
//! scenario folder and input; a human loads, edits and saves a new result.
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
#[repr(C)]
struct Guid {
    a: u32,
    b: u16,
    c: u16,
    d: [u8; 8],
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetCurrentPackageFamilyName(length: *mut u32, name: *mut u16) -> i32;
    fn CreateFileW(
        path: *const u16,
        access: u32,
        sharing: u32,
        security: *mut c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn GetFileType(file: Handle) -> u32;
    fn GetFileSizeEx(file: Handle, size: *mut i64) -> i32;
    fn ReadFile(
        file: Handle,
        buffer: *mut u8,
        count: u32,
        read: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn WriteFile(
        file: Handle,
        buffer: *const u8,
        count: u32,
        written: *mut u32,
        overlapped: *mut c_void,
    ) -> i32;
    fn FlushFileBuffers(file: Handle) -> i32;
    fn CloseHandle(file: Handle) -> i32;
    fn ExitProcess(code: u32) -> !;
}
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
    fn SetWindowLongPtrW(window: Handle, index: i32, value: isize) -> isize;
    fn GetWindowLongPtrW(window: Handle, index: i32) -> isize;
    fn DestroyWindow(window: Handle) -> i32;
    fn PostQuitMessage(code: i32);
    fn GetMessageW(message: *mut Message, window: Handle, first: u32, last: u32) -> i32;
    fn TranslateMessage(message: *const Message) -> i32;
    fn DispatchMessageW(message: *const Message) -> isize;
    fn SetFocus(window: Handle) -> Handle;
    fn SetWindowTextW(window: Handle, text: *const u16) -> i32;
    fn GetWindowTextLengthW(window: Handle) -> i32;
    fn GetWindowTextW(window: Handle, text: *mut u16, length: i32) -> i32;
    fn EnableWindow(window: Handle, enable: i32) -> i32;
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
static CLASS: [u16; b"AIWPackagedFileOperatorControl\0".len()] =
    wide(b"AIWPackagedFileOperatorControl\0");
static TITLE: [u16; b"AIW packaged file operator control\0".len()] =
    wide(b"AIW packaged file operator control\0");
static BUTTON: [u16; 7] = wide(b"BUTTON\0");
static EDIT: [u16; 5] = wide(b"EDIT\0");
static STATIC: [u16; 7] = wide(b"STATIC\0");
static EMPTY: [u16; 1] = [0];
const FOLDERID_LOCAL_APP_DATA: Guid = Guid {
    a: 0xf1b32785,
    b: 0x6fba,
    c: 0x4fcf,
    d: [0x9d, 0x55, 0x7b, 0x8e, 0x7f, 0x15, 0x70, 0x91],
};
const OPEN_ID: usize = 101;
const SAVE_ID: usize = 102;
const GWLP_USERDATA: i32 = -21;
const INVALID_HANDLE: Handle = usize::MAX as Handle;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x00200000;

struct State {
    path: [u16; 512],
    base_length: usize,
    edit: Handle,
    status: Handle,
    open: Handle,
    save: Handle,
    opened: bool,
    saved: bool,
}

fn append_ascii(path: &mut [u16], length: &mut usize, suffix: &[u8]) -> bool {
    if *length + suffix.len() >= path.len() {
        return false;
    }
    for &byte in suffix {
        path[*length] = byte as u16;
        *length += 1;
    }
    path[*length] = 0;
    true
}

// Use the actual package identity, not the package's display name, a hard-coded
// lab user or an environment path that may have been package redirected.
unsafe fn package_scenario(path: &mut [u16; 512]) -> Option<usize> {
    unsafe {
        let mut family = [0u16; 128];
        let mut length = family.len() as u32;
        if GetCurrentPackageFamilyName(&mut length, family.as_mut_ptr()) != 0
            || !(2..=family.len() as u32).contains(&length)
            || family[length as usize - 1] != 0
        {
            return None;
        }
        let mut local = null_mut();
        // KF_FLAG_NO_PACKAGE_REDIRECTION | KF_FLAG_DONT_VERIFY. Query the
        // actual current user's LocalAppData spelling without opening it.
        let hr = SHGetKnownFolderPath(
            &FOLDERID_LOCAL_APP_DATA,
            0x0001_4000,
            null_mut(),
            &mut local,
        );
        if hr < 0 || local.is_null() {
            if !local.is_null() {
                CoTaskMemFree(local.cast());
            }
            return None;
        }
        let mut count = 0;
        while count < path.len() - 1 && *local.add(count) != 0 {
            path[count] = *local.add(count);
            count += 1;
        }
        let complete = *local.add(count) == 0;
        CoTaskMemFree(local.cast());
        if !complete || count < 3 || path[1] != b':' as u16 || path[2] != b'\\' as u16 {
            return None;
        }
        if path[count - 1] == b'\\' as u16 {
            count -= 1;
        }
        if !append_ascii(path, &mut count, b"\\Packages\\") {
            return None;
        }
        for &character in &family[..length as usize - 1] {
            if character > 127
                || !(character as u8).is_ascii_alphanumeric()
                    && !b"._-".contains(&(character as u8))
            {
                return None;
            }
            if count + 1 >= path.len() {
                return None;
            }
            path[count] = character;
            count += 1;
        }
        if !append_ascii(path, &mut count, b"\\LocalState\\AIW\\Scenario\\") {
            return None;
        }
        Some(count)
    }
}

fn file_path(state: &mut State, name: &[u8]) -> bool {
    let mut length = state.base_length;
    append_ascii(&mut state.path, &mut length, name)
}

unsafe fn open_input(state: &mut State) {
    unsafe {
        state.opened = false;
        EnableWindow(state.save, 0);
        if !file_path(state, b"source.txt") {
            return;
        }
        let file = CreateFileW(
            state.path.as_ptr(),
            0x80000000,
            1,
            null_mut(),
            3,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        ); // GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING
        if file == INVALID_HANDLE {
            SetWindowTextW(
                state.status,
                wide(b"Open failed: source.txt unavailable.\0").as_ptr(),
            );
            return;
        }
        let mut bytes = [0u8; 128];
        let mut size = 0i64;
        let mut read = 0u32;
        let ok = GetFileType(file) == 1
            && GetFileSizeEx(file, &mut size) != 0
            && (1..128).contains(&size)
            && ReadFile(file, bytes.as_mut_ptr(), size as u32, &mut read, null_mut()) != 0
            && read == size as u32;
        CloseHandle(file);
        if !ok
            || bytes[..read.min(127) as usize]
                .iter()
                .any(|&b| !(0x20..=0x7e).contains(&b))
        {
            SetWindowTextW(
                state.status,
                wide(b"Open failed: expected bounded printable ASCII.\0").as_ptr(),
            );
            return;
        }
        let mut text = [0u16; 128];
        for index in 0..read as usize {
            text[index] = bytes[index] as u16;
        }
        if SetWindowTextW(state.edit, text.as_ptr()) == 0 {
            return;
        }
        state.opened = true;
        EnableWindow(state.save, 1);
        SetFocus(state.edit);
        SetWindowTextW(
            state.status,
            wide(b"Opened source.txt. Edit the text, then Save.\0").as_ptr(),
        );
    }
}

unsafe fn save_output(state: &mut State) {
    unsafe {
        if !state.opened || state.saved {
            return;
        }
        let length = GetWindowTextLengthW(state.edit);
        let mut text = [0u16; 128];
        let mut bytes = [0u8; 128];
        if !(1..128).contains(&length)
            || GetWindowTextW(state.edit, text.as_mut_ptr(), 128) != length
        {
            SetWindowTextW(
                state.status,
                wide(b"Save failed: enter printable ASCII, 1-127 characters.\0").as_ptr(),
            );
            return;
        }
        for index in 0..length as usize {
            if !(0x20..=0x7e).contains(&text[index]) {
                SetWindowTextW(
                    state.status,
                    wide(b"Save failed: only printable ASCII.\0").as_ptr(),
                );
                return;
            }
            bytes[index] = text[index] as u8;
        }
        if !file_path(state, b"result.txt") {
            return;
        }
        let file = CreateFileW(
            state.path.as_ptr(),
            0x40000000,
            0,
            null_mut(),
            1,
            FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        ); // GENERIC_WRITE, CREATE_NEW (never overwrite)
        if file == INVALID_HANDLE {
            SetWindowTextW(
                state.status,
                wide(b"Save failed: cannot create new result.txt.\0").as_ptr(),
            );
            return;
        }
        let mut written = 0;
        let ok = WriteFile(
            file,
            bytes.as_ptr(),
            length as u32,
            &mut written,
            null_mut(),
        ) != 0
            && written == length as u32
            && FlushFileBuffers(file) != 0;
        CloseHandle(file);
        if !ok {
            SetWindowTextW(
                state.status,
                wide(b"Save failed: write or flush incomplete.\0").as_ptr(),
            );
            return;
        }
        state.saved = true;
        EnableWindow(state.save, 0);
        EnableWindow(state.open, 0);
        SetWindowTextW(
            state.status,
            wide(b"Saved result.txt. Close this window normally.\0").as_ptr(),
        );
    }
}

unsafe extern "system" fn window_proc(window: Handle, message: u32, wp: usize, lp: isize) -> isize {
    unsafe {
        match message {
            0x0111 if wp >> 16 == 0 => {
                // WM_COMMAND: actual button notifications only
                let state = GetWindowLongPtrW(window, GWLP_USERDATA) as *mut State;
                if !state.is_null() {
                    let state = &mut *state;
                    if (wp & 0xffff) == OPEN_ID && lp as Handle == state.open {
                        open_input(state);
                    }
                    if (wp & 0xffff) == SAVE_ID && lp as Handle == state.save {
                        save_output(state);
                    }
                }
                0
            }
            0x0010 => {
                DestroyWindow(window);
                0
            } // WM_CLOSE
            0x0002 => {
                PostQuitMessage(0);
                0
            } // WM_DESTROY
            _ => DefWindowProcW(window, message, wp, lp),
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn fixture_entry() -> ! {
    unsafe {
        let mut state = State {
            path: [0; 512],
            base_length: 0,
            edit: null_mut(),
            status: null_mut(),
            open: null_mut(),
            save: null_mut(),
            opened: false,
            saved: false,
        };
        // An unpackaged process is not a valid fixture and must not access
        // any test path. The worker creates the package-local scenario first.
        let Some(length) = package_scenario(&mut state.path) else {
            ExitProcess(15)
        };
        state.base_length = length;
        let instance = GetModuleHandleW(null());
        if instance.is_null() {
            ExitProcess(10);
        }
        let class = WindowClass {
            style: 0,
            procedure: Some(window_proc),
            class_extra: 0,
            window_extra: 0,
            instance,
            icon: null_mut(),
            cursor: LoadCursorW(null_mut(), 32512 as *const u16),
            background: 6 as Handle,
            menu: null(),
            name: CLASS.as_ptr(),
        };
        if RegisterClassW(&class) == 0 {
            ExitProcess(11);
        }
        let window = CreateWindowExW(
            0,
            CLASS.as_ptr(),
            TITLE.as_ptr(),
            0x10cf0000,
            i32::MIN,
            i32::MIN,
            560,
            215,
            null_mut(),
            null_mut(),
            instance,
            null_mut(),
        );
        if window.is_null() {
            ExitProcess(12);
        }
        let label = CreateWindowExW(
            0,
            STATIC.as_ptr(),
            wide(b"LocalState\\AIW\\Scenario: Open source.txt, edit, Save result.txt.\0").as_ptr(),
            0x50000000,
            16,
            14,
            510,
            20,
            window,
            null_mut(),
            instance,
            null_mut(),
        );
        state.edit = CreateWindowExW(
            0,
            EDIT.as_ptr(),
            EMPTY.as_ptr(),
            0x50810080,
            16,
            40,
            510,
            28,
            window,
            null_mut(),
            instance,
            null_mut(),
        );
        state.open = CreateWindowExW(
            0,
            BUTTON.as_ptr(),
            wide(b"Open source.txt\0").as_ptr(),
            0x50010000,
            16,
            80,
            170,
            30,
            window,
            OPEN_ID as Handle,
            instance,
            null_mut(),
        );
        state.save = CreateWindowExW(
            0,
            BUTTON.as_ptr(),
            wide(b"Save result.txt\0").as_ptr(),
            0x50010000,
            196,
            80,
            170,
            30,
            window,
            SAVE_ID as Handle,
            instance,
            null_mut(),
        );
        state.status = CreateWindowExW(
            0,
            STATIC.as_ptr(),
            wide(b"Ready. Open source.txt.\0").as_ptr(),
            0x50000000,
            16,
            122,
            510,
            22,
            window,
            null_mut(),
            instance,
            null_mut(),
        );
        if label.is_null()
            || state.edit.is_null()
            || state.open.is_null()
            || state.save.is_null()
            || state.status.is_null()
        {
            ExitProcess(13);
        }
        EnableWindow(state.save, 0);
        let state_ptr = &mut state as *mut State as isize;
        SetWindowLongPtrW(window, GWLP_USERDATA, state_ptr);
        if GetWindowLongPtrW(window, GWLP_USERDATA) != state_ptr {
            ExitProcess(16);
        }
        SetFocus(state.open);
        // No timer, scripted input, automatic file access or automatic close.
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
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    unsafe { ExitProcess(1) }
}
