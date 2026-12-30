/* First-party inert x86 GUI for ordinary/Classic portable operator testing.
 * No network, registry, file I/O, privileges, child process or auto-close.
 * An operator may type synthetic text in the control and close its own X.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static WNDCLASSW window_class;
static HWND edit_window;

static LRESULT CALLBACK window_proc(HWND window, UINT message, WPARAM wparam, LPARAM lparam)
{
    switch (message) {
    case WM_CLOSE:
        DestroyWindow(window);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    case WM_SETFOCUS:
        if (edit_window) SetFocus(edit_window);
        return 0;
    default:
        return DefWindowProcW(window, message, wparam, lparam);
    }
}

void __cdecl fixture_entry(void)
{
    HINSTANCE instance = GetModuleHandleW(NULL);
    HWND root;
    HWND label;
    MSG message;
    BOOL result;

    window_class.lpfnWndProc = window_proc;
    window_class.hInstance = instance;
    window_class.hCursor = LoadCursorW(NULL, IDC_ARROW);
    window_class.hbrBackground = (HBRUSH)(INT_PTR)(COLOR_WINDOW + 1);
    window_class.lpszClassName = L"AIWX86OperatorControl";
    if (!RegisterClassW(&window_class)) ExitProcess(2);

    root = CreateWindowExW(0, window_class.lpszClassName,
        L"AIW x86 operator control", WS_OVERLAPPEDWINDOW,
        100, 100, 515, 180, NULL, NULL, instance, NULL);
    if (!root) ExitProcess(3);

    label = CreateWindowExW(0, L"STATIC",
        L"Type the reviewed synthetic text and close this window normally.",
        WS_CHILD | WS_VISIBLE, 16, 16, 460, 25, root, NULL, instance, NULL);
    edit_window = CreateWindowExW(WS_EX_CLIENTEDGE, L"EDIT", L"",
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_AUTOHSCROLL,
        16, 52, 460, 30, root, (HMENU)(INT_PTR)101, instance, NULL);
    if (!label || !edit_window) ExitProcess(4);

    ShowWindow(root, SW_SHOW);
    UpdateWindow(root);
    SetFocus(edit_window);
    for (;;) {
        result = GetMessageW(&message, NULL, 0, 0);
        if (result == 0) ExitProcess(0);
        if (result == -1) ExitProcess(5);
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
}
