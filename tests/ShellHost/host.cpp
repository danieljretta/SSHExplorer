// Hosts the property page outside Explorer: host.exe <dll> <\\sshe path> <out.bmp> [octal mode] [recursive]
// Loads the DLL directly (nothing is registered), shows the sheet on a desktop of its own, which is
// never displayed, saves a picture and, if a mode is given, types it in and presses Apply. A mode of
// "buttons" presses the preset and Reset buttons instead and applies nothing.
#include <windows.h>
#include <shlobj.h>
#include <prsht.h>
#include <cstdio>
#include <string>
#include "../../src/Shell/resource.h"

static HPROPSHEETPAGE g_page;
static BOOL CALLBACK AddPage(HPROPSHEETPAGE page, LPARAM) { g_page = page; return TRUE; }

static void Pump(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    MSG m;
    while ((LONG)(end - GetTickCount()) > 0)
    {
        while (PeekMessageW(&m, nullptr, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        Sleep(10);
    }
}

static void Save(HWND window, const wchar_t* file)
{
    RECT r;
    GetWindowRect(window, &r);
    int w = r.right - r.left, h = r.bottom - r.top;
    HDC screen = GetDC(nullptr), memory = CreateCompatibleDC(screen);
    BITMAPINFO info = {};
    info.bmiHeader = { sizeof(BITMAPINFOHEADER), w, h, 1, 24, BI_RGB };
    void* bits = nullptr;
    HBITMAP bitmap = CreateDIBSection(screen, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
    SelectObject(memory, bitmap);
    UpdateWindow(window);
    RECT all = { 0, 0, w, h };
    FillRect(memory, &all, GetSysColorBrush(COLOR_BTNFACE));
    SendMessageW(window, WM_PRINT, (WPARAM)memory, PRF_CLIENT | PRF_NONCLIENT | PRF_CHILDREN | PRF_ERASEBKGND);
    GdiFlush();
    DWORD size = ((w * 3 + 3) & ~3) * h;
    BITMAPFILEHEADER header = { 0x4D42, sizeof(header) + sizeof(BITMAPINFOHEADER) + size, 0, 0,
                                sizeof(header) + sizeof(BITMAPINFOHEADER) };
    FILE* f = nullptr;
    _wfopen_s(&f, file, L"wb");
    if (f)
    {
        fwrite(&header, sizeof(header), 1, f);
        fwrite(&info.bmiHeader, sizeof(BITMAPINFOHEADER), 1, f);
        fwrite(bits, 1, size, f);
        fclose(f);
    }
    DeleteObject(bitmap);
    DeleteDC(memory);
    ReleaseDC(nullptr, screen);
}

int wmain(int argc, wchar_t** argv)
{
    if (argc < 4) return 2;
    // Before anything creates a window.
    HDESK desk = CreateDesktopW(L"SSHExplorerTest", nullptr, nullptr, 0, GENERIC_ALL, nullptr);
    if (!desk || !SetThreadDesktop(desk)) { wprintf(L"no hidden desktop %lu\n", GetLastError()); return 1; }
    CoInitialize(nullptr);
    HMODULE dll = LoadLibraryW(argv[1]);
    if (!dll) { wprintf(L"load failed %lu\n", GetLastError()); return 1; }
    auto getClass = (HRESULT(WINAPI*)(REFCLSID, REFIID, void**))GetProcAddress(dll, "DllGetClassObject");
    CLSID id;
    CLSIDFromString(L"{6C1F4B2E-5E0B-4B7D-9D0C-3A8E5F2B7A12}", &id);
    IClassFactory* factory = nullptr;
    IShellExtInit* init = nullptr;
    if (!getClass || FAILED(getClass(id, IID_PPV_ARGS(&factory))) || FAILED(factory->CreateInstance(nullptr, IID_PPV_ARGS(&init))))
    { wprintf(L"no object\n"); return 1; }

    PIDLIST_ABSOLUTE pidl = nullptr;
    HRESULT hr = SHParseDisplayName(argv[2], nullptr, &pidl, 0, nullptr);
    if (FAILED(hr)) { wprintf(L"path not found 0x%08lX\n", hr); return 1; }
    IShellFolder* parent = nullptr;
    PCUITEMID_CHILD child = nullptr;
    IDataObject* data = nullptr;
    SHBindToParent(pidl, IID_PPV_ARGS(&parent), &child);
    parent->GetUIObjectOf(nullptr, 1, &child, IID_IDataObject, nullptr, (void**)&data);
    hr = init->Initialize(nullptr, data, nullptr);
    wprintf(L"initialize: 0x%08lX\n", hr);
    if (FAILED(hr)) return 3;

    IShellPropSheetExt* sheet = nullptr;
    init->QueryInterface(IID_PPV_ARGS(&sheet));
    sheet->AddPages(AddPage, 0);
    if (!g_page) { wprintf(L"no page\n"); return 1; }

    PROPSHEETHEADERW h = { sizeof(h) };
    h.dwFlags = PSH_MODELESS;
    h.pszCaption = L"test";
    h.nPages = 1;
    h.phpage = &g_page;
    HWND window = (HWND)PropertySheetW(&h);
    SetWindowPos(window, nullptr, -20000, -20000, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    HWND page = PropSheet_GetCurrentPageHwnd(window);

    for (int i = 0; i < 100 && !IsWindowEnabled(GetDlgItem(page, IDC_OCTAL)); i++) Pump(100);
    wchar_t text[256] = {};
    GetDlgItemTextW(page, IDC_OCTAL, text, 256);
    wprintf(L"enabled: %d mode: %s", IsWindowEnabled(GetDlgItem(page, IDC_OCTAL)), text);
    GetDlgItemTextW(page, IDC_OWNER, text, 256);
    wprintf(L" owner: %s", text);
    GetDlgItemTextW(page, IDC_STATUS, text, 256);
    wprintf(L" status: %s\n", text);
    Save(page, argv[3]);

    if (argc > 4 && wcscmp(argv[4], L"buttons") == 0)
    {
        const int ids[] = { IDC_PRESET0, IDC_PRESET0 + 1, IDC_PRESET0 + 2, IDC_PRESET0 + 3, IDC_RESET };
        for (int button : ids)
        {
            SendMessageW(page, WM_COMMAND, MAKEWPARAM(button, BN_CLICKED), (LPARAM)GetDlgItem(page, button));
            GetDlgItemTextW(page, IDC_OCTAL, text, 256);
            wchar_t symbols[32] = {};
            GetDlgItemTextW(page, IDC_SYMBOLS, symbols, 32);
            wprintf(L"%s=%s ", text, symbols);
        }
        SetDlgItemTextW(page, IDC_OCTAL, L"7755");
        GetDlgItemTextW(page, IDC_SYMBOLS, text, 256);
        wprintf(L"7755=%s\n", text);
    }
    else if (argc > 4)
    {
        SetDlgItemTextW(page, IDC_OCTAL, argv[4]);
        if (argc > 5) CheckDlgButton(page, IDC_RECURSIVE, BST_CHECKED);
        if (argc > 5) SendMessageW(page, WM_COMMAND, MAKEWPARAM(IDC_RECURSIVE, BN_CLICKED), 0);
        wprintf(L"owner read box: %d\n", IsDlgButtonChecked(page, IDC_BIT0 + 8) == BST_CHECKED);
        SendMessageW(window, PSM_PRESSBUTTON, PSBTN_APPLYNOW, 0);
        Pump(3000);
    }
    DestroyWindow(window);
    Pump(300);
    return 0;
}
