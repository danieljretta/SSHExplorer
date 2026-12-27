// Explorer property page "Permissions" for files under \\sshe\.
// It only draws the page: all server work is done by the SSHExplorer process over its local pipe,
// and never on the thread that draws.
#include <windows.h>
#include <windowsx.h>
#include <shlobj.h>
#include <prsht.h>
#include <sddl.h>
#include <aclapi.h>
#include <cwchar>
#include <new>
#include <string>
#include <vector>
#include "resource.h"

// {6C1F4B2E-5E0B-4B7D-9D0C-3A8E5F2B7A12}
static const CLSID CLSID_Permissions =
    { 0x6c1f4b2e, 0x5e0b, 0x4b7d, { 0x9d, 0x0c, 0x3a, 0x8e, 0x5f, 0x2b, 0x7a, 0x12 } };

static HINSTANCE g_module;
static LONG g_references;

#define WM_STAT_DONE (WM_APP + 1)

// ---------------------------------------------------------------- talking to SSHExplorer

static std::vector<BYTE> TokenInfo(TOKEN_INFORMATION_CLASS type)
{
    std::vector<BYTE> data;
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return data;
    DWORD size = 0;
    GetTokenInformation(token, type, nullptr, 0, &size);
    data.resize(size);
    if (size == 0 || !GetTokenInformation(token, type, data.data(), size, &size)) data.clear();
    CloseHandle(token);
    return data;
}

static std::wstring PipeName()
{
    wchar_t custom[200];
    DWORD n = GetEnvironmentVariableW(L"SSHE_PIPE", custom, ARRAYSIZE(custom)); // used by the tests
    if (n > 0 && n < ARRAYSIZE(custom)) return std::wstring(L"\\\\.\\pipe\\") + custom;

    auto user = TokenInfo(TokenUser);
    if (user.empty()) return L"";
    LPWSTR sid = nullptr;
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid, &sid)) return L"";
    std::wstring name = std::wstring(L"\\\\.\\pipe\\SSHExplorer-") + sid;
    LocalFree(sid);
    return name;
}

// Another account could create a pipe with our name first; only talk to one that we own.
static bool OwnedByUs(HANDLE pipe)
{
    PSID owner = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr, nullptr, nullptr, &descriptor) != ERROR_SUCCESS)
        return false;
    auto user = TokenInfo(TokenUser);
    auto defaultOwner = TokenInfo(TokenOwner);
    bool ours = (!user.empty() && EqualSid(owner, reinterpret_cast<TOKEN_USER*>(user.data())->User.Sid))
        || (!defaultOwner.empty() && EqualSid(owner, reinterpret_cast<TOKEN_OWNER*>(defaultOwner.data())->Owner));
    LocalFree(descriptor);
    return ours;
}

static std::string Utf8(const std::wstring& w)
{
    if (w.empty()) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), &s[0], n, nullptr, nullptr);
    return s;
}

static std::wstring Wide(const std::string& s)
{
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}

// Sends one tab separated request line; returns the reply's fields, or ERR and a message.
static std::vector<std::wstring> Ask(const std::wstring& request)
{
    const std::vector<std::wstring> notRunning = { L"ERR", L"SSHExplorer is not running." };
    std::wstring name = PipeName();
    if (name.empty()) return notRunning;

    HANDLE pipe = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 3 && pipe == INVALID_HANDLE_VALUE; attempt++)
    {
        pipe = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                           SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (pipe == INVALID_HANDLE_VALUE && !WaitNamedPipeW(name.c_str(), 2000)) break;
    }
    if (pipe == INVALID_HANDLE_VALUE) return notRunning;

    std::string reply;
    if (OwnedByUs(pipe))
    {
        std::string line = Utf8(request) + "\n";
        DWORD done = 0;
        if (WriteFile(pipe, line.data(), (DWORD)line.size(), &done, nullptr))
        {
            char buffer[512];
            while (reply.find('\n') == std::string::npos && reply.size() < 16384
                   && ReadFile(pipe, buffer, sizeof(buffer), &done, nullptr) && done > 0)
                reply.append(buffer, done);
        }
    }
    CloseHandle(pipe);

    size_t end = reply.find_first_of("\r\n");
    if (end != std::string::npos) reply.resize(end);
    if (reply.empty()) return { L"ERR", L"SSHExplorer did not answer." };
    std::vector<std::wstring> fields;
    std::wstring text = Wide(reply);
    size_t start = 0, tab;
    while ((tab = text.find(L'\t', start)) != std::wstring::npos)
    {
        fields.push_back(text.substr(start, tab - start));
        start = tab + 1;
    }
    fields.push_back(text.substr(start));
    return fields;
}

// ---------------------------------------------------------------- background work

struct Work
{
    HWND page;              // for STAT results
    std::wstring request;
    bool apply;
    HMODULE module;         // keeps the DLL loaded while the thread runs
};

static DWORD WINAPI Background(void* argument)
{
    Work* work = static_cast<Work*>(argument);
    auto fields = Ask(work->request);
    if (work->apply)
    {
        std::wstring problem;
        if (fields.size() >= 3 && fields[0] == L"OK")
        {
            if (fields[2] != L"0") problem = fields[2] + L" item(s) could not be changed.";
        }
        else problem = fields.size() > 1 ? fields[1] : L"The permissions could not be changed.";
        if (!problem.empty()) MessageBoxW(nullptr, problem.c_str(), L"SSHExplorer", MB_OK | MB_ICONWARNING | MB_SETFOREGROUND);
    }
    else
    {
        auto* result = new (std::nothrow) std::vector<std::wstring>(std::move(fields));
        if (result && !PostMessageW(work->page, WM_STAT_DONE, 0, reinterpret_cast<LPARAM>(result))) delete result;
    }
    HMODULE module = work->module;
    delete work;
    InterlockedDecrement(&g_references);
    FreeLibraryAndExitThread(module, 0);
}

static bool Start(HWND page, const std::wstring& request, bool apply)
{
    Work* work = new (std::nothrow) Work{ page, request, apply, nullptr };
    if (!work) return false;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, reinterpret_cast<LPCWSTR>(&Background), &work->module))
    {
        delete work;
        return false;
    }
    InterlockedIncrement(&g_references);
    HANDLE thread = CreateThread(nullptr, 0, Background, work, 0, nullptr);
    if (!thread)
    {
        InterlockedDecrement(&g_references);
        FreeLibrary(work->module);
        delete work;
        return false;
    }
    CloseHandle(thread);
    return true;
}

// ---------------------------------------------------------------- the page

struct Page
{
    std::wstring path;
    int original = -1;
    bool directory = false;
    bool updating = false;
};

static int ReadBoxes(HWND dialog)
{
    int mode = 0;
    for (int bit = 0; bit < 12; bit++)
        if (IsDlgButtonChecked(dialog, IDC_BIT0 + bit) == BST_CHECKED) mode |= 1 << bit;
    return mode;
}

static void ShowBoxes(HWND dialog, int mode)
{
    for (int bit = 0; bit < 12; bit++)
        CheckDlgButton(dialog, IDC_BIT0 + bit, (mode >> bit) & 1 ? BST_CHECKED : BST_UNCHECKED);
}

static const int Presets[] = { 0644, 0755, 0600, 0700 };

// The mode as "ls -l" writes it, e.g. rwxr-xr-x.
static void ShowSymbols(HWND dialog, int mode)
{
    wchar_t text[10] = L"---------";
    for (int i = 0; i < 9; i++)
        if (mode & (0400 >> i)) text[i] = L"rwx"[i % 3];
    if (mode & 04000) text[2] = (mode & 0100) ? L's' : L'S';
    if (mode & 02000) text[5] = (mode & 0010) ? L's' : L'S';
    if (mode & 01000) text[8] = (mode & 0001) ? L't' : L'T';
    SetDlgItemTextW(dialog, IDC_SYMBOLS, text);
}

static void ShowOctal(HWND dialog, int mode)
{
    wchar_t text[8];
    swprintf_s(text, L"%03o", mode); // wsprintf has no octal
    SetDlgItemTextW(dialog, IDC_OCTAL, text);
    ShowSymbols(dialog, mode);
}

static void Enable(HWND dialog, bool enabled, bool directory)
{
    for (int bit = 0; bit < 12; bit++) EnableWindow(GetDlgItem(dialog, IDC_BIT0 + bit), enabled);
    EnableWindow(GetDlgItem(dialog, IDC_OCTAL), enabled);
    for (int i = 0; i < ARRAYSIZE(Presets); i++) EnableWindow(GetDlgItem(dialog, IDC_PRESET0 + i), enabled);
    EnableWindow(GetDlgItem(dialog, IDC_RESET), enabled);
    EnableWindow(GetDlgItem(dialog, IDC_RECURSIVE), enabled && directory);
    ShowWindow(GetDlgItem(dialog, IDC_RECURSIVE), directory ? SW_SHOW : SW_HIDE);
}

static void Changed(HWND dialog, Page* page)
{
    if (page->original >= 0) PropSheet_Changed(GetParent(dialog), dialog);
}

static INT_PTR CALLBACK PageProc(HWND dialog, UINT message, WPARAM wParam, LPARAM lParam)
{
    Page* page = reinterpret_cast<Page*>(GetWindowLongPtrW(dialog, DWLP_USER));
    switch (message)
    {
    case WM_INITDIALOG:
        page = reinterpret_cast<Page*>(reinterpret_cast<PROPSHEETPAGEW*>(lParam)->lParam);
        SetWindowLongPtrW(dialog, DWLP_USER, reinterpret_cast<LONG_PTR>(page));
        Edit_LimitText(GetDlgItem(dialog, IDC_OCTAL), 4);
        Enable(dialog, false, false);
        SetDlgItemTextW(dialog, IDC_STATUS, L"Reading from the server\x2026");
        if (!Start(dialog, L"STAT\t" + page->path, false)) SetDlgItemTextW(dialog, IDC_STATUS, L"Could not read permissions.");
        return TRUE;

    case WM_STAT_DONE:
    {
        auto* fields = reinterpret_cast<std::vector<std::wstring>*>(lParam);
        if (page && fields->size() >= 5 && (*fields)[0] == L"OK")
        {
            page->original = (int)wcstol((*fields)[1].c_str(), nullptr, 8);
            page->directory = (*fields)[4] == L"1";
            page->updating = true;
            SetDlgItemTextW(dialog, IDC_OWNER, (*fields)[2].c_str());
            SetDlgItemTextW(dialog, IDC_GROUP, (*fields)[3].c_str());
            ShowBoxes(dialog, page->original);
            ShowOctal(dialog, page->original);
            page->updating = false;
            Enable(dialog, true, page->directory);
            SetDlgItemTextW(dialog, IDC_STATUS, L"");
        }
        else SetDlgItemTextW(dialog, IDC_STATUS, fields->size() > 1 ? (*fields)[1].c_str() : L"Could not read permissions.");
        delete fields;
        return TRUE;
    }

    case WM_COMMAND:
    {
        if (!page || page->updating) return FALSE;
        int id = LOWORD(wParam);
        if (id >= IDC_BIT0 && id < IDC_BIT0 + 12 && HIWORD(wParam) == BN_CLICKED)
        {
            page->updating = true;
            ShowOctal(dialog, ReadBoxes(dialog));
            page->updating = false;
            Changed(dialog, page);
        }
        else if (id == IDC_OCTAL && HIWORD(wParam) == EN_CHANGE)
        {
            wchar_t text[8];
            GetDlgItemTextW(dialog, IDC_OCTAL, text, ARRAYSIZE(text));
            wchar_t* end = text;
            long mode = wcstol(text, &end, 8);
            if (end != text && *end == 0 && mode >= 0 && mode <= 07777)
            {
                ShowBoxes(dialog, (int)mode);
                ShowSymbols(dialog, (int)mode);
                Changed(dialog, page);
            }
        }
        else if (id == IDC_RECURSIVE) Changed(dialog, page);
        else if (HIWORD(wParam) == BN_CLICKED && page->original >= 0
                 && (id == IDC_RESET || (id >= IDC_PRESET0 && id < IDC_PRESET0 + ARRAYSIZE(Presets))))
        {
            int mode = id == IDC_RESET ? page->original : Presets[id - IDC_PRESET0];
            page->updating = true;
            ShowBoxes(dialog, mode);
            ShowOctal(dialog, mode);
            page->updating = false;
            Changed(dialog, page);
        }
        return FALSE;
    }

    case WM_NOTIFY:
        if (page && reinterpret_cast<NMHDR*>(lParam)->code == PSN_APPLY)
        {
            int mode = ReadBoxes(dialog);
            bool recursive = page->directory && IsDlgButtonChecked(dialog, IDC_RECURSIVE) == BST_CHECKED;
            if (page->original >= 0 && (mode != page->original || recursive))
            {
                wchar_t tail[32];
                swprintf_s(tail, L"\t%o\t%d", mode, recursive ? 1 : 0);
                if (Start(dialog, L"CHMOD\t" + page->path + tail, true))
                {
                    page->original = mode;
                    CheckDlgButton(dialog, IDC_RECURSIVE, BST_UNCHECKED);
                }
            }
            SetWindowLongPtrW(dialog, DWLP_MSGRESULT, PSNRET_NOERROR);
            return TRUE;
        }
        return FALSE;
    }
    return FALSE;
}

static UINT CALLBACK PageRelease(HWND, UINT message, PROPSHEETPAGEW* sheet)
{
    if (message == PSPCB_RELEASE)
    {
        delete reinterpret_cast<Page*>(sheet->lParam);
        InterlockedDecrement(&g_references);
    }
    return 1;
}

// ---------------------------------------------------------------- COM

class Extension : public IShellExtInit, public IShellPropSheetExt
{
    LONG count = 1;
    std::wstring path;

public:
    Extension() { InterlockedIncrement(&g_references); }
    virtual ~Extension() { InterlockedDecrement(&g_references); }

    IFACEMETHODIMP QueryInterface(REFIID id, void** result) override
    {
        if (id == IID_IUnknown || id == IID_IShellExtInit) *result = static_cast<IShellExtInit*>(this);
        else if (id == IID_IShellPropSheetExt) *result = static_cast<IShellPropSheetExt*>(this);
        else { *result = nullptr; return E_NOINTERFACE; }
        AddRef();
        return S_OK;
    }
    IFACEMETHODIMP_(ULONG) AddRef() override { return InterlockedIncrement(&count); }
    IFACEMETHODIMP_(ULONG) Release() override
    {
        LONG left = InterlockedDecrement(&count);
        if (left == 0) delete this;
        return left;
    }

    IFACEMETHODIMP Initialize(PCIDLIST_ABSOLUTE, IDataObject* data, HKEY) override
    {
        if (!data) return E_INVALIDARG;
        FORMATETC format = { CF_HDROP, nullptr, DVASPECT_CONTENT, -1, TYMED_HGLOBAL };
        STGMEDIUM medium = {};
        if (FAILED(data->GetData(&format, &medium))) return E_FAIL;
        HRESULT result = E_FAIL;
        HDROP drop = static_cast<HDROP>(GlobalLock(medium.hGlobal));
        if (drop)
        {
            // One item at a time, and only inside our shares.
            if (DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0) == 1)
            {
                UINT length = DragQueryFileW(drop, 0, nullptr, 0);
                std::wstring file(length + 1, 0);
                DragQueryFileW(drop, 0, &file[0], length + 1);
                file.resize(length);
                if (_wcsnicmp(file.c_str(), L"\\\\sshe\\", 7) == 0)
                {
                    path = file;
                    result = S_OK;
                }
            }
            GlobalUnlock(medium.hGlobal);
        }
        ReleaseStgMedium(&medium);
        return result;
    }

    IFACEMETHODIMP AddPages(LPFNSVADDPROPSHEETPAGE add, LPARAM context) override
    {
        if (path.empty()) return E_FAIL;
        Page* page = new (std::nothrow) Page();
        if (!page) return E_OUTOFMEMORY;
        page->path = path;
        PROPSHEETPAGEW sheet = { sizeof(sheet) };
        sheet.dwFlags = PSP_USECALLBACK;
        sheet.hInstance = g_module;
        sheet.pszTemplate = MAKEINTRESOURCEW(IDD_PERMISSIONS);
        sheet.pfnDlgProc = PageProc;
        sheet.pfnCallback = PageRelease;
        sheet.lParam = reinterpret_cast<LPARAM>(page);
        InterlockedIncrement(&g_references);
        HPROPSHEETPAGE handle = CreatePropertySheetPageW(&sheet);
        if (!handle)
        {
            InterlockedDecrement(&g_references);
            delete page;
            return E_OUTOFMEMORY;
        }
        if (!add(handle, context))
        {
            DestroyPropertySheetPage(handle);
            return E_FAIL;
        }
        return S_OK;
    }

    IFACEMETHODIMP ReplacePage(UINT, LPFNSVADDPROPSHEETPAGE, LPARAM) override { return E_NOTIMPL; }
};

class Factory : public IClassFactory
{
public:
    IFACEMETHODIMP QueryInterface(REFIID id, void** result) override
    {
        if (id == IID_IUnknown || id == IID_IClassFactory) { *result = this; return S_OK; }
        *result = nullptr;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP_(ULONG) AddRef() override { return 2; }
    IFACEMETHODIMP_(ULONG) Release() override { return 1; }
    IFACEMETHODIMP CreateInstance(IUnknown* outer, REFIID id, void** result) override
    {
        *result = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        Extension* extension = new (std::nothrow) Extension();
        if (!extension) return E_OUTOFMEMORY;
        HRESULT hr = extension->QueryInterface(id, result);
        extension->Release();
        return hr;
    }
    IFACEMETHODIMP LockServer(BOOL lock) override
    {
        if (lock) InterlockedIncrement(&g_references);
        else InterlockedDecrement(&g_references);
        return S_OK;
    }
};

STDAPI DllGetClassObject(REFCLSID clsid, REFIID id, void** result)
{
    static Factory factory;
    if (clsid != CLSID_Permissions) { *result = nullptr; return CLASS_E_CLASSNOTAVAILABLE; }
    return factory.QueryInterface(id, result);
}

STDAPI DllCanUnloadNow() { return g_references == 0 ? S_OK : S_FALSE; }

BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, void*)
{
    if (reason == DLL_PROCESS_ATTACH)
    {
        g_module = module;
        DisableThreadLibraryCalls(module);
    }
    return TRUE;
}
