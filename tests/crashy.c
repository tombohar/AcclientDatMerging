/* A stand-in logic DLL that kills its process shortly after start-up: used to test the loader's fall-back. */
#include <windows.h>

static DWORD WINAPI Boom(LPVOID p) { (void)p; Sleep(300); *(volatile int*)0 = 1; return 0; }

__declspec(dllexport) void __cdecl AcOverlayStart(const char* dir, int realZlibFound)
{
    (void)dir; (void)realZlibFound;
    CloseHandle(CreateThread(NULL, 0, Boom, NULL, 0, NULL));
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) { (void)h; (void)reason; (void)r; return TRUE; }
