/* A logic DLL whose AcOverlayStart throws and returns nothing useful: the game itself carries on and exits cleanly. */
#include <windows.h>
__declspec(dllexport) void AcOverlayStart(const char* dir, int realZlibFound)
{
    (void)dir; (void)realZlibFound;
    RaiseException(0xE0000001u, 0, 0, NULL);
}
BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID r) { (void)h; (void)reason; (void)r; return TRUE; }
