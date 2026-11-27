#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <cmath>
#include <cstdint>

struct CVector2D {
    float x;
    float y;
};

static inline void WriteMemory(uintptr_t addr, const void* data, size_t size) {
    DWORD oldProtect = 0;
    if (VirtualProtect(reinterpret_cast<void*>(addr), size, PAGE_EXECUTE_READWRITE, &oldProtect)) {
        memcpy(reinterpret_cast<void*>(addr), data, size);
        VirtualProtect(reinterpret_cast<void*>(addr), size, oldProtect, &oldProtect);
    }
}

static inline void WriteJump(uintptr_t addr, uintptr_t dest) {
    uint8_t patch[5];
    patch[0] = 0xE9; // JMP rel32
    int32_t rel = static_cast<int32_t>(dest - (addr + 5));
    memcpy(&patch[1], &rel, sizeof(rel));
    WriteMemory(addr, patch, sizeof(patch));
}

// CRadar::LimitRadarPoint(CVector2D &point) - GTA SA 1.0 US (0x5832F0)
// Replaces circular clamping with square [-1.0, 1.0] clamping for blips.
static float __cdecl Hook_LimitRadarPoint(CVector2D& point) {
    if (*reinterpret_cast<uint8_t*>(0xBA676C) != 0) {
        // Big map / menu map mode: return distance without clamping
        return std::sqrt(point.x * point.x + point.y * point.y);
    }

    float absX = std::fabs(point.x);
    float absY = std::fabs(point.y);
    float maxCoord = (absX > absY) ? absX : absY;

    if (maxCoord > 1.0f) {
        point.x /= maxCoord;
        point.y /= maxCoord;
    }
    return maxCoord;
}

static DWORD WINAPI InitThread(LPVOID) {
    // Wait briefly for game unpack/init if needed, then verify GTA SA 1.0 US
    HMODULE gta = GetModuleHandleA(nullptr);
    if (!gta) return 0;

    // Verify expected prologue at CRadar::DrawRadarMask (0x585700) for GTA SA 1.0 US
    // 0x585700 starts with: 83 EC 1C ... or 55/56/etc. Check known 1.0 US entry bytes.
    const uint8_t* maskFn = reinterpret_cast<const uint8_t*>(0x585700);
    if (maskFn[0] == 0x83 && maskFn[1] == 0xEC) {
        // 1. Disable circular radar mask in CRadar::DrawRadarMask (0x585700 -> RET)
        const uint8_t retByte = 0xC3;
        WriteMemory(0x585700, &retByte, 1);

        // 2. Patch CRadar::LimitRadarPoint (0x5832F0) to clamp blips to a square
        WriteJump(0x5832F0, reinterpret_cast<uintptr_t>(&Hook_LimitRadarPoint));
    }

    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID) {
    if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        HANDLE hThread = CreateThread(nullptr, 0, InitThread, nullptr, 0, nullptr);
        if (hThread) CloseHandle(hThread);
    }
    return TRUE;
}

