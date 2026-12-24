// Linux x86_64 location rules and layouts for the base DST engine contract.

layout HWBuffer {
    vtablePtr = 0x0;
    stride = 0x8;
    count = 0xc;
    glBufferID = 0x10;
    usageType = 0x14;
}
layout cEntity {
    worldPosX = 0x1f0;
    worldPosY = 0x1f4;
    worldPosZ = 0x1f8;
}
layout EntityLuaProxy { entity = 0; }
layout cNetworkComponent { vtablePtr = 0x20; }
layout RakNet::Replica3 { vtablePtr = 0; networkID = 0x8; }

// Hook replacement anchors only; placeholders are NOT callable (see base file).
// debug.profiler: FDE entry (GCC 9 splits Push into wrapper + .part.0 body).
bind FrameProfiler::Push() = sig("F3 0F 1E FA 0F B6 47 20 84 C0 74 ?? E9").map(LinuxFdeEntry);
bind FrameProfiler::PushSingleton() = sig("F3 0F 1E FA 48 8B 3D ?? ?? ?? ?? 0F B6 47 20 84 C0 74 ?? E9").map(LinuxFdeEntry);
bind FrameProfiler::Pop() = sig("64 48 8B 1C 25 F8 FF FF FF").map(LinuxFdeEntry);

// Locate-only anchor (see base file).
// network.stats anchor.
bind cNetworkClientObject2::UpdateNetStats() = sig("41 56 41 55 41 54 55 53 48 81 EC 10 01 00 00 64 48 8B 04 25 28 00 00 00 48 89 84 24 08 01 00 00 31 C0 48 8B 05 ?? ?? ?? ?? 4C 8B A0 78 02 00 00 4D 85 E4");

// Locate-only anchors; placeholders are NOT callable (see base file). Real
// symbols: lua_module -> index2adr, register_debug_getsize -> luaopen_getsize.
// core.vm fixed anchors.
bind CoreVm::lua_module() = sig("81 FE F1 D8 FF FF 7D ?? 81 FE EF D8 FF FF 74 ?? 81 FE F0 D8 FF FF").map(LinuxFdeEntry);
bind CoreVm::register_debug_getsize() = sig("48 8B 45 18 48 89 EF 48 8B 40 10 48 8B 70 20").map(LinuxFdeEntry);
bind lua_setexecutionerror() = sig("F3 0F 1E FA 48 83 3D ?? ?? ?? ?? 00 74 02 C3 90 41 54 55 48 89 FD 53 48 85 FF 74 ?? 4C 8D 25 ?? ?? ?? ?? 4C 39 E7 74 ?? E8 ?? ?? ?? ?? 48 89 C3 48 3D FF 0F 00 00 76 ?? BB FF 0F 00 00 EB ?? 90 48 83 EB 01 74 ?? 0F B6 44 1D 00 83 E0 C0 3C 80 74 ?? B9 00 10 00 00 48 89 DA 48 89 EE 48 8D 3D ?? ?? ?? ?? E8 ?? ?? ?? ?? 41 C6 04 1C 00 5B 5D");
bind AppVersion::GetBranch(void*) = sig("48 8D 05 ?? ?? ?? ?? C3").where(VerifyReleaseString).map(LinuxFdeEntry);
