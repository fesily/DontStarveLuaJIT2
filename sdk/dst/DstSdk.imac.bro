// macOS x86_64 location rules and layouts for the base DST engine contract.

layout HWBuffer {
    vtablePtr = 0x0;
    stride = 0x8;
    count = 0xc;
    glBufferID = 0x10;
    usageType = 0x14;
}
// macOS target unavailable for re-verification: worldPos offsets remain
// unverified/unchanged (0x1f0/0x1f4/0x1f8); do not guess.
layout cEntity {
    worldPosX = 0x1f0;
    worldPosY = 0x1f4;
    worldPosZ = 0x1f8;
}
layout EntityLuaProxy { entity = 0; }
layout cNetworkComponent { vtablePtr = 0x20; }
layout RakNet::Replica3 { vtablePtr = 0; networkID = 0x8; }

// Locate-only anchors; placeholders are NOT callable (see base file).
// lua_module has 0 hits on the available macOS sample (pending re-anchor).
bind CoreVm::lua_module() = sig("89 48 08 48 83 47 10 10 C3").offset(-0xD);
// The available macOS sample uniquely matches debug_getsize(lua_State*), not
// luaopen_getsize as on Linux/Windows (see base file).
bind CoreVm::register_debug_getsize() = sig("53 48 8B 47 18 8B 48 08 FF C9 83 F9 08");
bind AppVersion::GetRevisionString() = sig("48 8D 05 ?? ?? ?? ?? C3").where(VerifyMacosVersion);
