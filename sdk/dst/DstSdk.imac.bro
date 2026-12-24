// macOS x86_64 location rules and layouts for the base DST engine contract.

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

bind CoreVm::lua_module() = sig("89 48 08 48 83 47 10 10 C3").offset(-0xD);
bind CoreVm::register_debug_getsize() = sig("53 48 8B 47 18 8B 48 08 FF C9 83 F9 08");
bind AppVersion::GetRevisionString() = sig("48 8D 05 ?? ?? ?? ?? C3").where(VerifyMacosVersion);
