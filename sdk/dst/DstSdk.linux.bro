// Linux x86_64 location rules and layouts for the base DST engine contract.

layout HWBuffer {
    vtablePtr = 0x0;
    stride = 0x8;
    count = 0xc;
    glBufferID = 0x10;
    usageType = 0x14;
}
layout cEntity {
    worldPosX = 0x1e8;
    worldPosY = 0x1ec;
    worldPosZ = 0x1f0;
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
bind AppVersion::GetBranch() = sig("48 8D 05 ?? ?? ?? ?? C3").where(VerifyReleaseString).map(LinuxFdeEntry);

// Bullet 2.82 locate-only anchors (placeholder prototypes are NOT callable).
// Patterns verified unique (function entries) in DST dedicated-server 768999
// (ELF BuildID 4a44440eb7f982022a0ca40352427f74ff442ea2, GCC 9.4.0).
// The provider resolves the btDiscreteDynamicsWorld vtable at runtime from
// stepSimulation and decodes gContactProcessedCallback from refreshContactPoints;
// see sdk/providers/physics_jolt/Bridge.cpp and BulletLayout.hpp.
bind btDiscreteDynamicsWorld::stepSimulation() = sig("F3 0F 1E FA 41 55 41 54 55 48 89 FD 53 48 83 EC 18 F3 0F 11 44 24 0C 85 F6 74 4D F3 0F 58 87 70 01 00 00");
bind btDiscreteDynamicsWorld::performDiscreteCollisionDetection() = sig("F3 0F 1E FA 41 54 55 53 48 8B 07 48 89 FB FF 50 10 48 8B 03 48 89 DF FF 50 18 48 8B 6B 28");
bind btDiscreteDynamicsWorld::predictUnconstraintMotion() = sig("F3 0F 1E FA 41 54 55 53 48 83 EC 10 8B 87 44 01 00 00 F3 0F 11 44 24 0C 85 C0 7E 5D");
bind btDiscreteDynamicsWorld::integrateTransforms() = sig("F3 0F 1E FA 41 57 49 89 FF 41 56 41 55 41 54 55 53 48 81 EC 68 01 00 00 8B 8F 44 01 00 00");
bind btDiscreteDynamicsWorld::calculateSimulationIslands() = sig("F3 0F 1E FA 55 48 89 FD 53 48 89 EE 48 83 EC 08 48 8B BF 18 01 00 00");
bind btDiscreteDynamicsWorld::solveConstraints() = sig("F3 0F 1E FA 41 57 41 56 41 55 41 54 55 53 48 89 FB 48 83 EC 38 44 8B AF 24 01 00 00");
bind btDiscreteDynamicsWorld::updateActivationState() = sig("F3 0F 1E FA 41 54 55 53 48 83 EC 10 8B 87 44 01 00 00 F3 0F 11 44 24 0C 85 C0 0F 8E");
bind btPersistentManifold::refreshContactPoints() = sig("F3 0F 1E FA 41 54 55 53 48 63 87 18 03 00 00 89 C5 83 ED 01");
