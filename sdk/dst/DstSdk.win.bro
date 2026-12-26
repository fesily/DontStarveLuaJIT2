// Windows x86_64 location rules and layouts for the base DST engine contract.

layout HWBuffer {
    vtablePtr = 0x0;
    stride = 0x8;
    count = 0xc;
    glBufferID = 0x10;
    usageType = 0x14;
}
layout cEntity {
    worldPosX = 0x200;
    worldPosY = 0x204;
    worldPosZ = 0x208;
}
layout EntityLuaProxy { entity = 0; }
layout cNetworkComponent { vtablePtr = 0x20; }
layout RakNet::Replica3 { vtablePtr = 0; networkID = 0x8; }

// Hook replacement anchors only (never call the original; see base file).
bind FrameProfiler::Push() = sig("44 8B 9B 88 02 00 00").offset(-0x175);
bind FrameProfiler::Pop() = sig("81 7F 1C 00 3C 00 00").offset(-0x7D);

// Locate-only anchor (see base file).
bind cNetworkClientObject2::UpdateNetStats() = sig("4C 8B DC 53 56 48 81 EC ?? ?? ?? ?? 48 8B 05 ?? ?? ?? ?? 48 8B D9 48 8B B0 B0 02 00 00 48 85 F6");

// Locate-only anchors (see base file). Linux/Windows real symbol is index2adr;
// register_debug_getsize binds luaopen_getsize.
bind CoreVm::lua_module() = sig("41 B8 EE D8 FF FF 41 3B D0 74 64 81 FA EF D8 FF FF 74 3B").offset(-0x37);
bind CoreVm::register_debug_getsize() = sig("4C 8B 5B 18 48 8B CB 49 8B").offset(-0x27);
// Locate-only anchor for instruction decoding (see base file).
bind lua_setexecutionerror() = sig("48 83 EC 28 48 83 3D ?? ?? ?? ?? 00 75 76 48 85 C9 48 8D 15 ?? ?? ?? ?? 48 89 5C 24 30 48 8D 1D ?? ?? ?? ?? 48 0F 45 D1 48 3B D3 74 4B 48 83 C9 FF 48 89 7C 24 20 33 C0 48 8B FA F2 AE 48 F7 D1 48 FF C9 48 8B F9 48 81 F9 00 10 00 00 72 15 BF FF 0F 00 00 0F B6 04 17 24 C0 3C 80 75 06 48 83 EF 01 75 F0 4C 8B C7 48 8B CB E8 ?? ?? ?? ?? C6 04 1F 00 48 8B 7C 24 20 48 89 1D ?? ?? ?? ?? 48 8B 5C 24 30 48 83 C4 28 C3").where(VerifyExecutionErrorStorage);
bind AppVersion::GetBranch() = sig("48 8B 05 ?? ?? ?? ?? C3").where(VerifyReleaseString);

// Windows-only patch anchors (see base file).
bind FpsRender::notebook_mode() = sig("F3 0F 11 89 D8 01 00 00").offset(-0x3E).where(VerifyNotebookMode);
bind FpsRender::notebook_config() = sig("80 B9 D4 01 00 00 00").offset(-0x6);

// Windows-only in-function probe anchor (see base file).
bind cNetworkComponent::Serialize() = sig("C7 87 34 01 00 00 03 00 00 00");
// Windows-only attach probe anchor; current Windows ABI is this + 8 explicit
// args without cNetworkManager* (see base file).
bind RakNet::RPC4::Signal() = sig("48 81 EC 30 03 00 00 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 84 24 20 03 00 00 48 8B 9C 24 90 03 00 00").offset(-0x7);
// Windows-only in-function non-null/order check anchor (see base file).
bind RakNet::ReliabilityLayer::InitializeVariables() = sig("48 8D 8B F0 12 00 00 33 D2 41 B8 80");
// In-function probe inside cNetworkComponent ctor loading the secondary vtable;
// not a real class ctor. The dtor binding below resolves to the same address
// and has no consumers (see base file).
bind NetworkComponentReplica3::NetworkComponentReplica3() [ctor] as NetworkComponentReplica3Ctor = sig("48 8D 8B E8 01 00 00 48 89 43 20").offset(-7);
bind NetworkComponentReplica3::~NetworkComponentReplica3() [dtor] as NetworkComponentReplica3Dtor = sig("48 8D 8B E8 01 00 00 48 89 43 20").offset(-7);

// 6 total params verified against the current Windows target; Android has one
// fewer explicit param and is not supported (see base file).
bind RakNet::ReliabilityLayer::SendBitStream(void*,void*,void*,void*,void*,unsigned long long) = sig("40 53 55 56 57 41 54 41 55 48 83 EC 68 48 8B 05 ?? ?? ?? ?? 48 33 C4 48 89 44 24 58 41 8B 39 48");
bind RakNet::ReliabilityLayer::~ReliabilityLayer() [dtor] as ReliabilityLayerDtor = sig("48 89 5C 24 10 48 89 74 24 18 57 48 83 EC 20 48 8D 05 ?? ?? ?? ?? 41 B9 03 00 00 00 45 33 C0 48 89 01 48 8D 05 ?? ?? ?? ?? 33 D2 48 89 41 08 48");

bind HWBuffer::Init(void*,void const*) = sig("48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 48 89 7C 24 20 41 54 48 83 EC 20 4C 8B E2 48 8D 51 10 48 8B E9 B9 01 00 00 00");
bind HWBuffer::~HWBuffer() [dtor] as HwBufferDestroy = sig("40 53 48 83 EC 20 48 8D 05 ?? ?? ?? ?? 48 8D 51 10 48 8B D9 48 89 01 B9 01 00 00 00");
bind Batcher::Flush(void*) = sig("4C 8B DC 49 89 6B 18 57 48 83 EC 70 48 8B 51 78 48 BD AB AA AA AA AA AA AA 2A");

// Windows-only in-function patch points, not function entries (see base file).
bind NetworkTick::reset_value() = sig("BB 0F 00 00 00 48 83 B9 88 02 00 00 00").offset(1);
bind NetworkTick::client_tick_time() = sig("44 8D 76 64").offset(3);
bind NetworkTick::update_fps() = sig("41 BC 0A 00 00 00 85 D2");

// Bullet 2.82 MSVC x64 locate-only anchors. Placeholder prototypes are NOT
// callable: the provider uses these function addresses to locate the
// btDiscreteDynamicsWorld vtable and decode gContactProcessedCallback. Each
// pattern matches exactly once over both the client and dedicated-server PE.
bind btDiscreteDynamicsWorld::stepSimulation() = sig("48 89 5C 24 10 48 89 74 24 18 57 48 83 EC 30 33 F6 0F 29 74 24 20 41 8B F8 0F 28 F3 0F 28 D1 48 8B D9 45 85 C0 74 41 F3 0F 58 91 70 01 00 00 F3 0F 11 B1 74 01 00 00");
bind btDiscreteDynamicsWorld::performDiscreteCollisionDetection() = sig("48 89 5C 24 10 56 48 83 EC 20 48 8B 01 48 8B D9 FF 50 08 4C 8B 1B 48 8B CB 41 FF 53 10 48 8B 73 28 48 85 F6 74 27 48 8B 4B 60 48 89 7C 24 30 48 8B 3E");
bind btDiscreteDynamicsWorld::predictUnconstraintMotion() = sig("48 89 5C 24 18 56 48 83 EC 30 33 DB 0F 29 74 24 20 48 8B F1 39 99 44 01 00 00 0F 28 F1 7E 57 48 89 6C 24 40 48 89 7C 24 48 48 8B FB 0F 1F 40 00");
bind btDiscreteDynamicsWorld::integrateTransforms() = sig("48 8B C4 48 89 58 08 48 89 68 10 48 89 70 18 57 41 54 41 55 41 56 41 57 48 81 EC 10 02 00 00 0F 29 70 C8 0F 29 78 B8 0F 57 FF 33 F6 4C 8B E9 39 B1 44 01 00 00");
bind btDiscreteDynamicsWorld::calculateSimulationIslands() = sig("48 89 5C 24 10 48 89 74 24 18 57 48 83 EC 20 48 8B F9 48 8B 89 18 01 00 00 48 8B 01 4C 8B 47 28 48 8B D7 FF 50 08 33 DB 39 9F AC 01 00 00 8B F3");
bind btDiscreteDynamicsWorld::solveConstraints() = sig("48 89 5C 24 10 48 89 6C 24 18 56 57 41 54 41 55 41 56 48 83 EC 20 48 63 B9 24 01 00 00 4C 63 A1 EC 00 00 00 45 33 F6 41 3B FC 4C 8B EA 48 8B F1");
bind btDiscreteDynamicsWorld::updateActivationState() = sig("48 89 6C 24 18 48 89 7C 24 20 41 54 48 83 EC 60 45 33 E4 0F 29 7C 24 40 48 8B E9 44 39 A1 44 01 00 00 0F 28 F9 41 8B FC 0F 8E F3 01 00 00 48 89 5C 24 70");
bind btPersistentManifold::refreshContactPoints() = sig("48 89 74 24 10 57 48 83 EC 50 8B 81 20 03 00 00 48 8B F9 4C 8B CA 83 E8 01 48 63 C8 0F 88 E9 01 00 00 0F 57 C0 48 8D 04 49 0F 29 74 24 40 48 C1 E0 06");
