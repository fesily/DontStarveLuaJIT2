// Android 64-bit (arm64, Itanium C++ ABI) engine-core locators.
// Symbol names are from 3rd/dst/game_decompiler/types_android_2.3.1.hpp.

layout cStreamInput { size = 0x120; align = 8; pNetworkManager = 0x118; }
layout cNetworkManager { pGame = 0x2a8; }
layout cGameBase { size = 0xb8; align = 8; nGameIndex = 0x70; }
layout NdkTreeHead { size = 0x18; align = 8; beginNode = 0; root = 8; count = 0x10; }
layout cGameEventListener { size = 0x20; align = 8; listeners = 8; }
layout cGame { base(cGameEventListener) = 0xb8; }

// 2.3.1: _ZTV at 0xec99d8; address point +0x10, Main at +0x20 from _ZTV.
bind cConsoleInput::vtable = symbol("_ZTV13cConsoleInput");
// Internal byte at ELF VA 0xf47b80, not a named dynamic export.
bind g_bLuaIoOpenWriteSandboxed = symbol("_ZTV13cConsoleInput").offset(0x7e1a8);
bind gUseThreadedPhysics = symbol("_ZN12cApplication19gUseThreadedPhysicsE");
// Return address of the Get64BitUniqueRandomNumber PLT call in WorldSim::SimThread::SimThread.
bind gWorldSeedCallerReturn = symbol("_ZN8WorldSim9SimThreadC2EPKcS2_P11cSimulationj").offset(0x6c0);

bind cCameraInfo::SetMaxDist(float) = symbol("_ZN11cCameraInfo10SetMaxDistEf");
bind cCameraInfo::SetMinDist(float) = symbol("_ZN11cCameraInfo10SetMinDistEf");
bind cCameraInfo::SetCorrection(float, float) = symbol("_ZN11cCameraInfo13SetCorrectionEff");
bind cCameraInfo::SetFOV(float) = symbol("_ZN11cCameraInfo6SetFOVEf");

bind SceneGraphNode::MoveToBack() = symbol("_ZN14SceneGraphNode10MoveToBackEv");
bind SceneGraphNode::MoveToFront() = symbol("_ZN14SceneGraphNode11MoveToFrontEv");
bind SceneGraphNode::SetAABBDirty() = symbol("_ZN14SceneGraphNode12SetAABBDirtyEv");

bind cSimulation::GetConsoleEnabledConfiguration() = symbol("_ZN11cSimulation30GetConsoleEnabledConfigurationEv");
bind RakPeerInterface::Get64BitUniqueRandomNumber() = symbol("_ZN6RakNet16RakPeerInterface26Get64BitUniqueRandomNumberEv");

bind cEntity::MoveToBack() = symbol("_ZN7cEntity10MoveToBackEv");
bind cEntity::SetVisible(bool) = symbol("_ZN7cEntity10SetVisibleEb");
bind cEntity::AddFollower(FollowerComponent*) = symbol("_ZN7cEntity11AddFollowerEP17FollowerComponent");
bind cEntity::Deserialize(BitStream&) = symbol("_ZN7cEntity11DeserializeERN6RakNet9BitStreamE");
bind cEntity::MoveToFront() = symbol("_ZN7cEntity11MoveToFrontEv");
bind cEntity::RemoveChild(cEntity*) = symbol("_ZN7cEntity11RemoveChildEPS_");
bind cEntity::SetPlatform(cEntity*) = symbol("_ZN7cEntity11SetPlatformEPS_");
bind cEntity::SetPristine() = symbol("_ZN7cEntity11SetPristineEv");
bind cEntity::SetSleeping(bool) = symbol("_ZN7cEntity11SetSleepingEb");
bind cEntity::AddComponent(cEntityComponent*) = symbol("_ZN7cEntity12AddComponentEP16cEntityComponent");
bind cEntity::ApplyVisible() = symbol("_ZN7cEntity12ApplyVisibleEv");
bind cEntity::PushLuaEvent(char const*) = symbol("_ZN7cEntity12PushLuaEventEPKc");
bind cEntity::SetQueryPred(unsigned short, unsigned char, bool) = symbol("_ZN7cEntity12SetQueryPredEthb");
bind cEntity::SerializeTags(BitStream&, bool) = symbol("_ZN7cEntity13SerializeTagsERN6RakNet9BitStreamEb");
bind cEntity::SetPrefabName(char const*) = symbol("_ZN7cEntity13SetPrefabNameEPKc");
bind cEntity::FixupSpawnStep() = symbol("_ZN7cEntity14FixupSpawnStepEv");
bind cEntity::RemoveFollower(FollowerComponent*) = symbol("_ZN7cEntity14RemoveFollowerEP17FollowerComponent");
bind cEntity::DeserializeTags(BitStream&) = symbol("_ZN7cEntity15DeserializeTagsERN6RakNet9BitStreamE");
bind cEntity::OnPostSerialize() = symbol("_ZN7cEntity15OnPostSerializeEv");
bind cEntity::RefreshQueryCache(unsigned char) = symbol("_ZN7cEntity17RefreshQueryCacheEh");
bind cEntity::RegisterLuaNetVar(unsigned int, cLuaNetworkVariable*) = symbol("_ZN7cEntity17RegisterLuaNetVarEjP19cLuaNetworkVariable");
bind cEntity::SerializeLuaState(BitStream&, bool) = symbol("_ZN7cEntity17SerializeLuaStateERN6RakNet9BitStreamEb");
bind cEntity::FlushDirtyLuaState() = symbol("_ZN7cEntity18FlushDirtyLuaStateEv");
bind cEntity::ForceDirtyLuaState() = symbol("_ZN7cEntity18ForceDirtyLuaStateEv");
bind cEntity::AddPlatformFollower(cEntity*) = symbol("_ZN7cEntity19AddPlatformFollowerEPS_");
bind cEntity::DeserializeLuaState(BitStream&) = symbol("_ZN7cEntity19DeserializeLuaStateERN6RakNet9BitStreamE");
bind cEntity::UpdateWorldPosition() = symbol("_ZN7cEntity19UpdateWorldPositionEv");
bind cEntity::SetTransformProvider(cTransformProvider*) = symbol("_ZN7cEntity20SetTransformProviderEP18cTransformProvider");
bind cEntity::UnregisterLuaNetVars() = symbol("_ZN7cEntity20UnregisterLuaNetVarsEv");
bind cEntity::PostPhysicsWallUpdate(float) = symbol("_ZN7cEntity21PostPhysicsWallUpdateEf");
bind cEntity::RemovePlatformFollower(cEntity*) = symbol("_ZN7cEntity22RemovePlatformFollowerEPS_");
bind cEntity::SetIsPredictingMovement(bool) = symbol("_ZN7cEntity23SetIsPredictingMovementEb");
bind cEntity::EnableMovementPrediction(bool) = symbol("_ZN7cEntity24EnableMovementPredictionEb");
bind cEntity::OnInitializationComplete() = symbol("_ZN7cEntity24OnInitializationCompleteEv");
bind cEntity::FlattenMovementPrediction() = symbol("_ZN7cEntity25FlattenMovementPredictionEv");
bind cEntity::OnPrefabConstructorComplete() = symbol("_ZN7cEntity27OnPrefabConstructorCompleteEv");
bind cEntity::Setup(cSimulation*, unsigned int) = symbol("_ZN7cEntity5SetupEP11cSimulationj");
bind cEntity::Retire() = symbol("_ZN7cEntity6RetireEv");
bind cEntity::SetAABB(float, float) = symbol("_ZN7cEntity7SetAABBEff");
bind cEntity::AddChild(cEntity*, bool) = symbol("_ZN7cEntity8AddChildEPS_b");
bind cEntity::Serialize(BitStream&, bool) = symbol("_ZN7cEntity9SerializeERN6RakNet9BitStreamEb");
bind cEntity::SetParent(cEntity*, bool) = symbol("_ZN7cEntity9SetParentEPS_b");
