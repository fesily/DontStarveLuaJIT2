// DST Android 2.3.1 core engine contract slice.
// Fields and mangled symbols are taken from
// 3rd/dst/game_decompiler/types_android_2.3.1.hpp. Return types marked from
// header `auto` declarations are public contract declarations.

class cStreamInput {
    cNetworkManager* pNetworkManager;
}

class cConsoleInput : cStreamInput {
}

class cNetworkManager {
    cGame* pGame;
}

class cGameBase {
    uint32_t nGameIndex;
}

// SDK spelling of the cEventListener<cGameEvent> subobject.
class cGameEventListener {
    NdkTreeHead listeners;
}

class cGame : cGameBase, cGameEventListener {
}

vtable cConsoleInput {
    [2] void Main();
}

global unsigned char g_bLuaIoOpenWriteSandboxed;
global unsigned char gUseThreadedPhysics;
global unsigned char gWorldSeedCallerReturn;

class NdkVector {
    void* begin;
    void* end;
    void* cap;
}

class NdkTreeHead {
    void* beginNode;
    void* root;
    uint64_t count;
}

class Mutex {
    uint8_t mPthread[40];
    uint32_t mAttr;
    uint8_t pad_0x2c[4];
}

class cHashedString {
    uint32_t dwHash;
}

class cHashedStringCSL {
    uint32_t dwHash;
}

class cStdString {
    uint8_t ndkString[24];
}

class cSimTime {
    virtual ~cSimTime();
    uint32_t dwTick;
    float flRemainder;
    float flTickLength;
    uint8_t pad_0x14[4];
}

class cCameraInfo {
    uint8_t vPos[12];
    uint8_t vDir[12];
    uint8_t vUp[12];
    uint8_t vScreenSize[8];
    uint8_t vViewportSize[8];
    float flFov;
    float flHeading;
    float flMinDist;
    float flMaxDist;
    float flField_0x44;
    float flField_0x48;
    uint8_t mViewMatrix[64];
    uint8_t mProjMatrix[64];
    uint8_t nFlags;
    uint8_t pad_0xcd[3];
    void SetMaxDist(float);
    void SetMinDist(float);
    void SetCorrection(float, float);
    void SetFOV(float);
}

class cSimulation {
    bool GetConsoleEnabledConfiguration();
}

class RakPeerInterface {
    uint64_t Get64BitUniqueRandomNumber();
}

class SceneGraphNode {
    uint16_t wFlags;
    uint8_t bFlag_0x0a[1];
    uint8_t pad_0x0b[1];
    uint8_t mMatrix[64];
    uint32_t dwRenderFlags;
    uint8_t bFlag_0x50[1];
    uint8_t pad_0x51[1];
    uint16_t wField_0x52;
    uint8_t pad_0x54[4];
    SceneGraphNode** pChildren_begin;
    SceneGraphNode** pChildren_end;
    uint8_t UNKNOWN_0x68[8];
    cGame* pGame;
    uint8_t UNKNOWN_0x78[8];
    uint8_t UNKNOWN_0x80[16];
    float flField_0x90;
    uint8_t pad_0x94[4];
    uint8_t vAabbMin[16];
    uint8_t vAabbMaxPart[8];
    uint8_t bAABBDirty[1];
    virtual ~SceneGraphNode();
    void MoveToBack();
    void MoveToFront();
    void SetAABBDirty();
}

class cEntity {
    uint32_t dwGuid;
    uint8_t pad_0x0c[4];
    cStdString strName;
    cStdString strPrefabName;
    cHashedString prefabNameHash;
    uint8_t pad_0x44[4];
    NdkVector vecChildren;
    cEntity* pParent;
    NdkVector vecPlatformFollowers;
    cEntity* pPlatform;
    NdkVector vecFollowers;
    cSimulation* pSimulation;
    NdkVector pVecComponents;
    SceneGraphNode* pWorldNode;
    SceneGraphNode* pUINode;
    uint16_t wStateFlags;
    uint8_t pad_0xd2[2];
    uint32_t dwGameStep;
    uint16_t wQueryPredIds[8];
    uint8_t aQueryPredState[16];
    uint8_t pTagSet[72];
    uint8_t bTagsDirty;
    uint8_t pad_0x141[7];
    NdkVector* pTagHashList;
    NdkTreeHead pLuaNetVarsTree;
    uint32_t dwField_0x168;
    uint8_t bFlag_0x16c;
    uint8_t pad_0x16d[1];
    uint16_t wFlags_0x16e;
    uint8_t pad_0x170[2];
    uint16_t wFlags_0x172;
    uint8_t bFlag_0x174;
    uint8_t pad_0x175[3];
    cNetworkComponent* pCompNetwork;
    cTransformComponent* pCompTransform;
    cAnimStateComponent* pCompAnimState;
    cLightEmitterComponent* pCompLightEmitter;
    cTransformProvider* pCompTransformProvider;
    void* pCullVolume;
    uint8_t vWorldPos[12];
    uint8_t bFlag_0x1b4[1];
    uint8_t pad_0x1b5[3];
    uint32_t dwField_0x1b8;
    virtual ~cEntity();
    void MoveToBack();
    void SetVisible(bool);
    void AddFollower(FollowerComponent*);
    void Deserialize(BitStream&);
    void MoveToFront();
    void RemoveChild(cEntity*);
    void SetPlatform(cEntity*);
    void SetPristine();
    void SetSleeping(bool);
    void AddComponent(cEntityComponent*);
    void ApplyVisible();
    void PushLuaEvent(char const*);
    void SetQueryPred(unsigned short, unsigned char, bool);
    void SerializeTags(BitStream&, bool);
    void SetPrefabName(char const*);
    void FixupSpawnStep();
    void RemoveFollower(FollowerComponent*);
    void DeserializeTags(BitStream&);
    void OnPostSerialize();
    void RefreshQueryCache(unsigned char);
    void RegisterLuaNetVar(unsigned int, cLuaNetworkVariable*);
    void SerializeLuaState(BitStream&, bool);
    void FlushDirtyLuaState();
    void ForceDirtyLuaState();
    void AddPlatformFollower(cEntity*);
    void DeserializeLuaState(BitStream&);
    void UpdateWorldPosition();
    void SetTransformProvider(cTransformProvider*);
    void UnregisterLuaNetVars();
    void PostPhysicsWallUpdate(float);
    void RemovePlatformFollower(cEntity*);
    void SetIsPredictingMovement(bool);
    void EnableMovementPrediction(bool);
    void OnInitializationComplete();
    void FlattenMovementPrediction();
    void OnPrefabConstructorComplete();
    void Setup(cSimulation*, unsigned int);
    void Retire();
    void SetAABB(float, float);
    void AddChild(cEntity*, bool);
    void Serialize(BitStream&, bool);
    void SetParent(cEntity*, bool);
}
