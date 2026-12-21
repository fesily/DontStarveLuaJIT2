// ===========================================================================
// DST arm64 C++ type library — inheritance + virtuals + member signatures
// Target: /libDontStarve_android_2.3.1.so (AArch64, bionic, libc++ __ndk1) — verified 2026-12-03
// Layout authority: this file (2.3.1). Merged 2026-12-03 from the former
//   flat-C types_android.h (Phase A-H offsets) and the C++ type library.
// Base generator: C:/tmp/gen_cpp_hpp.py; the 2.3.1 pass was applied by a
//   sharded verify/apply pipeline — rerunning the generator overwrites it.
// Inheritance edges: RTTI __si/__vmi_class_type_info (compiler ground truth);
//   bases without a header type emit as ABI interfaces ({vptr} extent,
//   sizes static_assert-verified). Virtuals in vtable slot order (Phase H);
//   non-virtual members from demangled dynsym exports (addr = Ghidra).
// std::__ndk1::vector<T> etc. appear by value in declarations only — legal
//   with incomplete types; no fake std definitions.
// ===========================================================================
#pragma once
#include <stdint.h>
struct __ret; // placeholder: return type not encoded in the ABI symbol
// --- minimal forward declarations (declarations only; by-value use of
// incomplete types is legal in function declarations) ---
namespace std { namespace __ndk1 {
template <typename T> class allocator;
template <typename T> class char_traits;
template <typename T, typename... A> class vector;
template <typename T, typename... A> class list;
template <typename... A> class basic_string;
}}
namespace KleiMath {
template <typename T> struct Vector2; template <typename T> struct Vector3;
template <typename T> struct Vector4; struct Matrix4;
}
// 2.3.1: opaque enum parameters (underlying type fixed; values not decoded)
enum eAccountError : int; // cAccountCommunication::SetLastError(eAccountError) @0x9c9970
enum eAccountAction : int; // cAccountCommunication::GetAccountActionString(eAccountAction const&) @0x9cd768
enum PI2_LostConnectionReason : int; // PluginInterface2::OnClosedConnection @0x9cf29c
enum PI2_FailedConnectionAttemptReason : int; // PluginInterface2::OnFailedConnectionAttempt @0x97eb4c

struct cEntityManager;
struct cEntity;
struct cSimulation;
struct cGame;
struct MultiFileSettings;
struct SettingFile;
struct cDontStarveSettings;
struct cNetworkComponent;
struct EntityLuaProxy;
struct cPrefab;
struct cHashedStringLookup;
struct cGameEvent;
struct cInputKeyEvent;
struct cInputMouseButtonEvent;
struct cInputMouseMoveEvent;
struct cInputGestureEvent;
struct cInputTextEvent;
struct cTogglePauseEvent;
struct cFocusGainedEvent;
struct cFocusLostEvent;
struct WindowMoveEvent;
struct ResizeEvent;
struct Control;
struct cLineEditor;
struct DontStarveInputHandler;
struct MapComponentBase;
struct MapComponent;
struct MapGenSim;
struct Maze;
struct QuadTreeNode_Node;
struct QuadTreeNode;
struct AStarSearch_PathNode;
struct AStarSearch_ulong;
struct PathfinderComponent;
struct cShardBroadcast;
struct cShardManager;
struct cAccountManager;
struct cTwitchManager;
struct LuaHttpQuery;
struct CurlRequest;
struct CurlRequestManager;
struct GetURL;
struct cCachedPingResults;
struct cGiftingManager;
struct DontStarveGameService;
struct DontStarveSystemService;
struct cNetworkLuaProxy;
struct cAccountCommunication;
struct DatagramHeaderFormat;
struct Socket;
struct NodeAddress;
struct Timer;
struct Semaphore;
struct ProcessId;
struct Process;
struct Thread;
struct Heap;
struct PersistentStorage;
struct Metrics;
struct FrameProfiler;
struct PerfIndicator;
struct PerfPane;
struct cStringBuilder;
struct cReader;
struct cWriter;
struct ZipSaver;
struct cBaseFactory;
struct IPCSignals;
struct GoogleAnalyticsCookie;
struct GoogleAnalyticsGenerator;
struct MemoryCache;
struct CacheItem;
struct CSHA1;
struct BaseTexture;
struct Attribute;
struct BaseVertexDescription;
struct VertexDescription;
struct Region;
struct Atlas;
struct AtlasManager;
struct Shader;
struct TextureStage;
struct StencilState;
struct HWEffect;
struct Effect;
struct EffectManager;
struct RenderTarget;
struct HWRenderTarget;
struct RenderTargetManager;
struct BitmapFont;
struct WorkingVB;
struct BitmapFontManager;
struct BitmapFontRenderer;
struct VFXEffect;
struct VFXEffectEmitter;
struct ParticleEmitter;
struct PostProcessor;
struct VideoNode;
struct cBPWorld;
struct EnvelopeManager;
struct cApplication;
struct cLoggerImplementation;
struct cLogger;
struct cInventoryManager;
struct cSoundSystem;
struct cNetID2;
struct cMasterServer;
struct WaveComponent;
struct FollowerComponent;
struct cLabelComponent;
struct cLightEmitterComponent;
struct cLightWatcherComponent;
struct MiniMapComponent;
struct MiniMapEntityComponent;
struct DebugRenderComponent;
struct DynamicShadowComponent;
struct StaticShadowComponent;
struct ShadowManagerComponent;
struct GraphicsOptionsComponent;
struct PostProcessorComponent;
struct RoadManagerComponent;
struct TwitchComponent;
struct cUITransformComponent;
struct cShardClientComponent;
struct cShardNetworkComponent;
struct cSerializableEntityComponent;
struct BitStream;
struct RakNetGUID;
struct SystemAddress;
struct PRO;
struct PluginInterface2;
struct NetworkIDObject;
struct RakNetList;
struct LastSerializationResult;
struct LastSerializationResultBS;
struct SerializeParameters;
struct DeserializeParameters;
struct RM3World;
struct cPendingConnection;
struct cNetworkManager;
struct MigrationInfo;
struct cSteamPunchthroughPlugin;
struct cNatPunchthroughDebugInterfaceImpl;
struct cSteamAccountCommunication;
struct cLuaNetworkVariable;
struct cNetworkVoiceManager;
struct cSteamFriendsManager;
struct Connection_RM3;
struct cNetworkFileTransferCB;
struct cNatTraversal;
struct Replica3;
struct tServerListing;
struct cMasterServerBroadcast;
struct cNetworkRPCManager;
struct cSteamPunchthrough;
struct cNetworkConnection;
struct ReplicaManager3;
struct cNetworkReplica;
struct cNetworkReplicaManager;
struct cNetworkTileRegion;
struct cPlayerListingData;
struct cNetworkClientObject2;
struct MyMotionState;
struct SimplexNoise;
struct cCameraInfo;
struct cSoundEmitterComponent;
struct SceneGraphNode;
struct cSimCamera;
struct cImageComponent;
struct cPhysicsComponent;
struct EnvelopeTemplate;
struct WorldSim;
struct GroundCreep;
struct VFXEmitterManager;
struct cFrameWalker;
struct cAnimStateComponent;
struct cDontStarveSim;
struct cPController;
struct ShadowEntityComponent;
struct RoadBuilder;
struct cDontStarveGame;
struct WorldSimActual;
struct EnvelopeComponent;
struct GroundCreepEntity;
struct cTransformationHistoryCell;
struct cTransformationHistory;
struct cFreeCamera_sParams;
struct cTransformComponent;
struct cFreeCamera;
struct VertexBufferManager;
struct AnimNode;
struct TDataCacheShadowRenderer;
struct TDataCacheVFXParticleBufferRenderer;
struct TextNode;
struct AnimationFile;
struct TextureManager;
struct MapRenderer;
struct sAnim;
struct VertexDescriptionManager;
struct Batcher;
struct TDataCacheGameRender;
struct TDataCacheParticleBufferRenderer;
struct VFXParticleBufferRenderer;
struct TDataCacheRoadManagerNode;
struct AnimManager;
struct sBuild;
struct TDataCacheSceneNode;
struct ParticleBuffer;
struct TDataCacheMapComponent;
struct HWBuffer;
struct IndexBuffer;
struct RenderState;
struct CommandBuffer;
struct Matrix4;
struct Renderer;
struct WallStencilBuffer;
struct TDataCacheVideoNode;
struct ShaderConstantSet;
struct TDataCacheImageNode;
struct VertexBuffer;
struct UIRenderAssetManager;
struct TDataCacheAnimNode;
struct TDataCacheBase;
struct TDataCacheMiniMapRenderer;
struct TDataCacheWorld;
struct ImageNode;
struct ParticleBufferRenderer;
struct GraphRenderer;
struct HWTexture;
struct TDataCacheTextNode;
struct IndexBufferManager;
struct ShadowRenderer;
struct TDataCacheMiniMapComponent;
struct sBuildSymbolFrame;
struct Texture;
struct DebugRenderer;
struct GameRenderer;
struct cImageWidget;
struct PurchasesManagerComponent;
struct WindowManager;
struct cUIScreen;
struct ControlMapper;
struct cConsoleInput;
struct cUnpackModThread;
struct FontComponent;
struct cVideoWidget;
struct cGameScreen;
struct cClientColourPicker;
struct cBootScreen;
struct cTextWidget;
struct GameService_PlayerId;
struct FileOpResult;
struct GameLibConfig;
struct FileOpRequest;
struct GrowableBinaryBufferWriter;
struct FileHandle;
struct SimThread;
struct TwitchAuthThread;
struct GameService_PlayerInfo;
struct cDedicatedServerProcess;
struct cPlayerSaveLocation;
struct cMasterServerRequest;
struct BinaryBufferWriter;
struct HttpClient2;
struct BinaryBufferReader;
struct FileSystem;
struct CABody;
struct cSteamRichPresence;
struct GameServiceImpl;
struct GrowableEndianSwappedBinaryBufferWriter;
struct LocalFileSystem;
struct ZipFileSystem;
struct EndianSwappedBinaryBufferReader;
struct AstarParams;
struct Buffer;
struct DirectoryDeltaTransfer;
struct FileListTransfer;
struct FileManager;
struct IInputManager;
struct IncrementalReadInterface;
struct Input_SDLInputManager;
struct MOTDImageLoader;
struct MapLayerManagerComponent;
struct MemoryBlock;
struct NetworkIDManager;
struct PathfinderParams;
struct RPC4;
struct RakPeerInterface;
struct ReadyEvent;
struct ServerListingData;
struct SnapshotManager;
struct SoundProjectManager;
struct SteamWorkshop;
struct TCPInterface;
struct TileGrid;
struct cEventDispatcher;
struct cTransformProvider;
struct tCheshireCat_Network;
struct tCheshireCat_Shard;
struct tCheshireCat_Twitch;
struct NdkVector;
struct NdkTreeHead;
struct Mutex;
struct cHashedString;
struct cHashedStringCSL;
struct cStdString;
struct cSimTime;
struct cEntityComponent;
struct OceanRenderer;
struct JobThread_ThreadPhysics;
struct HttpRequester;
struct BaseHttpRequester;
struct BasicHttpRequester;
struct MultiHttpRequester;
struct RetryHttpRequester;
struct cSpatialHash_cEntity;
struct NdkListNode_GiftItemStruct;
struct NdkTreeNode_GiftMap;
struct lua_State;
struct zip;
struct FILE;
struct NdkIstream;
struct BoostAdjacencyList;
struct btDbvtBroadphase;
struct btDefaultCollisionConfiguration;
struct btCollisionDispatcher;
struct btSequentialImpulseConstraintSolver;
struct btDynamicsWorld;
struct btCollisionShape;
struct btRigidBody;
struct cSpatialHash_cLightEmitterComponent;
struct SimLuaProxy;
typedef Mutex CriticalSection;
// external engine types referenced by recovered signatures (ptr/ref use only)
struct AABB3F;
struct AddressOrGUID;
struct AsyncLoadRequestInfo;
struct Camera;
struct Colour;
struct ConnectionAttemptResult;
struct DataVecInfo;
struct DefaultMessageIDTypes;
struct DirtyEventInfo;
struct DownloadCompleteStruct;
struct EOS_ProductUserIdDetails;
struct FileContent;
struct FileProgressStruct;
struct FontVBData;
struct GameService_AchievementId;
struct GameService_Result;
struct HttpRequest2;
struct Input_BaseInput;
struct Input_DeviceType;
struct Input_Event;
struct Input_IInputDevice;
struct InternalFrameElement;
struct InternalPacket;
struct KleiInventory_cInventoryCurrencyItem;
struct KleiInventory_cInventoryItem;
struct KleiInventory_cInventoryUnlockableItem;
struct Landmass;
struct MemDump;
struct MultiRequest;
struct OnFileStruct;
struct Packet;
struct Params;
struct PathCaps;
struct PathNode;
struct PathSearchRecord;
struct PerInstanceData;
struct PerfGridDef;
struct Permission;
struct PlayerId;
struct QueuedGameEvent;
struct QueuedSystemEvent;
struct RecordAchievementRequest;
struct RegisterRequest;
struct RenderBufferWrapper;
struct NodeRecord;
struct ScissorData;
struct SortKey;
struct StartupResult;
struct SystemService_Event;
struct SystemService_Result;
struct TDataCacheDebugRenderer;
struct TDataCacheMinimapComponentCommand;
struct TDataCacheOrthoScene;
struct TDataCachePostProcessor;
struct TRenderCache;
struct TagSet;
struct TextureResourceRecord;
struct TileIndex;
struct UnregisterRequest;
struct btBroadphaseAabbCallback;
struct btBroadphaseInterface;
struct btBroadphasePair;
struct btBroadphaseProxy;
struct btBroadphaseRayCallback;
struct btCollisionAlgorithmCreateFunc;
struct btCollisionObject;
struct btCollisionObjectWrapper;
struct btContactSolverInfo;
struct btDispatcher;
struct btDispatcherInfo;
struct btIDebugDraw;
struct btManifoldPoint;
struct btOverlappingPairCache;
struct btPersistentManifold;
struct btRigidBodyConstructionInfo;
struct btSolverBody;
struct btSolverConstraint;
struct btTransform;
struct btTypedConstraint;
struct btVector3;
struct cClusterPlayer;
struct cPlayerMetricsData;
struct cPunchthrough;
struct json_t_TYPE;
struct sDebugLineInfo;
struct sNetworkSleepCheckPred;
struct sPrefabAsset;
struct sStringSubmission;
struct sSymbolOverrides;
struct sTriangleSubmission;
struct sTriangleVertexData;
struct tClientProxy;

// ---------------------------------------------------------------------------
// Primitives (Phase A) — flat C forms, unchanged from types_android.h
// ---------------------------------------------------------------------------
struct NdkVector { void* begin; void* end; void* cap; };
struct NdkTreeHead { void* beginNode; void* root; uint64_t count; };
struct Mutex {
    uint8_t mPthread[40]; // 0x00 pthread_mutex_t; ctor 0xa7a544/0xa7a54c pthread_mutex_init(this), dtor 0xa7a5d8 (2.3.1)
    uint32_t mAttr; // 0x28 pthread_mutexattr_t; 0xa7a4b4 add x19,x0,#0x28, init 0xa7a4c0, settype 0xa7a514, destroy 0xa7a5a0 (2.3.1: shifted -0x04)
    uint8_t pad_0x2c[4]; // 0x2c tail padding; extent 0x30 (Atlas ctor 0x826abc this+8, 0x826ad8 next field +0x38)
};
typedef Mutex CriticalSection;
struct cHashedString { uint32_t dwHash; };
struct cHashedStringCSL { uint32_t dwHash; };
struct cStdString { uint8_t ndkString[24]; };
struct cSimTime {
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cSimTime(); // slot 0-1: D1 0x87bc78 / D0 0x87bc7c (_ZTV 0xfc80e0, address point 0xfc80f0) (2.3.1)
    uint32_t dwTick; // 0x08 u32 tick; 0x87bc08 str w1,[x0,#0x8], 0x87bc98 ldr w8,[x0,#0x8], 0x87bca8 ucvtf s0,w8 (2.3.1: resized from qwTick)
    float flRemainder; // 0x0c remainder; 0x87bc10 str s0,[x0,#0xc], 0x87bc44 ldp s0,s1,[x0,#0xc], 0x87bca0 ldp s2,s1,[x0,#0xc] (2.3.1: added)
    float flTickLength; // 0x10 per-tick duration; 0x87bbec str s0,[x0,#0x10], 0x87bcac fmadd s0,s1,s0,s2 (2.3.1: renamed from flRemainder)
    uint8_t pad_0x14[4]; // 0x14..0x17, no independent field access observed // 2.3.1: unverified
};
// ---------------------------------------------------------------------------
// ABI base interfaces — RTTI-named bases with no header type.
// Extent {vptr}: derived header types start their own fields at +0x8.
// ---------------------------------------------------------------------------
struct BaseRenderer {
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~BaseRenderer(); // slot 0-1: D1 0x9dfc98 / D0 0x9dfcac (_ZTV 0xfcbb08, _ZTI 0xfcbb38) (2.3.1)
    virtual __ret ShowError(char const*, char const*) const = 0; // slot 2 pure __cxa_pure_virtual @0x11c9110; GameRenderer override _ZNK12GameRenderer9ShowErrorEPKcS1_ (2.3.1)
    virtual __ret CommitRenderState() = 0; // slot 3 pure __cxa_pure_virtual @0x11c9110; HWRenderer override _ZN10HWRenderer17CommitRenderStateEv @0x9f0324 (2.3.1)
};
struct HWRenderer : BaseRenderer {
    uint8_t hwData[0x200]; // 0x08..0x207 base data; 0x9f05b4 strb wzr,[x0,#0x20], 0x9f05d8 str q0,[x0,#0x70], 0x9f0684/0x9f0698 reach +0x1f8, 0x9f06a4 covers +0x1fd; base extent 0x208, Renderer-owned starts +0x208 (2.3.1: added)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~HWRenderer(); // slot 0-1: D1 0x9dfc98 (shared with BaseRenderer) / D0 0x9f06ac (_ZTV 0xfcc9a8, _ZTI 0xfcc9d8) (2.3.1)
    virtual __ret CommitRenderState(); // slot 3 _ZN10HWRenderer17CommitRenderStateEv @0x9f0324 (overrides BaseRenderer slot 3) (2.3.1)
    // slot 2 inherited pure from BaseRenderer (__cxa_pure_virtual @0x11c9110)
};
struct SystemEvent { virtual ~SystemEvent(); uint32_t nType; // event tag (Phase F: read at +8)
};
template <typename E> struct cEventListener { // RTTI cEventListener<E>; extent 0x20
    // --- virtuals (vtable slot order; Phase H; 3 slots) ---
    virtual ~cEventListener(); // slots 0-1
    virtual __ret HandleEvent(E const&); // slot 2; listener secondary tables (e.g. cUITransformComponent 0xfc5ee0/0xfc5f70 slot2 0x809554/0x809980) (2.3.1)
    NdkTreeHead listeners; // listener rb-tree (self-ref in derived ctors)
};
template <typename T> struct cSingleton { // RTTI Util::cSingleton<T>; extent {vptr}
    virtual ~cSingleton();
};
struct cBBoxProvider {
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cBBoxProvider(); // slot 0-1: D1 0x7b917c / D0 0x7b9180 (_ZTV 0xfc3270, _ZTI 0xfc1ab8, next header 0xfc32a8) (2.3.1)
    virtual __ret RayTest(bool, KleiMath::Vector2<float> const&, KleiMath::Vector3<float>&) const = 0; // slot 2 pure; MapComponentBase this-0x20 thunk 0x7b6f60 _ZThn32_NK16MapComponentBase7RayTestEbRKN8KleiMath7Vector2IfEERNS0_7Vector3IfEE (2.3.1)
    virtual __ret GetLocalBBox() const = 0; // slot 3 pure; MapComponentBase thunk 0x7b5d88 _ZThn32_NK16MapComponentBase12GetLocalBBoxEv (2.3.1)
    virtual __ret GetCullRadius() const = 0; // slot 4 pure; MapComponentBase thunk 0x7b7138 _ZThn32_NK16MapComponentBase13GetCullRadiusEv (2.3.1)
};
struct AsyncCallbackRecipient { void* pCallbackListHead; }; // 2.3.1: 8B non-polymorphic callback-list head at base offset 0; subobject at +0x08 in PersistentStorage (RTTI 0xfd54a0/0xfd54a8, descriptor 0x802); base dtor 0x70fae0 reads this field, derived classes own the +0x00 vptr
// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct RNS2EventHandler { virtual ~RNS2EventHandler(); };
// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct SocketLayerOverride { virtual ~SocketLayerOverride(); };
struct cResourceManager { // cResourceManager<K,...> family; base extent 0x38 (specialization record data extends further; Texture path 0xb0 is modeled in FrameDelayedResourceManager)
    CriticalSection criticalSection; // 0x08..0x37 CriticalSection (0x30); Atlas ctor 0x826abc passes this+8, 0x826ad8 next write +0x38 (2.3.1: added)
    // --- virtuals (vtable slot order; Phase H; 13 slots per emitted specialization) ---
    virtual __ret GetResourceNameType() const; // slot 0 0x826fc4 _ZN...19GetResourceNameTypeEv (K) (2.3.1)
    virtual __ret DoLoad(char const*, bool, bool, float) = 0; // slot 1 pure __cxa_pure_virtual @0x11c9110 (2.3.1)
    virtual __ret DoUnload(unsigned int); // slot 2 0x826cc4 _ZN...8DoUnloadEj (2.3.1)
    virtual __ret OnAdd(void*); // slot 3 per-specialization parameter is the record object pointer T* (e.g. _ZN...5OnAddEPS0_)
    virtual __ret OnLoad(void*); // slot 4 _ZN...6OnLoadEPS0_
    virtual __ret OnUnload(void*); // slot 5 _ZN...8OnUnloadEPS0_
    virtual ~cResourceManager(); // slots 6-7 (declaration-order dtor pair; Atlas 0x827c54/0x827f14, FileManager<char> 0x70d3a8/0x70e2ec) (2.3.1)
    virtual __ret Load_Regular(char const*, bool, bool, float, bool); // slot 8 _ZN...12Load_RegularEPKcbbfb (2.3.1)
    virtual __ret Load_LowLocking(char const*, bool, bool, float, bool); // slot 9 _ZN...15Load_LowLockingEPKcbbfb (2.3.1)
    virtual __ret GetResourceByHash(cHashedString); // slot 10 _ZN...17GetResourceByHashE13cHashedString (2.3.1)
    virtual __ret GetResource(unsigned int, bool, bool); // slot 11 _ZN...11GetResourceEjbb (2.3.1)
    virtual __ret GetResourceUnlocked(unsigned int, bool, bool); // slot 12 0x827b84 _ZN...19GetResourceUnlockedEjbb (2.3.1)
};
struct FrameDelayedResourceManager : public cResourceManager { // FrameDelayedResourceManager<T,...> family; 2.3.1 RTTI direct base = cResourceManager specialization (e.g. 0xfcb788 for 0xfcb798)
    // 0x38..0xaf: cResourceManager<Texture> specialization record area, subdivided below. Other T specializations share the same byte extents; the field names follow the Texture/FDRM ctors (VertexBufferManager 0x9dfcc8.., VertexDescriptionManager 0x9e2800.., IndexBufferManager 0x9e1124..).
    uint8_t qwField_0x38[8]; // 0x38 ctor str xzr,[x19,#0x38]
    uint32_t dwField_0x40; // 0x40 ctor str wzr,[x19,#0x40]
    uint8_t pad_0x44[4]; // 0x44 // 2.3.1: unverified (no direct write; 8B alignment)
    uint8_t qwField_0x48[16]; // 0x48 ctor stp xzr,xzr,[x19,#0x48]
    uint8_t treeResources[24]; // 0x58 ctor self-ref *(this+0x60)=this+0x68 (libc++ __tree head @0x58)
    uint8_t qwField_0x70[8]; // 0x70 ctor str xzr,[x19,#0x70]
    uint8_t vecRecords1[24]; // 0x78 ctor stur q0,[x19,#0x78]/[x19,#0x88] (vector)
    uint8_t vecRecords2[24]; // 0x90 ctor stur q0 + str xzr,[x19,#0xa8] (vector)
    uint8_t qwField_0xa8[8]; // 0xa8 ctor str xzr,[x19,#0xa8]
    CriticalSection delayedCS; // 0xb0..0xdf second CriticalSection; 0x9d4dcc add x21,x19,#0xb0, 0x9d4e08 ctor (2.3.1: added)
    uint8_t delayedFreeArea[0x30]; // 0xe0..0x10f zeroed by 0x9d4e1c str q0,[x19,#0xe0], 0x9d4e18 stp q0,q0,[x19,#0xf0] (2.3.1: added)
    bool mShutDown; // 0x110 strb wzr,[x19,#0x110] (2.3.1: added)
    uint8_t pad_0x111[7]; // 0x111..0x117 alignment; next field pRenderer @+0x118
    void* pRenderer; // 0x118 str x20,[x19,#0x118]; frame-end callback registered 0x9d4e38 (2.3.1: added)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~FrameDelayedResourceManager(); // slots 6-7 override the cResourceManager dtor pair; Texture table 0xfcb808/0xfcb810 -> 0x9d76a8/0x9d77a8; 13 slots inherited/overridden, extent 0x120 (2.3.1)
};
struct StreamReader { virtual ~StreamReader(); };
struct StreamWriter { virtual ~StreamWriter(); };
struct ITextRenderer { // polymorphic interface; extent {vptr}
    struct Params; // nested ITextRenderer::Params (2.3.1)
    struct FontVBData; // nested ITextRenderer::FontVBData (2.3.1)
    enum FontEffectType : int; // 32-bit opaque enum (2.3.1)
    // --- virtuals (vtable slot order; Phase H; 5 slots) ---
    virtual ~ITextRenderer(); // slots 0-1
    virtual __ret RenderText(Params const&, KleiMath::Vector3<float> const&, char const*); // slot 2 (BitmapFontRenderer 0x832258)
    virtual __ret GenerateVB(Params const&, char const*, FontVBData&); // slot 3 (0x8326d8)
    virtual __ret RenderVB(KleiMath::Matrix4 const*, unsigned int, FontEffectType, unsigned int); // slot 4 (0x832888)
};
namespace Input { struct Key; struct MouseButton; }
struct InputHandler {
    // --- virtuals (vtable slot order; Phase H; 10 slots) ---
    virtual ~InputHandler(); // slot 0-1: D1 0x7814a4 / D0 0x781790 (DontStarveInputHandler table 0xfc1580, RTTI 0xfc15e0) (2.3.1)
    virtual __ret Clear(); // slot 2
    virtual __ret Update(); // slot 3
    virtual __ret GetPosition() const; // slot 4 0x782978 _ZNK22DontStarveInputHandler11GetPositionEv (2.3.1)
    virtual __ret GetAnalogControlValue(unsigned int) const; // slot 5 0x782a28 _ZNK22DontStarveInputHandler21GetAnalogControlValueEj (2.3.1)
    virtual __ret GetDigitalControlValue(unsigned int) const; // slot 6 0x7829ec _ZNK22DontStarveInputHandler22GetDigitalControlValueEj (2.3.1)
    virtual __ret DEV_GetKeyState(Input::Key) const; // slot 7 0x782a5c _ZNK22DontStarveInputHandler15DEV_GetKeyStateEN5Input3KeyE (2.3.1; Key is a by-value enum in the ABI)
    virtual __ret DEV_GetMouseButtonState(Input::MouseButton) const; // slot 8 0x782af0 _ZNK22DontStarveInputHandler23DEV_GetMouseButtonStateEN5Input11MouseButtonE (2.3.1; enum, by value)
    virtual __ret DEV_GetMouseButtonPressed(Input::MouseButton) const; // slot 9 0x782b74 _ZNK22DontStarveInputHandler25DEV_GetMouseButtonPressedEN5Input11MouseButtonE (2.3.1; enum, by value)
};
struct btMotionState { virtual ~btMotionState(); };
struct BaseBuffer { virtual ~BaseBuffer(); };
struct Envelope {
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~Envelope(); // slot 0-1: D1/D0 in each specialization table (float 0xfc1f98, Colour 0xfc04a8, Vector2 0xfc04f8) (2.3.1)
    virtual __ret GetType() const; // slot 2 (emitted after the dtor pair in all three specialization tables; float 0x7a2ad0/Colour 0x75c684/Vector2 0x75c70c are all _ZNK...K) (2.3.1: added)
    // 2.3.1: derived data +0x08 point count (unverified base/derived ownership), +0x10 data pointer, +0x18 capacity; base extent unverified
};
struct NotifyPresenceRequest;
struct NotifyProgressRequest;
struct AuthorizationRequest;
struct IGameService { // GameService::IGameService; _ZTI 0xfcb3a8; 22 slots in GameServiceImpl table 0xfcb2e8..0xfcb3a8
    // --- virtuals (vtable slot order; Phase H; 20 interface methods then the dtor pair) ---
    virtual __ret Register(RegisterRequest const&); // slot 0 0x9d2d74 _ZN11GameService15GameServiceImpl8RegisterERKNS_15RegisterRequestE (2.3.1)
    virtual __ret Unregister(UnregisterRequest const&); // slot 1 0x9d2ec0 _ZN11GameService15GameServiceImpl10UnregisterERKNS_17UnregisterRequestE (2.3.1)
    virtual __ret RecordAchievement(RecordAchievementRequest const&); // slot 2 0x9d2fc8 _ZN11GameService15GameServiceImpl17RecordAchievementERKNS_24RecordAchievementRequestE (2.3.1)
    virtual __ret NotifyPresence(NotifyPresenceRequest const&); // slot 3 0x9d32a8 _ZN11GameService12IGameService14NotifyPresenceERKNS_21NotifyPresenceRequestE (2.3.1)
    virtual __ret NotifyProgress(NotifyProgressRequest const&); // slot 4 0x9d32ac _ZN11GameService12IGameService14NotifyProgressERKNS_21NotifyProgressRequestE (2.3.1)
    virtual __ret ResetAchievements(); // slot 5 0x9d32b0 _ZN11GameService12IGameService17ResetAchievementsEv (2.3.1)
    virtual __ret IsParentalControlEnabled(unsigned int) const; // slot 6 0x9d3194 _ZNK11GameService15GameServiceImpl24IsParentalControlEnabledEj (2.3.1)
    virtual __ret SetParentalControlsForPlayer(unsigned int, unsigned int); // slot 7 0x9d319c _ZN11GameService15GameServiceImpl28SetParentalControlsForPlayerEjj (2.3.1)
    virtual __ret IsEnabled() const; // slot 8 0x9d31a0 _ZNK11GameService15GameServiceImpl9IsEnabledEv (2.3.1)
    virtual __ret IsSignedIn(unsigned int) const; // slot 9 0x9d31a8 _ZNK11GameService15GameServiceImpl10IsSignedInEj (2.3.1)
    virtual __ret IsSignedIn(PlayerId const&) const; // slot 10 0x9d31b8 _ZNK11GameService15GameServiceImpl10IsSignedInERKNS_8PlayerIdE (2.3.1)
    virtual __ret GetPlayerInfo(unsigned int) const; // slot 11 0x9d3254 _ZNK11GameService15GameServiceImpl13GetPlayerInfoEj (2.3.1)
    virtual __ret GetPlayerInfo(PlayerId const&) const; // slot 12 0x9d3264 _ZNK11GameService15GameServiceImpl13GetPlayerInfoERKNS_8PlayerIdE (2.3.1)
    virtual __ret GetPlayerInfoByUserID(unsigned int) const; // slot 13 0x9d32b4 _ZNK11GameService12IGameService21GetPlayerInfoByUserIDEj (2.3.1)
    virtual __ret GetPlayerInfoByNetID(cNetID2 const&) const; // slot 14 0x9d32bc _ZNK11GameService12IGameService20GetPlayerInfoByNetIDERK7cNetID2 (2.3.1)
    virtual __ret RefreshUserColours(); // slot 15 0x9d32c4 _ZN11GameService15GameServiceImpl18RefreshUserColoursEv (2.3.1)
    virtual __ret RegisterPlatformSigninStateChangedCB(void*); // slot 16 0x9d32c8 _ZN11GameService12IGameService36RegisterPlatformSigninStateChangedCBER...FastDelegate3<PlayerId const&,bool,cNetID2 const&,void>... (FastDelegate type not modeled; ABI = 1 pointer/ref) (2.3.1)
    virtual __ret Authorize(AuthorizationRequest const&); // slot 17 0x9d331c _ZN11GameService12IGameService9AuthorizeERKNS_20AuthorizationRequestE (2.3.1)
    virtual __ret GetClientId(unsigned int); // slot 18 0x9d3370 _ZN11GameService12IGameService11GetClientIdENS_11eAuthDomainE (eAuthDomain is a by-value enum) (2.3.1)
    virtual __ret Update(int); // slot 19 0x9d337c _ZN11GameService12IGameService6UpdateEi (2.3.1)
    virtual ~IGameService(); // slots 20-21: D1 0x9d2c78 / D0 0x9d2d08 (declared after the 20 interface methods) (2.3.1)
};
struct RequestManager { virtual ~RequestManager(); };  // HttpClient2::RequestManager
struct GameService_PlayerId { // SystemService::PlayerId; 36B (9 dwords); embedded by value in SSResult/FileOpRequest/PersistentStorage
    uint32_t pM_data[9];
};
struct SSRequest { // SystemService::Request; _ZTV 0xfcb460, _ZTI 0xfcb618; extent 0x58
    uint8_t data[0x50]; // 0x08..0x57 base data; ctor 0x9d35cc +0x08, 0x9d35c8 +0x10, 0x9d35b0 +0x20, 0x9d35e0 +0x50; Copy alloc 0x58 @0x9d3604 (2.3.1: added)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~SSRequest(); // slot 0-1: D1 0x9d35ec / D0 0x9d35f0 (2.3.1)
    virtual __ret Copy() const; // slot 2 0x9d35f4 _ZNK13SystemService7Request4CopyEv (2.3.1: added)
};
struct SSResult { // SystemService::Result; _ZTV 0xfcb5a0, _ZTI 0xfcb6d0; extent 0x60
    void* pM_callback; // 0x08 ctor 0x9d3f04 +0x08 (zeroes 0x8..0x17 with 0x9d4070); Copy 0x9d43f4 ldr x9,[x20,#0x8] + 0x9d43fc stp x8,x9,[x19] (2.3.1: named prefix pulled up from FileOpResult)
    uint8_t UNKNOWN_0x10[16]; // 0x10..0x1f ctor 0x9d3f14 +0x10 and 0x9d4070/0x9d4080 zero 16B; Copy 0x9d43b8/0x9d43c4 copy 16B // 2.3.1: unverified
    void* pContext; // 0x20 Copy 0x9d43d8 ldr x9,[x20,#0x20] + 0x9d43e4 str x9,[x19,#0x20]
    uint32_t nRequestType; // 0x28 0x9d4068 str w8(0xa),[x0,#0x28]; Copy 0x9d4414 ldr w10,[x20,#0x28] + 0x9d441c str w10,[x19,#0x28]
    uint8_t pad_0x2c[4]; // 0x2c..0x2f 2.3.1: narrowed from 12B - 0x30 is a separate 8B field
    void* pUnknown_0x30; // 0x30 0x9d406c str xzr,[x0,#0x30]; 0x9d411c/0x9d4120 copy FileOpRequest::pGame @0x50; purpose unverified
    uint32_t nEStatus; // 0x38 0x9d4088 str w9(7),[x19,#0x38]; Copy 0x9d4438 ldr w11,[x20,#0x38] + 0x9d4448 str w11,[x19,#0x38]
    GameService_PlayerId playerId; // 0x3c GameService::PlayerId ctor at this+0x3c (0x9d4074/0x9d408c); 36B ends exactly 0x5f; Copy 0x3c(q)/0x4c(q)/0x5c(w)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~SSResult(); // slot 0-1: D1 0x9d3f80 / D0 0x9d3f84 (2.3.1)
    virtual __ret Copy() const; // slot 2 0x9d3f88 _ZNK13SystemService6Result4CopyEv (2.3.1: added)
};
struct FileListTransferCBInterface { // RakNet::FileListTransferCBInterface; {vptr} 8B
    struct OnFileStruct; // nested RakNet::FileListTransferCBInterface::OnFileStruct (2.3.1)
    struct FileProgressStruct; // nested type (2.3.1)
    struct DownloadCompleteStruct; // nested type (2.3.1)
    // --- virtuals (vtable slot order; Phase H; 7 slots) ---
    virtual ~FileListTransferCBInterface(); // slot 0-1: D1 0x96da04 / D0 (cNetworkFileTransferCB table 0xfc9ae0..0xfc9b28, 7 slots) (2.3.1)
    virtual __ret OnFile(OnFileStruct*); // slot 2 0x96d9bc _ZN6RakNet15FileListTransferCBInterface6OnFileEPNS0_12OnFileStructE (2.3.1)
    virtual __ret OnFileProgress(FileProgressStruct*); // slot 3 0x96d8dc _ZN6RakNet15FileListTransferCBInterface14OnFileProgressEPNS0_18FileProgressStructE (2.3.1)
    virtual __ret Update(); // slot 4 0x96da0c
    virtual __ret OnDownloadComplete(DownloadCompleteStruct*); // slot 5 0x96d7f8 _ZN6RakNet15FileListTransferCBInterface18OnDownloadCompleteEPNS0_22DownloadCompleteStructE (2.3.1)
    virtual __ret OnDereference(); // slot 6 0x96da14
};
struct NatPunchthroughDebugInterface { virtual ~NatPunchthroughDebugInterface(); };
// 2.3.1: Lobby2Callbacks MessageResult overload parameter types (base table 0xfccbb0..0xfcd0c8, order = vtable order)
struct Platform_Startup;
struct Platform_Shutdown;
struct System_CreateDatabase;
struct System_DestroyDatabase;
struct System_CreateTitle;
struct System_DestroyTitle;
struct System_GetTitleRequiredAge;
struct System_GetTitleBinaryData;
struct System_RegisterProfanity;
struct System_BanUser;
struct System_UnbanUser;
struct CDKey_Add;
struct CDKey_GetStatus;
struct CDKey_Use;
struct CDKey_FlagStolen;
struct Client_Login;
struct Client_Logoff;
struct Client_RegisterAccount;
struct System_SetEmailAddressValidated;
struct Client_ValidateHandle;
struct System_DeleteAccount;
struct System_PruneAccounts;
struct Client_GetEmailAddress;
struct Client_GetPasswordRecoveryQuestionByHandle;
struct Client_GetPasswordByPasswordRecoveryAnswer;
struct Client_ChangeHandle;
struct Client_UpdateAccount;
struct Client_GetAccountDetails;
struct Client_StartIgnore;
struct Client_StopIgnore;
struct Client_GetIgnoreList;
struct Client_PerTitleIntegerStorage;
struct Client_PerTitleBinaryStorage;
struct Client_SetPresence;
struct Client_GetPresence;
struct Friends_SendInvite;
struct Friends_AcceptInvite;
struct Friends_RejectInvite;
struct Friends_GetInvites;
struct Friends_GetFriends;
struct Friends_Remove;
struct BookmarkedUsers_Add;
struct BookmarkedUsers_Remove;
struct BookmarkedUsers_Get;
struct Emails_Send;
struct Emails_Get;
struct Emails_Delete;
struct Emails_SetStatus;
struct Ranking_SubmitMatch;
struct Ranking_GetMatches;
struct Ranking_GetMatchBinaryData;
struct Ranking_GetTotalScore;
struct Ranking_WipeScoresForPlayer;
struct Ranking_WipeMatches;
struct Ranking_PruneMatches;
struct Ranking_UpdateRating;
struct Ranking_WipeRatings;
struct Ranking_GetRating;
struct Clans_Create;
struct Clans_SetProperties;
struct Clans_GetProperties;
struct Clans_SetMyMemberProperties;
struct Clans_GrantLeader;
struct Clans_SetSubleaderStatus;
struct Clans_SetMemberRank;
struct Clans_GetMemberProperties;
struct Clans_ChangeHandle;
struct Clans_Leave;
struct Clans_Get;
struct Clans_SendJoinInvitation;
struct Clans_WithdrawJoinInvitation;
struct Clans_AcceptJoinInvitation;
struct Clans_RejectJoinInvitation;
struct Clans_DownloadInvitationList;
struct Clans_SendJoinRequest;
struct Clans_WithdrawJoinRequest;
struct Clans_AcceptJoinRequest;
struct Clans_RejectJoinRequest;
struct Clans_DownloadRequestList;
struct Clans_KickAndBlacklistUser;
struct Clans_UnblacklistUser;
struct Clans_GetBlacklist;
struct Clans_GetMembers;
struct Clans_GetList;
struct Clans_CreateBoard;
struct Clans_DestroyBoard;
struct Clans_CreateNewTopic;
struct Clans_ReplyToTopic;
struct Clans_RemovePost;
struct Clans_GetBoards;
struct Clans_GetTopics;
struct Clans_GetPosts;
struct Console_GameBootCheck;
struct Console_GetGameBootInviteDetails;
struct Console_GetServerStatus;
struct Console_GetWorldListFromServer;
struct Console_GetLobbyListFromWorld;
struct Console_JoinLobby;
struct Console_LeaveLobby;
struct Console_SendLobbyChatMessage;
struct Console_SearchRooms;
struct Console_GetRoomDetails;
struct Console_GetLobbyMemberData;
struct Console_CreateRoom;
struct Console_SignIntoRoom;
struct Console_SetRoomSearchProperties;
struct Console_UpdateRoomParameters;
struct Console_JoinRoom;
struct Console_LeaveRoom;
struct Console_SendLobbyInvitationToRoom;
struct Console_SendGUIInvitationToRoom;
struct Console_SendDataMessageToUser;
struct Console_SendRoomChatMessage;
struct Console_ShowFriendsUI;
struct Console_EndGame;
struct Console_StartGame;
struct Console_ShowPartyUI;
struct Console_ShowMessagesUI;
struct Console_ShowGUIInvitationsToRooms;
struct Console_EnableDisableRoomVoiceChat;
struct Notification_Client_RemoteLogin;
struct Notification_Client_IgnoreStatus;
struct Notification_Friends_StatusChange;
struct Notification_Friends_PresenceUpdate;
struct Notification_User_ChangedHandle;
struct Notification_Friends_CreatedClan;
struct Notification_Emails_Received;
struct Notification_Clans_GrantLeader;
struct Notification_Clans_SetSubleaderStatus;
struct Notification_Clans_SetMemberRank;
struct Notification_Clans_ChangeHandle;
struct Notification_Clans_Leave;
struct Notification_Clans_PendingJoinStatus;
struct Notification_Clans_NewClanMember;
struct Notification_Clans_KickAndBlacklistUser;
struct Notification_Clans_UnblacklistUser;
struct Notification_Clans_Destroyed;
struct Notification_Console_CableDisconnected;
struct Notification_Console_ContextError;
struct Notification_Console_MemberJoinedLobby;
struct Notification_Console_MemberLeftLobby;
struct Notification_Console_LobbyDestroyed;
struct Notification_Console_LobbyMemberDataUpdated;
struct Notification_Console_LobbyGotChatMessage;
struct Notification_Console_LobbyGotRoomInvitation;
struct Notification_Console_MemberJoinedRoom;
struct Notification_Console_MemberLeftRoom;
struct Notification_Console_KickedOutOfRoom;
struct Notification_Console_RoomWasDestroyed;
struct Notification_Console_UpdateRoomParameters;
struct Notification_Console_RoomOwnerChanged;
struct Notification_Console_RoomChatMessage;
struct Notification_Console_RoomMessage;
struct Notification_Console_ChatEvent;
struct Notification_Console_MuteListChanged;
struct Notification_Console_Local_Users_Changed;
struct Notification_ReceivedDataMessageFromUser;
struct Notification_Console_MemberJoinedParty;
struct Notification_Console_MemberLeftParty;
struct Notification_Console_Game_Started;
struct Notification_Console_Game_Ending;
struct Notification_Console_Game_Ended;
struct Notification_Console_Got_Room_Invite;
struct Notification_Console_Accepted_Room_Invite;
struct Lobby2Message;
struct Lobby2Callbacks { // RakNet::Lobby2Callbacks; _ZTV 0xfccb90, _ZTI 0xfcd0d8; 167 slots
    // --- virtuals (vtable slot order; Phase H; 164 MessageResult overloads then ExecuteDefaultResult) ---
    virtual ~Lobby2Callbacks(); // slot 0-1: D1 0xa0715c / D0 0xa07160 (2.3.1)
    virtual __ret MessageResult(Platform_Startup*); // slot 2 0xfccbb0+0x0 0x9f5f34 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_16Platform_StartupE
    virtual __ret MessageResult(Platform_Shutdown*); // slot 3 0xfccbb0+0x8 0x9f5f40 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_17Platform_ShutdownE
    virtual __ret MessageResult(System_CreateDatabase*); // slot 4 0xfccbb0+0x10 0x9f5f4c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_21System_CreateDatabaseE
    virtual __ret MessageResult(System_DestroyDatabase*); // slot 5 0xfccbb0+0x18 0x9f5f58 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_22System_DestroyDatabaseE
    virtual __ret MessageResult(System_CreateTitle*); // slot 6 0xfccbb0+0x20 0x9f5f64 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_18System_CreateTitleE
    virtual __ret MessageResult(System_DestroyTitle*); // slot 7 0xfccbb0+0x28 0x9f5f70 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_19System_DestroyTitleE
    virtual __ret MessageResult(System_GetTitleRequiredAge*); // slot 8 0xfccbb0+0x30 0x9f5f7c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_26System_GetTitleRequiredAgeE
    virtual __ret MessageResult(System_GetTitleBinaryData*); // slot 9 0xfccbb0+0x38 0x9f5f88 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_25System_GetTitleBinaryDataE
    virtual __ret MessageResult(System_RegisterProfanity*); // slot 10 0xfccbb0+0x40 0x9f5f94 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_24System_RegisterProfanityE
    virtual __ret MessageResult(System_BanUser*); // slot 11 0xfccbb0+0x48 0x9f5fa0 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_14System_BanUserE
    virtual __ret MessageResult(System_UnbanUser*); // slot 12 0xfccbb0+0x50 0x9f5fac _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_16System_UnbanUserE
    virtual __ret MessageResult(CDKey_Add*); // slot 13 0xfccbb0+0x58 0x9f5fb8 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_9CDKey_AddE
    virtual __ret MessageResult(CDKey_GetStatus*); // slot 14 0xfccbb0+0x60 0x9f5fc4 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_15CDKey_GetStatusE
    virtual __ret MessageResult(CDKey_Use*); // slot 15 0xfccbb0+0x68 0x9f5fd0 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_9CDKey_UseE
    virtual __ret MessageResult(CDKey_FlagStolen*); // slot 16 0xfccbb0+0x70 0x9f5fdc _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_16CDKey_FlagStolenE
    virtual __ret MessageResult(Client_Login*); // slot 17 0xfccbb0+0x78 0x9f5fe8 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_12Client_LoginE
    virtual __ret MessageResult(Client_Logoff*); // slot 18 0xfccbb0+0x80 0x9f5ff4 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_13Client_LogoffE
    virtual __ret MessageResult(Client_RegisterAccount*); // slot 19 0xfccbb0+0x88 0x9f6000 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_22Client_RegisterAccountE
    virtual __ret MessageResult(System_SetEmailAddressValidated*); // slot 20 0xfccbb0+0x90 0x9f600c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_31System_SetEmailAddressValidatedE
    virtual __ret MessageResult(Client_ValidateHandle*); // slot 21 0xfccbb0+0x98 0x9f6018 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_21Client_ValidateHandleE
    virtual __ret MessageResult(System_DeleteAccount*); // slot 22 0xfccbb0+0xa0 0x9f6024 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_20System_DeleteAccountE
    virtual __ret MessageResult(System_PruneAccounts*); // slot 23 0xfccbb0+0xa8 0x9f6030 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_20System_PruneAccountsE
    virtual __ret MessageResult(Client_GetEmailAddress*); // slot 24 0xfccbb0+0xb0 0x9f603c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_22Client_GetEmailAddressE
    virtual __ret MessageResult(Client_GetPasswordRecoveryQuestionByHandle*); // slot 25 0xfccbb0+0xb8 0x9f6048 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_42Client_GetPasswordRecoveryQuestionByHandleE
    virtual __ret MessageResult(Client_GetPasswordByPasswordRecoveryAnswer*); // slot 26 0xfccbb0+0xc0 0x9f6054 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_42Client_GetPasswordByPasswordRecoveryAnswerE
    virtual __ret MessageResult(Client_ChangeHandle*); // slot 27 0xfccbb0+0xc8 0x9f6060 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_19Client_ChangeHandleE
    virtual __ret MessageResult(Client_UpdateAccount*); // slot 28 0xfccbb0+0xd0 0x9f606c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_20Client_UpdateAccountE
    virtual __ret MessageResult(Client_GetAccountDetails*); // slot 29 0xfccbb0+0xd8 0x9f6078 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_24Client_GetAccountDetailsE
    virtual __ret MessageResult(Client_StartIgnore*); // slot 30 0xfccbb0+0xe0 0x9f6084 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_18Client_StartIgnoreE
    virtual __ret MessageResult(Client_StopIgnore*); // slot 31 0xfccbb0+0xe8 0x9f6090 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_17Client_StopIgnoreE
    virtual __ret MessageResult(Client_GetIgnoreList*); // slot 32 0xfccbb0+0xf0 0x9f609c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_20Client_GetIgnoreListE
    virtual __ret MessageResult(Client_PerTitleIntegerStorage*); // slot 33 0xfccbb0+0xf8 0x9f60a8 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_29Client_PerTitleIntegerStorageE
    virtual __ret MessageResult(Client_PerTitleBinaryStorage*); // slot 34 0xfccbb0+0x100 0x9f60b4 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_28Client_PerTitleBinaryStorageE
    virtual __ret MessageResult(Client_SetPresence*); // slot 35 0xfccbb0+0x108 0x9f60c0 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_18Client_SetPresenceE
    virtual __ret MessageResult(Client_GetPresence*); // slot 36 0xfccbb0+0x110 0x9f60cc _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_18Client_GetPresenceE
    virtual __ret MessageResult(Friends_SendInvite*); // slot 37 0xfccbb0+0x118 0x9f60d8 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_18Friends_SendInviteE
    virtual __ret MessageResult(Friends_AcceptInvite*); // slot 38 0xfccbb0+0x120 0x9f60e4 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_20Friends_AcceptInviteE
    virtual __ret MessageResult(Friends_RejectInvite*); // slot 39 0xfccbb0+0x128 0x9f60f0 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_20Friends_RejectInviteE
    virtual __ret MessageResult(Friends_GetInvites*); // slot 40 0xfccbb0+0x130 0x9f60fc _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_18Friends_GetInvitesE
    virtual __ret MessageResult(Friends_GetFriends*); // slot 41 0xfccbb0+0x138 0x9f6108 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_18Friends_GetFriendsE
    virtual __ret MessageResult(Friends_Remove*); // slot 42 0xfccbb0+0x140 0x9f6114 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_14Friends_RemoveE
    virtual __ret MessageResult(BookmarkedUsers_Add*); // slot 43 0xfccbb0+0x148 0x9f6120 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_19BookmarkedUsers_AddE
    virtual __ret MessageResult(BookmarkedUsers_Remove*); // slot 44 0xfccbb0+0x150 0x9f612c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_22BookmarkedUsers_RemoveE
    virtual __ret MessageResult(BookmarkedUsers_Get*); // slot 45 0xfccbb0+0x158 0x9f6138 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_19BookmarkedUsers_GetE
    virtual __ret MessageResult(Emails_Send*); // slot 46 0xfccbb0+0x160 0x9f6144 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_11Emails_SendE
    virtual __ret MessageResult(Emails_Get*); // slot 47 0xfccbb0+0x168 0x9f6150 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_10Emails_GetE
    virtual __ret MessageResult(Emails_Delete*); // slot 48 0xfccbb0+0x170 0x9f615c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_13Emails_DeleteE
    virtual __ret MessageResult(Emails_SetStatus*); // slot 49 0xfccbb0+0x178 0x9f6168 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_16Emails_SetStatusE
    virtual __ret MessageResult(Ranking_SubmitMatch*); // slot 50 0xfccbb0+0x180 0x9f6174 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_19Ranking_SubmitMatchE
    virtual __ret MessageResult(Ranking_GetMatches*); // slot 51 0xfccbb0+0x188 0x9f6180 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_18Ranking_GetMatchesE
    virtual __ret MessageResult(Ranking_GetMatchBinaryData*); // slot 52 0xfccbb0+0x190 0x9f618c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_26Ranking_GetMatchBinaryDataE
    virtual __ret MessageResult(Ranking_GetTotalScore*); // slot 53 0xfccbb0+0x198 0x9f6198 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_21Ranking_GetTotalScoreE
    virtual __ret MessageResult(Ranking_WipeScoresForPlayer*); // slot 54 0xfccbb0+0x1a0 0x9f61a4 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_27Ranking_WipeScoresForPlayerE
    virtual __ret MessageResult(Ranking_WipeMatches*); // slot 55 0xfccbb0+0x1a8 0x9f61b0 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_19Ranking_WipeMatchesE
    virtual __ret MessageResult(Ranking_PruneMatches*); // slot 56 0xfccbb0+0x1b0 0x9f61bc _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_20Ranking_PruneMatchesE
    virtual __ret MessageResult(Ranking_UpdateRating*); // slot 57 0xfccbb0+0x1b8 0x9f61c8 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_20Ranking_UpdateRatingE
    virtual __ret MessageResult(Ranking_WipeRatings*); // slot 58 0xfccbb0+0x1c0 0x9f61d4 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_19Ranking_WipeRatingsE
    virtual __ret MessageResult(Ranking_GetRating*); // slot 59 0xfccbb0+0x1c8 0x9f61e0 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_17Ranking_GetRatingE
    virtual __ret MessageResult(Clans_Create*); // slot 60 0xfccbb0+0x1d0 0x9f61ec _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_12Clans_CreateE
    virtual __ret MessageResult(Clans_SetProperties*); // slot 61 0xfccbb0+0x1d8 0x9f61f8 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_19Clans_SetPropertiesE
    virtual __ret MessageResult(Clans_GetProperties*); // slot 62 0xfccbb0+0x1e0 0x9f6204 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_19Clans_GetPropertiesE
    virtual __ret MessageResult(Clans_SetMyMemberProperties*); // slot 63 0xfccbb0+0x1e8 0x9f6210 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_27Clans_SetMyMemberPropertiesE
    virtual __ret MessageResult(Clans_GrantLeader*); // slot 64 0xfccbb0+0x1f0 0x9f621c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_17Clans_GrantLeaderE
    virtual __ret MessageResult(Clans_SetSubleaderStatus*); // slot 65 0xfccbb0+0x1f8 0x9f6228 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_24Clans_SetSubleaderStatusE
    virtual __ret MessageResult(Clans_SetMemberRank*); // slot 66 0xfccbb0+0x200 0x9f6234 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_19Clans_SetMemberRankE
    virtual __ret MessageResult(Clans_GetMemberProperties*); // slot 67 0xfccbb0+0x208 0x9f6240 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_25Clans_GetMemberPropertiesE
    virtual __ret MessageResult(Clans_ChangeHandle*); // slot 68 0xfccbb0+0x210 0x9f624c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_18Clans_ChangeHandleE
    virtual __ret MessageResult(Clans_Leave*); // slot 69 0xfccbb0+0x218 0x9f6258 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_11Clans_LeaveE
    virtual __ret MessageResult(Clans_Get*); // slot 70 0xfccbb0+0x220 0x9f6264 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_9Clans_GetE
    virtual __ret MessageResult(Clans_SendJoinInvitation*); // slot 71 0xfccbb0+0x228 0x9f6270 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_24Clans_SendJoinInvitationE
    virtual __ret MessageResult(Clans_WithdrawJoinInvitation*); // slot 72 0xfccbb0+0x230 0x9f627c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_28Clans_WithdrawJoinInvitationE
    virtual __ret MessageResult(Clans_AcceptJoinInvitation*); // slot 73 0xfccbb0+0x238 0x9f6288 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_26Clans_AcceptJoinInvitationE
    virtual __ret MessageResult(Clans_RejectJoinInvitation*); // slot 74 0xfccbb0+0x240 0x9f6294 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_26Clans_RejectJoinInvitationE
    virtual __ret MessageResult(Clans_DownloadInvitationList*); // slot 75 0xfccbb0+0x248 0x9f62a0 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_28Clans_DownloadInvitationListE
    virtual __ret MessageResult(Clans_SendJoinRequest*); // slot 76 0xfccbb0+0x250 0x9f62ac _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_21Clans_SendJoinRequestE
    virtual __ret MessageResult(Clans_WithdrawJoinRequest*); // slot 77 0xfccbb0+0x258 0x9f62b8 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_25Clans_WithdrawJoinRequestE
    virtual __ret MessageResult(Clans_AcceptJoinRequest*); // slot 78 0xfccbb0+0x260 0x9f62c4 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_23Clans_AcceptJoinRequestE
    virtual __ret MessageResult(Clans_RejectJoinRequest*); // slot 79 0xfccbb0+0x268 0x9f62d0 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_23Clans_RejectJoinRequestE
    virtual __ret MessageResult(Clans_DownloadRequestList*); // slot 80 0xfccbb0+0x270 0x9f62dc _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_25Clans_DownloadRequestListE
    virtual __ret MessageResult(Clans_KickAndBlacklistUser*); // slot 81 0xfccbb0+0x278 0x9f62e8 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_26Clans_KickAndBlacklistUserE
    virtual __ret MessageResult(Clans_UnblacklistUser*); // slot 82 0xfccbb0+0x280 0x9f62f4 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_21Clans_UnblacklistUserE
    virtual __ret MessageResult(Clans_GetBlacklist*); // slot 83 0xfccbb0+0x288 0x9f6300 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_18Clans_GetBlacklistE
    virtual __ret MessageResult(Clans_GetMembers*); // slot 84 0xfccbb0+0x290 0x9f630c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_16Clans_GetMembersE
    virtual __ret MessageResult(Clans_GetList*); // slot 85 0xfccbb0+0x298 0x9f6318 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_13Clans_GetListE
    virtual __ret MessageResult(Clans_CreateBoard*); // slot 86 0xfccbb0+0x2a0 0x9f6324 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_17Clans_CreateBoardE
    virtual __ret MessageResult(Clans_DestroyBoard*); // slot 87 0xfccbb0+0x2a8 0x9f6330 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_18Clans_DestroyBoardE
    virtual __ret MessageResult(Clans_CreateNewTopic*); // slot 88 0xfccbb0+0x2b0 0x9f633c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_20Clans_CreateNewTopicE
    virtual __ret MessageResult(Clans_ReplyToTopic*); // slot 89 0xfccbb0+0x2b8 0x9f6348 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_18Clans_ReplyToTopicE
    virtual __ret MessageResult(Clans_RemovePost*); // slot 90 0xfccbb0+0x2c0 0x9f6354 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_16Clans_RemovePostE
    virtual __ret MessageResult(Clans_GetBoards*); // slot 91 0xfccbb0+0x2c8 0x9f6360 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_15Clans_GetBoardsE
    virtual __ret MessageResult(Clans_GetTopics*); // slot 92 0xfccbb0+0x2d0 0x9f636c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_15Clans_GetTopicsE
    virtual __ret MessageResult(Clans_GetPosts*); // slot 93 0xfccbb0+0x2d8 0x9f6378 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_14Clans_GetPostsE
    virtual __ret MessageResult(Console_GameBootCheck*); // slot 94 0xfccbb0+0x2e0 0x9f6384 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_21Console_GameBootCheckE
    virtual __ret MessageResult(Console_GetGameBootInviteDetails*); // slot 95 0xfccbb0+0x2e8 0x9f6390 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_32Console_GetGameBootInviteDetailsE
    virtual __ret MessageResult(Console_GetServerStatus*); // slot 96 0xfccbb0+0x2f0 0x9f639c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_23Console_GetServerStatusE
    virtual __ret MessageResult(Console_GetWorldListFromServer*); // slot 97 0xfccbb0+0x2f8 0x9f63a8 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_30Console_GetWorldListFromServerE
    virtual __ret MessageResult(Console_GetLobbyListFromWorld*); // slot 98 0xfccbb0+0x300 0x9f63b4 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_29Console_GetLobbyListFromWorldE
    virtual __ret MessageResult(Console_JoinLobby*); // slot 99 0xfccbb0+0x308 0x9f63c0 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_17Console_JoinLobbyE
    virtual __ret MessageResult(Console_LeaveLobby*); // slot 100 0xfccbb0+0x310 0x9f63cc _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_18Console_LeaveLobbyE
    virtual __ret MessageResult(Console_SendLobbyChatMessage*); // slot 101 0xfccbb0+0x318 0x9f63d8 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_28Console_SendLobbyChatMessageE
    virtual __ret MessageResult(Console_SearchRooms*); // slot 102 0xfccbb0+0x320 0x9f63e4 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_19Console_SearchRoomsE
    virtual __ret MessageResult(Console_GetRoomDetails*); // slot 103 0xfccbb0+0x328 0x9f63f0 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_22Console_GetRoomDetailsE
    virtual __ret MessageResult(Console_GetLobbyMemberData*); // slot 104 0xfccbb0+0x330 0x9f63fc _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_26Console_GetLobbyMemberDataE
    virtual __ret MessageResult(Console_CreateRoom*); // slot 105 0xfccbb0+0x338 0x9f6408 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_18Console_CreateRoomE
    virtual __ret MessageResult(Console_SignIntoRoom*); // slot 106 0xfccbb0+0x340 0x9f6414 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_20Console_SignIntoRoomE
    virtual __ret MessageResult(Console_SetRoomSearchProperties*); // slot 107 0xfccbb0+0x348 0x9f6420 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_31Console_SetRoomSearchPropertiesE
    virtual __ret MessageResult(Console_UpdateRoomParameters*); // slot 108 0xfccbb0+0x350 0x9f642c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_28Console_UpdateRoomParametersE
    virtual __ret MessageResult(Console_JoinRoom*); // slot 109 0xfccbb0+0x358 0x9f6438 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_16Console_JoinRoomE
    virtual __ret MessageResult(Console_LeaveRoom*); // slot 110 0xfccbb0+0x360 0x9f6444 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_17Console_LeaveRoomE
    virtual __ret MessageResult(Console_SendLobbyInvitationToRoom*); // slot 111 0xfccbb0+0x368 0x9f6450 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_33Console_SendLobbyInvitationToRoomE
    virtual __ret MessageResult(Console_SendGUIInvitationToRoom*); // slot 112 0xfccbb0+0x370 0x9f645c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_31Console_SendGUIInvitationToRoomE
    virtual __ret MessageResult(Console_SendDataMessageToUser*); // slot 113 0xfccbb0+0x378 0x9f6468 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_29Console_SendDataMessageToUserE
    virtual __ret MessageResult(Console_SendRoomChatMessage*); // slot 114 0xfccbb0+0x380 0x9f6474 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_27Console_SendRoomChatMessageE
    virtual __ret MessageResult(Console_ShowFriendsUI*); // slot 115 0xfccbb0+0x388 0x9f6480 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_21Console_ShowFriendsUIE
    virtual __ret MessageResult(Console_EndGame*); // slot 116 0xfccbb0+0x390 0x9f648c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_15Console_EndGameE
    virtual __ret MessageResult(Console_StartGame*); // slot 117 0xfccbb0+0x398 0x9f6498 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_17Console_StartGameE
    virtual __ret MessageResult(Console_ShowPartyUI*); // slot 118 0xfccbb0+0x3a0 0x9f64a4 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_19Console_ShowPartyUIE
    virtual __ret MessageResult(Console_ShowMessagesUI*); // slot 119 0xfccbb0+0x3a8 0x9f64b0 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_22Console_ShowMessagesUIE
    virtual __ret MessageResult(Console_ShowGUIInvitationsToRooms*); // slot 120 0xfccbb0+0x3b0 0x9f64bc _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_33Console_ShowGUIInvitationsToRoomsE
    virtual __ret MessageResult(Console_EnableDisableRoomVoiceChat*); // slot 121 0xfccbb0+0x3b8 0x9f64c8 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_34Console_EnableDisableRoomVoiceChatE
    virtual __ret MessageResult(Notification_Client_RemoteLogin*); // slot 122 0xfccbb0+0x3c0 0x9f64d4 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_31Notification_Client_RemoteLoginE
    virtual __ret MessageResult(Notification_Client_IgnoreStatus*); // slot 123 0xfccbb0+0x3c8 0x9f64e0 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_32Notification_Client_IgnoreStatusE
    virtual __ret MessageResult(Notification_Friends_StatusChange*); // slot 124 0xfccbb0+0x3d0 0x9f64ec _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_33Notification_Friends_StatusChangeE
    virtual __ret MessageResult(Notification_Friends_PresenceUpdate*); // slot 125 0xfccbb0+0x3d8 0x9f64f8 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_35Notification_Friends_PresenceUpdateE
    virtual __ret MessageResult(Notification_User_ChangedHandle*); // slot 126 0xfccbb0+0x3e0 0x9f6504 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_31Notification_User_ChangedHandleE
    virtual __ret MessageResult(Notification_Friends_CreatedClan*); // slot 127 0xfccbb0+0x3e8 0x9f6510 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_32Notification_Friends_CreatedClanE
    virtual __ret MessageResult(Notification_Emails_Received*); // slot 128 0xfccbb0+0x3f0 0x9f651c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_28Notification_Emails_ReceivedE
    virtual __ret MessageResult(Notification_Clans_GrantLeader*); // slot 129 0xfccbb0+0x3f8 0x9f6528 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_30Notification_Clans_GrantLeaderE
    virtual __ret MessageResult(Notification_Clans_SetSubleaderStatus*); // slot 130 0xfccbb0+0x400 0x9f6534 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_37Notification_Clans_SetSubleaderStatusE
    virtual __ret MessageResult(Notification_Clans_SetMemberRank*); // slot 131 0xfccbb0+0x408 0x9f6540 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_32Notification_Clans_SetMemberRankE
    virtual __ret MessageResult(Notification_Clans_ChangeHandle*); // slot 132 0xfccbb0+0x410 0x9f654c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_31Notification_Clans_ChangeHandleE
    virtual __ret MessageResult(Notification_Clans_Leave*); // slot 133 0xfccbb0+0x418 0x9f6558 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_24Notification_Clans_LeaveE
    virtual __ret MessageResult(Notification_Clans_PendingJoinStatus*); // slot 134 0xfccbb0+0x420 0x9f6564 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_36Notification_Clans_PendingJoinStatusE
    virtual __ret MessageResult(Notification_Clans_NewClanMember*); // slot 135 0xfccbb0+0x428 0x9f6570 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_32Notification_Clans_NewClanMemberE
    virtual __ret MessageResult(Notification_Clans_KickAndBlacklistUser*); // slot 136 0xfccbb0+0x430 0x9f657c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_39Notification_Clans_KickAndBlacklistUserE
    virtual __ret MessageResult(Notification_Clans_UnblacklistUser*); // slot 137 0xfccbb0+0x438 0x9f6588 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_34Notification_Clans_UnblacklistUserE
    virtual __ret MessageResult(Notification_Clans_Destroyed*); // slot 138 0xfccbb0+0x440 0x9f6594 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_28Notification_Clans_DestroyedE
    virtual __ret MessageResult(Notification_Console_CableDisconnected*); // slot 139 0xfccbb0+0x448 0x9f65a0 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_38Notification_Console_CableDisconnectedE
    virtual __ret MessageResult(Notification_Console_ContextError*); // slot 140 0xfccbb0+0x450 0x9f65ac _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_33Notification_Console_ContextErrorE
    virtual __ret MessageResult(Notification_Console_MemberJoinedLobby*); // slot 141 0xfccbb0+0x458 0x9f65b8 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_38Notification_Console_MemberJoinedLobbyE
    virtual __ret MessageResult(Notification_Console_MemberLeftLobby*); // slot 142 0xfccbb0+0x460 0x9f65c4 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_36Notification_Console_MemberLeftLobbyE
    virtual __ret MessageResult(Notification_Console_LobbyDestroyed*); // slot 143 0xfccbb0+0x468 0x9f65d0 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_35Notification_Console_LobbyDestroyedE
    virtual __ret MessageResult(Notification_Console_LobbyMemberDataUpdated*); // slot 144 0xfccbb0+0x470 0x9f65dc _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_43Notification_Console_LobbyMemberDataUpdatedE
    virtual __ret MessageResult(Notification_Console_LobbyGotChatMessage*); // slot 145 0xfccbb0+0x478 0x9f65e8 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_40Notification_Console_LobbyGotChatMessageE
    virtual __ret MessageResult(Notification_Console_LobbyGotRoomInvitation*); // slot 146 0xfccbb0+0x480 0x9f65f4 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_43Notification_Console_LobbyGotRoomInvitationE
    virtual __ret MessageResult(Notification_Console_MemberJoinedRoom*); // slot 147 0xfccbb0+0x488 0x9f6600 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_37Notification_Console_MemberJoinedRoomE
    virtual __ret MessageResult(Notification_Console_MemberLeftRoom*); // slot 148 0xfccbb0+0x490 0x9f660c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_35Notification_Console_MemberLeftRoomE
    virtual __ret MessageResult(Notification_Console_KickedOutOfRoom*); // slot 149 0xfccbb0+0x498 0x9f6618 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_36Notification_Console_KickedOutOfRoomE
    virtual __ret MessageResult(Notification_Console_RoomWasDestroyed*); // slot 150 0xfccbb0+0x4a0 0x9f6624 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_37Notification_Console_RoomWasDestroyedE
    virtual __ret MessageResult(Notification_Console_UpdateRoomParameters*); // slot 151 0xfccbb0+0x4a8 0x9f6630 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_41Notification_Console_UpdateRoomParametersE
    virtual __ret MessageResult(Notification_Console_RoomOwnerChanged*); // slot 152 0xfccbb0+0x4b0 0x9f663c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_37Notification_Console_RoomOwnerChangedE
    virtual __ret MessageResult(Notification_Console_RoomChatMessage*); // slot 153 0xfccbb0+0x4b8 0x9f6648 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_36Notification_Console_RoomChatMessageE
    virtual __ret MessageResult(Notification_Console_RoomMessage*); // slot 154 0xfccbb0+0x4c0 0x9f6654 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_32Notification_Console_RoomMessageE
    virtual __ret MessageResult(Notification_Console_ChatEvent*); // slot 155 0xfccbb0+0x4c8 0x9f6660 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_30Notification_Console_ChatEventE
    virtual __ret MessageResult(Notification_Console_MuteListChanged*); // slot 156 0xfccbb0+0x4d0 0x9f666c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_36Notification_Console_MuteListChangedE
    virtual __ret MessageResult(Notification_Console_Local_Users_Changed*); // slot 157 0xfccbb0+0x4d8 0x9f6678 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_40Notification_Console_Local_Users_ChangedE
    virtual __ret MessageResult(Notification_ReceivedDataMessageFromUser*); // slot 158 0xfccbb0+0x4e0 0x9f6684 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_40Notification_ReceivedDataMessageFromUserE
    virtual __ret MessageResult(Notification_Console_MemberJoinedParty*); // slot 159 0xfccbb0+0x4e8 0x9f6690 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_38Notification_Console_MemberJoinedPartyE
    virtual __ret MessageResult(Notification_Console_MemberLeftParty*); // slot 160 0xfccbb0+0x4f0 0x9f669c _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_36Notification_Console_MemberLeftPartyE
    virtual __ret MessageResult(Notification_Console_Game_Started*); // slot 161 0xfccbb0+0x4f8 0x9f66a8 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_33Notification_Console_Game_StartedE
    virtual __ret MessageResult(Notification_Console_Game_Ending*); // slot 162 0xfccbb0+0x500 0x9f66b4 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_32Notification_Console_Game_EndingE
    virtual __ret MessageResult(Notification_Console_Game_Ended*); // slot 163 0xfccbb0+0x508 0x9f66c0 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_31Notification_Console_Game_EndedE
    virtual __ret MessageResult(Notification_Console_Got_Room_Invite*); // slot 164 0xfccbb0+0x510 0x9f66cc _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_36Notification_Console_Got_Room_InviteE
    virtual __ret MessageResult(Notification_Console_Accepted_Room_Invite*); // slot 165 0xfccbb0+0x518 0x9f66d8 _ZN6RakNet15Lobby2Callbacks13MessageResultEPNS_41Notification_Console_Accepted_Room_InviteE
    virtual __ret ExecuteDefaultResult(Lobby2Message*); // slot 166 0xfcd0d0 -> 0xa07164 (2.3.1)
    // 2.3.1: native extent unverified; {vptr} 8B placeholder only
};

struct cGameBase;
// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct EntityLuaProxy {
    cEntity* pEntity; // C2 0x0087a08c: stp x1,x8,[x0] (param1=cEntity*); dtor 0x0087a0a8: str xzr,[x0]; retypeJ-B
    cSimulation* pSimulation; // C2 0x0087a080: ldr x8,[x1,#0xa0] (=cEntity.pSimulation, phaseC) stored via stp @0x0087a08c; retypeJ-D
    uint32_t dwGuid; // C2 0x0087a084/0x0087a090: ldr w9,[x1,#0x8] (entity guid); stp w9,w10,[x0,#0x10]; C1 sets -1 via movi d0,#0xffffffff @0x0087a098
    uint32_t nVersionSnapshot; // C2 0x0087a088/0x0087a090: ldr w10,[x8,#0x70] (sim game-step counter, phaseC dwGameStep); C1 -1
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto HasAllTags(lua_State*); // _ZN14EntityLuaProxy10HasAllTagsEP9lua_State @0x87b7d0
    auto MoveToBack(lua_State*); // _ZN14EntityLuaProxy10MoveToBackEP9lua_State @0x87a0b0
    auto SetInLimbo(lua_State*); // _ZN14EntityLuaProxy10SetInLimboEP9lua_State @0x87a574
    auto GetPlatform(lua_State*); // _ZN14EntityLuaProxy11GetPlatformEP9lua_State @0x87a93c
    auto MoveToFront(lua_State*); // _ZN14EntityLuaProxy11MoveToFrontEP9lua_State @0x87a150
    auto SetCanSleep(lua_State*); // _ZN14EntityLuaProxy11SetCanSleepEP9lua_State @0x87a424
    auto SetPlatform(lua_State*); // _ZN14EntityLuaProxy11SetPlatformEP9lua_State @0x87a830
    auto SetPristine(lua_State*); // _ZN14EntityLuaProxy11SetPristineEP9lua_State @0x87ba10
    auto SetSelected(lua_State*); // _ZN14EntityLuaProxy11SetSelectedEP9lua_State @0x87a324
    auto CheckPointer(); // _ZN14EntityLuaProxy12CheckPointerEv @0x87a108
    auto FrustumCheck(lua_State*); // _ZN14EntityLuaProxy12FrustumCheckEP9lua_State @0x87a5e8
    auto SetClickable(lua_State*); // _ZN14EntityLuaProxy12SetClickableEP9lua_State @0x87b51c
    auto GetPrefabName(lua_State*); // _ZN14EntityLuaProxy13GetPrefabNameEP9lua_State @0x87b1a0
    auto SetPrefabName(lua_State*); // _ZN14EntityLuaProxy13SetPrefabNameEP9lua_State @0x87b124
    auto GetDebugString(lua_State*); // _ZN14EntityLuaProxy14GetDebugStringEP9lua_State @0x87b220
    auto GetHistoryData(lua_State*); // _ZN14EntityLuaProxy14GetHistoryDataEP9lua_State @0x87bc94
    auto GetAnimStateData(lua_State*); // _ZN14EntityLuaProxy16GetAnimStateDataEP9lua_State @0x87bcdc
    auto LocalToWorldSpace(lua_State*); // _ZN14EntityLuaProxy17LocalToWorldSpaceEP9lua_State @0x87ac8c
    auto WorldToLocalSpace(lua_State*); // _ZN14EntityLuaProxy17WorldToLocalSpaceEP9lua_State @0x87afcc
    auto CanPredictMovement(lua_State*); // _ZN14EntityLuaProxy18CanPredictMovementEP9lua_State @0x87bae8
    auto FrustumCheckWithAABB(lua_State*); // _ZN14EntityLuaProxy20FrustumCheckWithAABBEP9lua_State @0x87a6e0
    auto FlushLocalDirtyNetVars(lua_State*); // _ZN14EntityLuaProxy22FlushLocalDirtyNetVarsEP9lua_State @0x87b9a8
    auto SetIsPredictingMovement(lua_State*); // _ZN14EntityLuaProxy23SetIsPredictingMovementEP9lua_State @0x87bb74
    auto EnableMovementPrediction(lua_State*); // _ZN14EntityLuaProxy24EnableMovementPredictionEP9lua_State @0x87ba70
    auto FlattenMovementPrediction(lua_State*); // _ZN14EntityLuaProxy25FlattenMovementPredictionEP9lua_State @0x87bbec
    auto LocalToWorldSpaceIncParent(lua_State*); // _ZN14EntityLuaProxy26LocalToWorldSpaceIncParentEP9lua_State @0x87ade4
    auto CallPrefabConstructionComplete(lua_State*); // _ZN14EntityLuaProxy30CallPrefabConstructionCompleteEP9lua_State @0x87bc78
    auto Hide(lua_State*); // _ZN14EntityLuaProxy4HideEP9lua_State @0x87a4a8
    auto Show(lua_State*); // _ZN14EntityLuaProxy4ShowEP9lua_State @0x87a3c8
    auto AddTag(lua_State*); // _ZN14EntityLuaProxy6AddTagEP9lua_State @0x87a1a8
    auto HasTag(lua_State*); // _ZN14EntityLuaProxy6HasTagEP9lua_State @0x87b558
    auto Retire(lua_State*); // _ZN14EntityLuaProxy6RetireEP9lua_State @0x87a360
    auto GetGUID(lua_State*); // _ZN14EntityLuaProxy7GetGUIDEP9lua_State @0x87ac14
    auto GetName(lua_State*); // _ZN14EntityLuaProxy7GetNameEP9lua_State @0x87b49c
    auto IsAwake(lua_State*); // _ZN14EntityLuaProxy7IsAwakeEP9lua_State @0x87b92c
    auto IsValid(lua_State*); // _ZN14EntityLuaProxy7IsValidEP9lua_State @0x87b308
    auto SetAABB(lua_State*); // _ZN14EntityLuaProxy7SetAABBEP9lua_State @0x87b404
    auto SetName(lua_State*); // _ZN14EntityLuaProxy7SetNameEP9lua_State @0x87b384
    auto Register(lua_State*); // _ZN14EntityLuaProxy8RegisterEP9lua_State @0x87bd94
    auto GetParent(lua_State*); // _ZN14EntityLuaProxy9GetParentEP9lua_State @0x87a9fc
    auto HasAnyTag(lua_State*); // _ZN14EntityLuaProxy9HasAnyTagEP9lua_State @0x87b668
    auto IsVisible(lua_State*); // _ZN14EntityLuaProxy9IsVisibleEP9lua_State @0x87a504
    auto RemoveTag(lua_State*); // _ZN14EntityLuaProxy9RemoveTagEP9lua_State @0x87a268
    auto SetParent(lua_State*); // _ZN14EntityLuaProxy9SetParentEP9lua_State @0x87aabc
};

struct cGameEvent { // polymorphic (vtable GC'd; VTT/typeinfo evidence Phase H); explicit pVtable dropped — implicit vptr
    uint32_t nType; // DispatchEvent 0x0075a4f0: iVar1 = *(int*)(param_2+8) — Phase A 'pure vptr' hypothesis REJECTED; type read at +8
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cGameEvent(); // vtable located but slots resolve to unrepresented bases; dtor forces implicit vptr
};

// ---------------------------------------------------------------------------
// UI / Widgets / Screens
// ---------------------------------------------------------------------------
struct cInputKeyEvent : public cGameEvent { // own field nKey@0xc inside base cGameEvent region (tail-pad reuse; compiler relocates)
    uint32_t nKey; // local_94 = in_x1[2] key id (case 4/5/6)
    bool fPressed; // uStack_90 byte = 1 on press (case 4/6), 0 on release (case 5)
    uint8_t UNKNOWN_0x11[7]; // pad to 0x18
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cInputKeyEvent(); // dtor D2 0x78e28c / D0 next slot
};

struct cInputMouseButtonEvent : public cGameEvent { // own field nButton@0xc inside base cGameEvent region (tail-pad reuse; compiler relocates)
    uint32_t nButton; // local_94 = in_x1[2] button id
    bool fPressed; // uStack_90 byte 1/0 (case 7/8)
    uint8_t pad_0x11[3]; // merge gap-fill
    float flX; // fStack_8c = iVar11 (in_x1[5])
    float flY; // local_88 low = fVar15 = screenH - in_x1[6]
    uint8_t UNKNOWN_0x1c[4]; // pad to 0x20
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cInputMouseButtonEvent(); // dtor D2 0x784fec / D0 next slot
};

struct cInputMouseMoveEvent : public cGameEvent { // own field flX@0xc inside base cGameEvent region (tail-pad reuse; compiler relocates)
    float flX; // local_94 = low 32 of *(uint64*)(this+0x120) (stored as float pair in handler, case 0xc stores flX to 0x120)
    float flY; // uStack_90 = high 32 of *(uint64*)(this+0x120)
    uint8_t UNKNOWN_0x14[4]; // pad to 0x18
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cInputMouseMoveEvent(); // dtor D2 0x784fe8 / D0 next slot
};

struct cInputGestureEvent : public cGameEvent { // own field flField_0xc@0xc inside base cGameEvent region (tail-pad reuse; compiler relocates)
    float flField_0xc; // local_94 = in_x1[2] (pinch/dist param, cf. Input::TouchDevice::OnGesture 0x00908aa0 param_1 accumulated at dev+0x9dc)
    float flField_0x10; // uStack_90 = in_x1[4] (dTheta/angle param, cf. OnGesture param_2 at dev+0x9e0)
    uint8_t UNKNOWN_0x14[4]; // pad to 0x18
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cInputGestureEvent(); // dtor D2 0x75eb04 / D0 next slot
};

struct cTogglePauseEvent : public cGameEvent { // own field fPaused@0xc inside base cGameEvent region (tail-pad reuse; compiler relocates)
    bool fPaused; // local_2c = param_1
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cTogglePauseEvent(); // dtor D2 0x75eb0c / D0 next slot
};

struct cFocusGainedEvent : public SystemEvent {
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cFocusGainedEvent(); // dtor D2 0x75e118 / D0 next slot
};

struct cFocusLostEvent : public SystemEvent {
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cFocusLostEvent(); // dtor D2 0x75e114 / D0 next slot
};

// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct WindowMoveEvent { // MISSING_ON_ANDROID: never instantiated in this build; flat C form kept
    void* pVptr;
    int32_t nType;
    int32_t nX;
    int32_t nY;
};

struct ResizeEvent : public SystemEvent { // own field nWidth@0xc inside base SystemEvent region (tail-pad reuse; compiler relocates)
    uint32_t nWidth; // iStack_54 = param_2
    uint32_t nHeight; // local_50 = param_3
    uint8_t UNKNOWN_0x14[4]; // pad to 0x18
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~ResizeEvent(); // dtor D2 0x9d8b8c / D0 next slot
};

struct Control {
    uint32_t dwId; // table entries *puVar5 = 0x100000038 => low dword id=0x38 (per-entry across ctor, e.g. 0x5d,0x66)
    uint32_t dwType; // high dword of same qword (1=button,2=axis,5=mixed)
    uint32_t dwInput; // puVar5[1] low dword (e.g. 0x24, 0x37)
    uint32_t dwInput2; // puVar5[1] high dword (e.g. 1, 2, 0x100000000 packs)
    bool bEnabled; // *(undefined1*)(entry+0x10) = 0 for every pushed entry
    uint8_t pad_0x11[3]; // merge gap-fill
    uint32_t dwField_0x14; // *(uint32*)(entry+0x14) = 0 for every pushed entry; semantics UNKNOWN
};

// ---------------------------------------------------------------------------
// Net / RakNet
// ---------------------------------------------------------------------------
struct CurlRequestManager : public RequestManager {
    Thread* pClientThread; // ctor: new(0x160) ClientThread, str this_00,[x0+8]... pClientThread=this_00; Thread::Start(this_00); HttpClient2 ctor: puVar1[1]=this_00; retypeJ-B: hint: ctor new(0x160) ClientThread, str this_00,[x0+8], Thread::Start(this_00); hpp_dynsig CurlRequestManager:
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~CurlRequestManager(); // dtor D2 0x9a6ea8 / D0 next slot
    virtual __ret AddRequest(HttpRequest2 const&); // _ZN18CurlRequestManager10AddRequestERK12HttpRequest2 @0x9a6f68
    virtual __ret ExecuteURLCallbacks(unsigned short, float); // _ZN18CurlRequestManager19ExecuteURLCallbacksEtf @0x9a709c
    virtual __ret CancelRequest(unsigned int); // _ZN18CurlRequestManager13CancelRequestEj @0x9a70ac
    virtual __ret Reset(); // _ZN18CurlRequestManager5ResetEv @0x9a70bc
    virtual __ret SendCallHistoryReport(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, unsigned int); // _ZN18CurlRequestManager21SendCallHistoryReportENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEj @0x9a930c
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ProcessSendQueue(); // _ZN18CurlRequestManager12ClientThread16ProcessSendQueueEv @0x9a75e0
    auto ProcessCancelQueue(); // _ZN18CurlRequestManager12ClientThread18ProcessCancelQueueEv @0x9a7848
    auto ClearFinishedRequests(); // _ZN18CurlRequestManager12ClientThread21ClearFinishedRequestsEv @0x9a7950
    auto Main(); // _ZN18CurlRequestManager12ClientThread4MainEv @0x9a7bc8
    auto Finish(); // _ZN18CurlRequestManager12ClientThread6FinishEv @0x9a88b4
    auto Cleanup(); // _ZN18CurlRequestManager12ClientThread7CleanupEv @0x9a8114
    auto OnStart(); // _ZN18CurlRequestManager12ClientThread7OnStartEv @0x9a8314
    auto RealMain(); // _ZN18CurlRequestManager12ClientThread8RealMainEv @0x9a7c90
};

struct GetURL {
    HttpClient2* pHttpClient2; // ctor: str xzr,[x0] then str x20,[x19] — new(0x10) HttpClient2 stored at offset 0; dtor 0x009a6c38: ldr x20,[x0], HttpClient2 dtor + delete, str xzr,[x19]; retypeJ-D
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto MakeRequest(HttpRequest2 const&); // _ZN6GetURL11MakeRequestERK12HttpRequest2 @0x9a6c70
    auto CancelRequest(unsigned int); // _ZN6GetURL13CancelRequestEj @0x9a6d3c
    auto ExecuteURLCallbacks(float); // _ZN6GetURL19ExecuteURLCallbacksEf @0x9a6ca0
    auto SendCallHistoryReport(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, unsigned int); // _ZN6GetURL21SendCallHistoryReportENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEj @0x9a6ca8
};

struct DatagramHeaderFormat {
    uint8_t pN24_0x00[3];
    uint32_t dwN32_0x04;
    uint8_t bFullHeader;
    uint8_t bB_0x09;
    uint8_t bB_0x0A;
    uint8_t bB_0x0B;
    uint8_t bB_0x0C;
    uint8_t bB_0x0D;
    uint8_t bB_0x0E;
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Deserialize(BitStream*); // _ZN20DatagramHeaderFormat11DeserializeEPN6RakNet9BitStreamE @0xa457fc
    auto Serialize(BitStream*); // _ZN20DatagramHeaderFormat9SerializeEPN6RakNet9BitStreamE @0xa49aac
};

// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct Socket {
    int32_t nM_fd;
    int32_t nM_lastError;
    int32_t nField_0x08;
    int32_t nField_0x0C;
    uint8_t pUNKNOWN_0x10[8];
    uint8_t bBlocking;
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct NodeAddress {
    uint32_t* pM_path_begin; // ctor 0x00a7... no — NodeAddress ctor 0x0085c6xx: this->pM_path_begin = 0; push path stores *end = cHashedString.dwHash (4B element), end += 4 -> std::vector<uint32_t>; retypeJ-B: NodeAddress path push stores *end = cHashedString.dwHash (4B element) and end = begin + n*4; growth 0x0085c924
    uint32_t* pM_path_end; // ctor zero + iterator arithmetic (end = begin + n*4); retypeJ-B: growth path 0x0085c924: this->cap = newbuf + capacity*4 (4B elements)
    uint32_t* pM_path_cap; // growth path: this->cap = newbuf + capacity*4 (0x0085c924); retypeJ-B: iterator arithmetic end = begin + n*4 (4B elements, cHashedString.dwHash stores); growth path 0x0085c924
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
struct Timer {
    uint64_t qwStartSec; // ctor: clock_gettime(4, (timespec*)this) — bionic writes timespec.tv_sec @0, tv_nsec @8 (16B total); clockid 4 = CLOCK_MONOTONIC_RAW
    uint64_t qwStartNSec; // same timespec write
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Initialize(); // _ZN5Timer10InitializeEv @0xa79858
    auto GetCurrentTick(); // _ZN5Timer14GetCurrentTickEv @0xa79a18
    auto Reset(); // _ZN5Timer5ResetEv @0xa798c4
};

struct Semaphore {
    uint8_t m_sem[16]; // bionic sem_t embedded by value: JobThread ctor 0x0071515c constructs Semaphore at this+0x168 (0x00715240) and this+0x178 (0x00715248) — 16B stride between two consecutive members; next scalar fields at 0x189/0x18a confirm sem2 spans 0x178..0x187
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto P(); // _ZN9Semaphore1PEv @0xa75d74
    auto V(); // _ZN9Semaphore1VEv @0xa75d70
};

struct ProcessId {
    uint32_t nPID; // C2 0x00a77d10-0x00a77d60: str wzr,[x0]; stream-parse path str wzr,[x21] @0x00a77e08 on failure
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto GetCurrentProcessId(); // _ZN9ProcessId19GetCurrentProcessIdEv @0xa780c4
};

// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct FrameProfiler {
    void* pVtable;
    uint32_t dwThreadID;
    Timer m_Timer;
    uint8_t bRecording;
    uint32_t dwProfileCount;
    int32_t nFileIndex;
    float flSpinTime;
    uint32_t dwSpinCount;
};

struct cReader { // polymorphic (vtable _ZTV7cReader @0xece598); explicit pVtable dropped — implicit vptr
    int32_t nReadHead;
    uint32_t dwBufferLength;
    uint8_t* pBuffer; // retypeJ-revoke: J2-verify AnimationFile::LoadFile local_d0.pBuffer = raw zipped data; retypeM-B
    uint8_t bOwnsBuffer;
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cReader(); // dtor D2 0x8f4f90 / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ReadString(); // _ZN7cReader10ReadStringEv @0xa9b5d0
    auto Read(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&); // _ZN7cReader4ReadERNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0xa9b524
    auto ReadUInt(); // _ZN7cReader8ReadUIntEv @0x8f4f10
    auto SkipBytes(unsigned int); // _ZN7cReader9SkipBytesEj @0xa9b734
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cWriter { // polymorphic (vtable _ZTV7cWriter @0xedb9c8); explicit pVtable dropped — implicit vptr
    void* pM_buffer_begin; // 0x00aa2348 stp ...,xzr,[x0] → begin@+8
    void* pM_buffer_end; // 0x00aa2340 stp xzr,xzr,[x0,#0x10]
    void* pM_buffer_cap; // 0x00aa2340 stp pair @0x10 covers end/cap
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cWriter(); // dtor D2 0xaa239c / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Write(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN7cWriter5WriteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0xaa2404
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct ZipSaver {
    zip* pZipFile; // retypeK-C
};

struct CacheItem {
    uint32_t nCrc32; // 0x00769300 *(u32*)(node+0x28)=crc — node+0x20=key hash, CacheItem starts node+0x28
    uint32_t dwSize; // 0x00769300 *(u32*)((long)node+0x2c)=param_2
    bool bSynchronized; // 0x00769300 *(bool*)(node+0x30)=param_4
    char pName[259]; // 0x00769300 strncpy(node+0x31,name,0xff) + stack layout acStack_17f[263] after flag
    uint8_t UNKNOWN_0x10C[4]; // padding 0x13c..0x13f to 8-align pData (not materialized on stack copy)
    void* pData; // 0x00769300 node[0x27] (=+0x138) = operator_new(size); if(size!=0 && ptr) operator_delete — heap data ptr
};

struct CSHA1 {
    uint32_t pM_state[5]; // 0xa4f2ac ctor: str q0,[x0] + str d1,[x0,#0x10] (5 state words @0); Transform 0xa4f314 reads +0/+0x8/+0x10
    uint32_t pM_count[2]; // 0xa50a8c ldp w8,w9,[x0,#0x14]; 0xa50ab4 stp w10,w8,[x0,#0x14] (64-bit bit count: lo 0x14, hi 0x18)
    uint8_t pad_0x1c[4]; // 2.3.1: old nField_0x1C had no independent access evidence; 0xa4f2b8 writes pM_count[1]@0x18; 0x1c..0x1f gap retained to keep pM_buffer @0x20
    uint8_t pM_buffer[64]; // 0xa50ac0 add x23,x20,#0x20 (memcpy dst 0x20 len 0x40); Final 0xa50d7c strb [x19,#0x5f]
    uint8_t pM_digest[20]; // 0xa50ec4 stp w8,w9,[x19,#0x60]; 0xa50ed8 stp w10,w8,[x19,#0x68]; 0xa50edc str w9,[x19,#0x70]
    uint8_t UNKNOWN_0x74[12]; // 2.3.1: unverified - digest ends 0x73, workspace starts 0x80; no field access in 0x74..0x7f
    uint8_t pM_workspace[64]; // 0xa4f2b4 add x10,x0,#0x80; Transform 0xa4f358 stp q0,q1,[x9,#0x20] + 0xa4f35c stp q2,q3,[x9] (64B)
    uint32_t* pWorkspace; // 0xa4f2c4 str x10,[x0,#0xc0]; Transform 0xa4f348 ldr x9,[x0,#0xc0] (pWorkspace=this+0x80)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto HMAC(unsigned char*, int, unsigned char*, int, unsigned char*); // _ZN5CSHA14HMACEPhiS0_iS0_
    auto Final(); // _ZN5CSHA15FinalEv
    auto Reset(); // _ZN5CSHA15ResetEv @0xa4f2d4
    auto Update(unsigned char const*, unsigned int); // _ZN5CSHA16UpdateEPKhj @0xa50a78
    auto HashFile(char const*); // _ZN5CSHA18HashFileEPKc @0xa50b80
    auto Transform(unsigned int*, unsigned char const*); // _ZN5CSHA19TransformEPjPKh @0xa4f314
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct BaseTexture { // polymorphic (vtable _ZTV11BaseTexture @0xfcb8b8, typeinfo 0xfcb8f8); explicit pVtable dropped - implicit vptr
    void* pMipData; // 0x08 ctor 0x9d7cb4: 0x9d7e10 str x0,[x19,#0x8] saves new[] result; freed via 0x9d7d04 bl 0xf8a9a0 after 0x9d7cf4 ldr x0,[x0,#0x8]
    uint32_t dwFlags; // 0x10 ctor 0x9d7d60: ldr w9,[x0,#0x10] + bfm (mip count bits 13, type bits 18); Serialize 0x9d7ec0 ldr w1,[x20,#0x10]
    uint32_t nField_0x14; // 0x14 DeserializeHeader 0x9d8014 str w2,[x0,#0x14]
    Renderer* pRenderer; // 2.3.1: added @0x18 - ctor 0x9d7cc0 stp x1,xzr,[x0,#0x18] and 0x9d7d94 str x1,[x0,#0x18] both store the Renderer* ctor argument
    uint8_t strName[24]; // 2.3.1: shifted to 0x20 - libc++ SSO string; ctor 0x9d7d98/0x9d7d8c zero this+0x20/0x28/0x30; DeserializeHeader 0x9d81a8/0x9d81c0/0x9d81c4/0x9d81d0 read +0x21 or +0x30, 0x9d81d8 feeds "%s is not a valid ktex texture."
    uint8_t bSingleMip; // 2.3.1: added @0x38 - ctor 0x9d7cc8 strb wzr,[x0,#0x38]; GetDataSize 0x9d82d0 reads it (set: min(mipCount-1,2) single level, clear: sum all levels)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~BaseTexture(); // dtor D2 0x9d7cdc / D0 0x9d7d5c
    virtual __ret Destroy(); // _ZN11BaseTexture7DestroyEv @0x9d7d30
    virtual __ret DeserializeData(BinaryBufferReader*, bool) = 0; // slot 3 pure __cxa_pure_virtual @0x11c9110; HWTexture 0x9f23d0 (2.3.1)
    virtual __ret LockUpdateTexture(int, char*) = 0; // slot 4 pure __cxa_pure_virtual @0x11c9110; HWTexture 0x9f2cdc (2.3.1)
    virtual __ret InternalSerialize(StreamWriter&) const = 0; // slot 5 pure __cxa_pure_virtual @0x11c9110; HWTexture 0x9f210c (2.3.1)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto GetDataSize(); // _ZN11BaseTexture11GetDataSizeEv
    auto GetDataSizes(unsigned int&, unsigned int&); // _ZN11BaseTexture12GetDataSizesERjS0_
    auto Deserialize(BinaryBufferReader&); // _ZN11BaseTexture15sMipDescription11DeserializeER18BinaryBufferReader
    auto DeserializeHeader(BinaryBufferReader&, unsigned int); // _ZN11BaseTexture17DeserializeHeaderER18BinaryBufferReaderj
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
struct Attribute {
    uint32_t dwType; // Add 0x009d25d8: *puVar6 = param_2 (VertexAttribute::Type); mask 1<<(param_2&0x1f)
    uint32_t dwElementType; // Add: puVar6[1] = param_3 (VertexElement::Type)
    uint16_t wCount; // Add: *(short*)(puVar6+2) = param_4
    uint16_t wOffset; // Add: *(ushort*)(puVar6+10) = uVar3 (stride before add)
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct BaseVertexDescription { // polymorphic (vtable _ZTV21BaseVertexDescription @0xec9b90); explicit pVtable dropped — implicit vptr
    uint16_t wStride; // str 0
    uint8_t pad_0x0a[2];
    uint32_t dwAttributeMask; // str 0
    uint8_t vecAttributes[24]; // vector (pAttributes zeroed)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~BaseVertexDescription(); // dtor D2 0x7e2e94 / D0 next slot
    virtual __ret PostAdd(); // _ZN21BaseVertexDescription7PostAddEv @0x7e2e90
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Load(cReader&); // _ZN21BaseVertexDescription4LoadER7cReader @0x9d27f0
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
struct Region {
    uint32_t dwHash; // LoadXMLData: cHashedString::Set((cHashedString*)(begin + i*0x14), name)
    float flU1; // LoadXMLData: GetAttrFloat("u1", begin + i*0x14 + 4)
    float flV1; // LoadXMLData: GetAttrFloat("v1", begin + i*0x14 + 8)
    float flU2; // LoadXMLData: GetAttrFloat("u2", begin + i*0x14 + 0xc)
    float flV2; // LoadXMLData: GetAttrFloat("v2", begin + i*0x14 + 0x10)
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct Atlas {
    uint8_t strName[24]; // 0x00 libc++ SSO string; ctor 0x824964: 0x8249a4 strb len*2,[x22],#1, 0x8249c8 stp x20,x0,[x19,#0x8], 0x8249cc str x8,[x19]; dtor 0x824a48 ldrb [x19], 0x824a5c ldr x0,[x19,#0x10]
    uint32_t nTextureHandle; // 0x18 ctor 0x8249f4 str w8(#-1),[x19,#0x18]
    alignas(8) uint8_t vecRegions[24]; // 0x20 vector; ctor 0x8249e8 stp xzr,xzr,[x19,#0x28] + 0x8249f0 str xzr,[x19,#0x20]; dtor 0x824a38 ldr x0,[x19,#0x20] + 0x824a40 str x0,[x19,#0x28]
    uint8_t strFilename[24]; // 0x38 libc++ SSO string; ctor 0x8249f8 strh wzr,[x19,#0x38]; dtor 0x824a28 ldrb [x0,#0x38] + 0x824a30 ldr x0,[x19,#0x48]
    uint8_t bLoaded; // 0x50 ctor 0x8249fc strb wzr,[x19,#0x50]
    uint8_t pad_0x51[7]; // 2.3.1: resized from pad_0x4d[11] - tail gap 0x51..0x57; Atlas::DoLoad 0x826bc0/0x826bc8 allocates 0x58 and 0x826bd4 calls the same ctor
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto LoadXMLData(char const*, TextureManager*, bool, bool); // _ZN5Atlas11LoadXMLDataEPKcP14TextureManagerbb
    auto GetTextureHandle(Renderer*); // _ZN5Atlas16GetTextureHandleEP8Renderer
    auto ReleaseResources(TextureManager*); // _ZN5Atlas16ReleaseResourcesEP14TextureManager
};

struct TextureStage {
    uint32_t dwFilterMin;
    uint32_t dwFilterMag;
    uint32_t dwBlendOp;
    uint32_t dwCombineRGB;
    uint32_t dwWrapMode;
    uint32_t dwField_14;
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct StencilState {
    uint32_t dwCompareFunc; // 2.3.1: unit1 @0x160 / unit2 @0x180; 0x9dfb84 ldr w9,[x0,#0x180] + 0x9dfb88 str w1,[x0,#0x180]; CommitRenderState 0x9f0424 reads [x19,#0x180] as glStencilFunc func (1.1.28 @0x158/0x178)
    uint32_t dwFailOp; // 2.3.1: @0x164/0x184; 0x9dfb40 ldr w9,[x0,#0x184] + 0x9dfb44 str w1,[x0,#0x184]; 0x9f0370 ldr w8,[x19,#0x184] = glStencilOp arg1
    uint32_t dwDepthFailOp; // 2.3.1: @0x168/0x188; 0x9dfb54 ldr w8,[x0,#0x188] + 0x9dfb64 str w2,[x0,#0x188]; 0x9f0378 glStencilOp arg2
    uint32_t dwPassOp; // 2.3.1: @0x16c/0x18c; 0x9dfb60 ldr w9,[x0,#0x18c] + 0x9dfb68 str w3,[x0,#0x18c]; 0x9f0380 glStencilOp arg3
    uint32_t nRef; // 2.3.1: @0x170/0x190; 0x9dfba4 ldr w8,[x0,#0x190] + 0x9dfbb4 str w2,[x0,#0x190]; 0x9f0430 glStencilFunc reference
    uint32_t dwMask; // 2.3.1: @0x174/0x194; 0x9dfbb0 ldr w9,[x0,#0x194] + 0x9dfbb8 str w3,[x0,#0x194]; 0x9f0434 glStencilFunc mask
    uint32_t dwStencilMaskValue; // 2.3.1: @0x178/0x198; 0x9dfbd4 ldr w9,[x0,#0x198] + 0x9dfbd8 str w1,[x0,#0x198]; 0x9f03e4 selects 0x178/0x198 for glStencilMask
    bool bDirty_op; // 2.3.1: @0x17c/0x19c; 0x9dfb78 strb w8,[x0,#0x19c]; 0x9f0358 ldrb w8,[x19,#0x19c] (unit2) / 0x9f035c ldrb w9,[x19,#0x17c] (unit1)
    bool bDirty_func; // 2.3.1: @0x17d/0x19d; 0x9dfbc8 strb w8,[x0,#0x19d]; 0x9f0398 ldrb w8,[x19,#0x19d] / 0x9f03a0 ldrb w9,[x19,#0x17d]
    bool bEnable; // 2.3.1: @0x17e/0x19e; 0x9dfbf0 strb w8,[x0,#0x19e]; 0x9f03cc ldrb w9,[x19,#0x19e] / 0x9f048c ldrb w8,[x19,#0x17e]
    uint8_t bPad; // 2.3.1: candidate @0x17f/0x19f; 0x9f044c-0x9f045c copies +0x00..+0x1e only, no independent access to last byte // 2.3.1: unverified
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct HWEffect { // polymorphic (vtable _ZTV8HWEffect @0xfcc8a0, typeinfo 0xfcc8e0); explicit pVtable dropped - implicit vptr
    uint8_t vsShader[64]; // 0x08 Shader subobject; ctor 0x9e9df0 str x9,[x19,#0x8]! (subobject vptr)
    uint8_t psShader[64]; // 0x48 Shader subobject; ctor 0x9e9e14 str x8,[x21,#0x48]! (subobject vptr)
    uint8_t* pShaderData; // 0x88 ctor 0x9e9ea8 str x0,[x27] (new'd shader data, r27 = this+0x88)
    uint8_t UNKNOWN_0x90[8]; // 0x90 first part of the 24B source-file path string; ctor 0x9e9de0 add x22,x0,#0x90 + 0x9e9e58/0x9e9e5c assign (path later passed to KleiFile::Load)
    uint8_t UNKNOWN_0x98[16]; // 0x98 remaining 16B of the path string; dtor 0x9ea0d4 reads +0x90 SSO flag, 0x9ea0dc reads +0xa0 heap pointer
    uint32_t dwShaderDataSize; // 2.3.1: added @0xa8 - ctor 0x9e9e84 str w0,[x20,#0xa8] caches KleiFile::GetSize; Init 0x9ea4a8 reads +0xa8 as read-buffer size
    uint32_t dwGlProgram; // 2.3.1: shifted to 0xac - 0x9ea68c glCreateProgram result stored at +0xac; 0x9e9fd4 reads it for glDeleteProgram
    uint8_t UNKNOWN_0xb0[4]; // 2.3.1: unverified - 0xb0..0xb3 no independent access evidence
    uint8_t UNKNOWN_0xb4[12]; // 0xb4 map/tree subobject starts at 0xb8; dtor 0x9ea0c8 add x0,x19,#0xb8 + 0x9ea0cc ldr x1,[x19,#0xd0]
    uint8_t treeParamMap1[16]; // 0xc0 ctor 0x9e9e28 stp x8,x8,[x0,#0xc0] (root self-reference)
    uint8_t UNKNOWN_0xd0[16]; // 0xd0 first tree destructor hint; dtor 0x9ea0cc ldr x1,[x19,#0xd0]
    uint32_t dwField_0xe0; // 0xe0 ctor 0x9e9e3c str wzr,[x0,#0xe0]
    uint8_t pad_0xe4[12]; // 0xe4 second tree starts at 0xe8; dtor 0x9ea0bc add x0,x19,#0xe8
    uint8_t treeParamMap2[16]; // 0xf0 ctor 0x9e9e40 stp x8,x8,[x0,#0xf0] (root self-reference)
    uint8_t UNKNOWN_0x100[16]; // 0x100 second tree destructor hint; 0x9ea0c0 ldr x1,[x19,#0x100]
    uint32_t dwField_0x110; // 0x110 ctor 0x9e9e48 str wzr,[x0,#0x110]
    uint8_t pad_0x114[4]; // 0x114 no write point
    uint8_t vecShaderParameterData[24]; // 2.3.1: added @0x118 - vector; 0x9ea060/0x9ea068 read begin/end, destructor element stride 0x38; Commit passes this+0x118 to the two Shader stages
    uint8_t UNKNOWN_0x130[24]; // 2.3.1: resized from 40B - vector at 0x130 (0x9e9ff4/0x9e9ffc read begin/end, 0x9ea028 backs up 0x38 per element); old-to-new member mapping unverified
    uint8_t strEffectName[24]; // 2.3.1: shifted to 0x148 - cReader::ReadString 0x9ea664, 0x9ea66c add x21,x19,#0x148, 0x9ea684/0x9ea688 move 24B, logged as "Shader program %u is %s"; Init 0x9ea47c does the same
    uint32_t dwShaderInitState; // 2.3.1: added @0x160 - 0x9ea54c/0x9ea57c/0x9ea58c write 1, clear on success, read at +0x160
    uint8_t pad_0x164[4]; // 2.3.1: tail padding to base size 0x168 (Effect::strName starts at 0x168)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~HWEffect(); // dtor D2 0x9e9fb8 / D0 0x9ea458
    virtual __ret Init(); // _ZN8HWEffect4InitEv @0x9ea47c
    virtual __ret Commit(ShaderConstantSet const&, RenderState&); // _ZN8HWEffect6CommitERK17ShaderConstantSetR11RenderState @0x9eb1ec
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto InitEffectData(cReader&); // _ZN8HWEffect14InitEffectDataER7cReader
    auto InitPixelShaders(cReader&); // _ZN8HWEffect16InitPixelShadersER7cReader
    auto InitParameterPool(cReader&); // _ZN8HWEffect17InitParameterPoolER7cReader
    auto InitShaderProgram(cReader&); // _ZN8HWEffect17InitShaderProgramER7cReader
    auto InitVertexShaders(cReader&); // _ZN8HWEffect17InitVertexShadersER7cReader
};

struct Effect : public HWEffect {
    uint8_t strName[24]; // 2.3.1: shifted to base end 0x168 - ctor 0x9e9d50 bl 0xfa0660 (HWEffect ctor), 0x9e9d58 add x0,x19,#0x168, 0x9e9d68/0x9e9d6c copy-construct; dtor 0x9ea244/0x9ea254 destroy +0x168/+0x178
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~Effect(); // dtor D2 0x9ea1ec / D0 0x9ea22c
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto OnLostDevice(); // _ZN6Effect12OnLostDeviceEv
    auto OnResetDevice(); // _ZN6Effect13OnResetDeviceEv
};

struct HWRenderTarget { // polymorphic (vtable _ZTV14HWRenderTarget @0xed2328); explicit pVtable dropped — implicit vptr
    uint32_t dwFramebufferId; // dtor @0x009eb354: glDeleteFramebuffers(1, &dwFramebufferId); not initialized in ctor (glGen later)
    uint32_t dwColorTexHandle; // ctor: stur d0(-1),[x0,#0xc] first dword
    uint32_t dwDepthTexHandle; // same d0 store second dword
    uint32_t dwField_0x14; // ctor: str w8(-1),[x0,#0x14] separate store
    uint32_t dwTextureHandle; // CreateRenderTarget @0x009dbfac: this_00->dwTextureHandle = param_1
    uint32_t dwWidth; // CreateRenderTarget: dwWidth = param_2
    uint32_t dwHeight; // CreateRenderTarget: dwHeight = param_3
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~HWRenderTarget(); // dtor D2 0x9eb354 / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Init(Texture*); // _ZN14HWRenderTarget4InitEP7Texture @0x9eb3d8
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct WorkingVB {
    uint8_t* pVertexData[12]; // 2.3.1: 12 x 8B @0x00..0x5f; ctor 0x831880: 0x8318e8 str x11,[x19] writes first, 0x831b90 stp x8,x9,[x19,#0x58] first slot writes 12th; index cap 0x831d80 cmp w1,#0xb
    uint8_t* pCurVertex[12]; // 2.3.1: 12 x 8B @0x60..0xbf; 0x831b90 second slot writes 0x60, 0x831b9c str x8,[x19,#0xb8] writes last; CalcNumVerts 0x831d94 ldr x9,[x8,#0x60]
    uint32_t pVertCount[12]; // 2.3.1: 12 x 4B @0xc0..0xef; ctor 0x831ba8/0x831bac init -1, Reset 0x831be8 str w1,[x0,#0xc0] writes first, 0x831bf0 stp w8,w2,[x0,#0xec] first slot writes last
    uint32_t pFontEffectType[12]; // 2.3.1: 12 x 4B @0xf0..0x11f (Reset FontEffectType param); 0x831bf0 second slot writes 0xf0, 0x831be0 str wzr,[x0,#0x11c] clears last
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct BitmapFontRenderer : public ITextRenderer {
    uint8_t qwField_0x08[8]; // 2.3.1: unverified - ctor writes only vptr@0 and workingVB@0x10
    uint8_t workingVB[288]; // 2.3.1: resized from 96B to 0x120 - ctor 0x831dc8 takes this+0x10, 0x831de8 calls WorkingVB ctor; 12 slots (0xf0008 each), first pointer WorkingVB+0x00 (0x8318e8) and last slot WorkingVB+0x58 (0x831b90), mirrors +0x60..+0xb8, dtor 0x831c54..0x831d70 pairs 12 groups, 0x831be0 writes count tail +0x11c
    Renderer* pRenderer; // 2.3.1: shifted to 0x130 - 0x831dec stp x21,x22,[x20,#0x130] first slot (GameRenderer* ctor arg); dtor 0x831f54 reads it
    BitmapFontManager* pFontManager; // 2.3.1: shifted to 0x138 - same 0x831dec stp second slot (BitmapFontManager* ctor arg)
    uint8_t handles[24]; // 2.3.1: shifted to 0x140 - 0x831e70 str w0,[x20,#0x140], 0x831ea0 [#0x144], 0x831ea4 str wzr,[#0x148], 0x831ed4 [#0x14c], 0x831f00 [#0x150]
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~BitmapFontRenderer(); // dtor D2 0x831f3c / D0 0x831fd4
    virtual __ret RenderText(unsigned int, unsigned int, KleiMath::Vector3<float> const&, char const*, Colour const&, Colour const&, bool); // _ZN18BitmapFontRenderer10RenderTextEjjRKN8KleiMath7Vector3IfEEPKcRK6ColourS9_b @0x831ff8 (new slot 5)
    virtual __ret RenderText(ITextRenderer::Params const&, KleiMath::Vector3<float> const&, char const*) override; // _ZN18BitmapFontRenderer10RenderTextERKN13ITextRenderer6ParamsERKN8KleiMath7Vector3IfEEPKc @0x832258
    virtual __ret GenerateVB(ITextRenderer::Params const&, char const*, ITextRenderer::FontVBData&) override; // _ZN18BitmapFontRenderer10GenerateVBERKN13ITextRenderer6ParamsEPKcRNS0_10FontVBDataE @0x8326d8
    virtual __ret RenderVB(KleiMath::Matrix4 const*, unsigned int, ITextRenderer::FontEffectType, unsigned int) override; // _ZN18BitmapFontRenderer8RenderVBEPKN8KleiMath7Matrix4IfEEjN13ITextRenderer14FontEffectTypeEj @0x832888
    virtual __ret FrameOver(); // _ZN18BitmapFontRenderer9FrameOverEv @0x835a40 (native slot 6)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto CalcNumVerts(int); // _ZN18BitmapFontRenderer9WorkingVB12CalcNumVertsEi
    // [dropped: signature failed clang] auto Reset(unsigned int, ITextRenderer::FontEffectType); // _ZN18BitmapFontRenderer9WorkingVB5ResetEjN13ITextRenderer14FontEffectTypeE
};

struct VFXEffectEmitter { // polymorphic (vtable _ZTV16VFXEffectEmitter @0xeccc50); explicit pVtable dropped — implicit vptr
    uint8_t UNKNOWN_0x08[8]; // VFXEmitterManager::StopEmitter 0x008531b8 writes *(long*)(emitter+8)=0
    float flMaxAge; // ctor 0x00850b3c str w10(1.0),[x0,#0x10]
    uint16_t wField_0x14; // ctor 0x00850b68 strh wzr,[x0,#0x14]
    uint8_t UNKNOWN_0x16[2]; // padding
    uint32_t dwRenderLayer; // ctor 0x00850b40 str w11(6),[x0,#0x18]; read by VFXParticleBufferRenderer ctor 0x00850aa8 ldr w8,[x20,#0x18] -> SGN dwRenderFlags@0x4c
    uint8_t UNKNOWN_0x1c[8]; // ctor 0x00850b78 stur d0,[x0,#0x1c]
    uint32_t dwField_0x24; // ctor 0x00850b6c str wzr,[x0,#0x24]
    float pUVFrameSize[2]; // ctor 0x00850b54 str x8(Vector2::One),[x0,#0x28]
    float flField_0x30; // ctor 0x00850b60 str w9(1.0),[x0,#0x30]
    bool bRotation; // ctor 0x00850b7c strb w9(1),[x0,#0x34]
    uint8_t UNKNOWN_0x35[7]; // ctor 0x00850b88 stur xzr,[x0,#0x35] (covers 0x35-0x3c)
    uint32_t dwField_0x3c; // ctor 0x00850b8c str wzr,[x0,#0x3c]
    uint8_t UNKNOWN_0x40[24]; // not written by ctor; +0x3e read in VFXEffect dtor 0x008192d0 (bKillOnStop flag)
    float pField_0x58[2]; // ctor 0x00850b90 str d1,[x0,#0x58]
    uint32_t dwBlendMode; // ctor 0x00850b80 str w8(3),[x0,#0x60]
    uint8_t UNKNOWN_0x64[4]; // padding
    uint8_t UNKNOWN_0x68[8]; // ctor 0x00850b9c stp xzr,xzr,[x0,#0x68]
    uint8_t UNKNOWN_0x70[8]; // ctor 0x00850b9c (pair)
    uint8_t UNKNOWN_0x78[4]; // not written
    uint8_t UNKNOWN_0x7c[8]; // ctor 0x00850b94 stur d0,[x0,#0x7c]
    uint8_t UNKNOWN_0x84[4]; // not written
    uint32_t dwField_0x88; // ctor 0x00850b98 str wzr,[x0,#0x88]
    uint8_t UNKNOWN_0x8c[4]; // padding
    void* pUnknown_0x90; // dtor 0x00850bc4 ldr x0,[x0,#0x90]; ldr x8,[x8,#0x30]; blr (virtual call)
    ParticleBuffer* pParticleBuffer; // dtor 0x00850be0 ldr x20,[x19,#0x98]; ParticleBuffer dtor + delete; retypeJ-D
    uint32_t dwMaxParticles; // ctor 0x00850ba4 str w8(0x20=32),[x0,#0xa0]
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~VFXEffectEmitter(); // dtor D2 0x850bac / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto AddParticle(float, KleiMath::Vector3<float> const&, KleiMath::Vector3<float> const&); // _ZN16VFXEffectEmitter11AddParticleEfRKN8KleiMath7Vector3IfEES4_ @0x851138
    auto CompleteInit(EnvelopeManager*); // _ZN16VFXEffectEmitter12CompleteInitEP15EnvelopeManager @0x850c6c
    auto AddParticleUV(float, KleiMath::Vector3<float> const&, KleiMath::Vector3<float> const&, KleiMath::Vector2<float> const&); // _ZN16VFXEffectEmitter13AddParticleUVEfRKN8KleiMath7Vector3IfEES4_RKNS0_7Vector2IfEE @0x8511bc
    auto SetMaxLifetime(float); // _ZN16VFXEffectEmitter14SetMaxLifetimeEf @0x850f54
    auto SetUVFrameSize(KleiMath::Vector2<float> const&); // _ZN16VFXEffectEmitter14SetUVFrameSizeERKN8KleiMath7Vector2IfEE @0x85157c
    auto SetAcceleration(KleiMath::Vector3<float> const&); // _ZN16VFXEffectEmitter15SetAccelerationERKN8KleiMath7Vector3IfEE @0x851590
    auto SetFollowEmitter(bool); // _ZN16VFXEffectEmitter16SetFollowEmitterEb @0x850e84
    auto SetGroundPhysics(bool); // _ZN16VFXEffectEmitter16SetGroundPhysicsEb @0x850e7c
    auto SetScaleEnvelope(EnvelopeManager const*, char const*); // _ZN16VFXEffectEmitter16SetScaleEnvelopeEPK15EnvelopeManagerPKc @0x8514b0
    auto ClearAllParticles(); // _ZN16VFXEffectEmitter17ClearAllParticlesEv @0x851124
    auto SetColourEnvelope(EnvelopeManager const*, char const*); // _ZN16VFXEffectEmitter17SetColourEnvelopeEPK15EnvelopeManagerPKc @0x8513f8
    auto SetIsTrailEmitter(); // _ZN16VFXEffectEmitter17SetIsTrailEmitterEv @0x8515e4
    auto SetRotationStatus(bool); // _ZN16VFXEffectEmitter17SetRotationStatusEb @0x850e58
    auto SetDragCoefficient(float); // _ZN16VFXEffectEmitter18SetDragCoefficientEf @0x8515a4
    auto SetMaxNumParticles(unsigned int); // _ZN16VFXEffectEmitter18SetMaxNumParticlesEj @0x850e94
    auto SetRenderResources(GameRenderer*, char const*, char const*); // _ZN16VFXEffectEmitter18SetRenderResourcesEP12GameRendererPKcS3_ @0x850f5c
    auto AddRotatingParticle(float, KleiMath::Vector3<float> const&, KleiMath::Vector3<float> const&, float, float); // _ZN16VFXEffectEmitter19AddRotatingParticleEfRKN8KleiMath7Vector3IfEES4_ff @0x85126c
    auto SetRotateOnVelocity(bool); // _ZN16VFXEffectEmitter19SetRotateOnVelocityEb @0x850e74
    auto SetKillOnEntityDeath(bool); // _ZN16VFXEffectEmitter20SetKillOnEntityDeathEb @0x8515dc
    auto SetWorldSpaceEmitter(bool); // _ZN16VFXEffectEmitter20SetWorldSpaceEmitterEb @0x850e8c
    auto AddRotatingParticleUV(float, KleiMath::Vector3<float> const&, KleiMath::Vector3<float> const&, float, float, KleiMath::Vector2<float> const&); // _ZN16VFXEffectEmitter21AddRotatingParticleUVEfRKN8KleiMath7Vector3IfEES4_ffRKNS0_7Vector2IfEE @0x85131c
    auto SetAngularAcceleration(float); // _ZN16VFXEffectEmitter22SetAngularAccelerationEf @0x8515bc
    auto SetAngularDragCoefficient(float); // _ZN16VFXEffectEmitter25SetAngularDragCoefficientEf @0x8515c4
    auto Update(float); // _ZN16VFXEffectEmitter6UpdateEf @0x850f30
    // [dropped: signature failed clang] auto SetLayer(RenderLayer_Type); // _ZN16VFXEffectEmitter8SetLayerEN11RenderLayer4TypeE @0x851568
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct cBPWorld { // polymorphic (vtable _ZTV8cBPWorld @0xfc7618); explicit pVtable dropped - implicit vptr
    void* pPairCache; // 0x08; btHashedOverlappingPairCache ctor 0x8577ac, stored +0x08 @0x8577b4; 2.3.1 added
    btDbvtBroadphase* pBroadphase; // 0x10; new(0x80); btDbvtBroadphase ctor 0x8577c4, stored +0x10 @0x8577cc
    btDefaultCollisionConfiguration* pConfig; // 0x18; new(0x120); ctor 0x8577ec, stored +0x18 @0x8577f4
    btCollisionDispatcher* pDispatcher; // 0x20; new(0xb8); ctor 0x857804, stored +0x20 @0x857810
    btSequentialImpulseConstraintSolver* pSolver; // 0x28; new(0x2900); ctor 0x85781c, stored +0x28 @0x857828
    btDynamicsWorld* pWorld; // 0x30; new(0x138); ctor 0x85783c, stored +0x30 @0x857848
    btCollisionShape* pGroundShape; // 0x38; new(0x1c8); ctor 0x857868, stored +0x38 @0x857884
    btRigidBody* pGroundBody; // 0x40; new(0x60/0xd0); stored +0x40 @0x8579d4; fed to setMassProps then added to +0x30
    NdkVector vecTileCollisionSets; // 0x48; begin/end/cap = 0x48/0x50/0x58; AddTileCollisionSet 0x85800c reads end/cap, 0x85809c/0x8580a0 writes all three; dtor 0x857df8 frees begin..end; replaced old vGravity[16]@0x48 + UNKNOWN_0x50[8] mislabels
    uint8_t UNKNOWN_0x60[8]; // 0x60; ctor 0x85788c stp xzr,x20,[this+0x60] low slot cleared
    cSimulation* pSimulation; // 0x68; ctor 0x85788c high slot stores cSimulation* param; retypeJ-B
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cBPWorld(); // 0x857df8 (D1) / 0x857f7c (D0); vtable 0xfc7618
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto DoPhysicsRebuild(); // _ZN8cBPWorld16DoPhysicsRebuildEv @0x861bb8
    auto AddTileCollisionSet(short, unsigned int, bool, unsigned int, bool, float, unsigned short); // _ZN8cBPWorld19AddTileCollisionSetEsjbjbft @0x8619b4
    auto BuildTileCollisions(TileGrid const*, void*); // _ZN8cBPWorld19BuildTileCollisionsEPK8TileGridPv @0x861b38
    auto RebuildTileCollisions(); // _ZN8cBPWorld21RebuildTileCollisionsEv @0x861b84
    auto RebuildTileCollisionRegion(int, int, unsigned short, unsigned short); // _ZN8cBPWorld26RebuildTileCollisionRegionEiitt @0x861bec
    auto Update(float); // _ZN8cBPWorld6UpdateEf @0x861c54
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cApplication {
    DontStarveSystemService* pMSystemService; // dtor 0x0070d3e4/0x0070d3f0 assert 'mSystemService == NULL' reads [x19]; retypeJ-D: dtor 0x0070d3e4/0x0070d3f0 assert 'mSystemService == NULL' reads [x19]; sync-voidstar-s4.md: mSystemService→Do
    DontStarveGameService* pMGameService; // dtor 0x0070d428-0x0070d434 assert 'mGameService == NULL' reads [x19,#0x8]; retypeJ-D: dtor 0x0070d428-0x0070d434 assert 'mGameService == NULL' reads [x19,#0x8]; sync-voidstar-s4.md: mGameService→D
    cGame* pMGame; // ctor 0x0070d170 stp xzr,xzr,[x20,#0x8] (0x8+0x10); baseline semantic pMGame; retypeM-C
    uint8_t UNKNOWN_0x18[8]; // not written by ctor
    cStdString* pM_str; // dtor 0x0070d3bc-0x0070d3d8: [x19+0x20] -> if (ptr[0]&1) delete ptr->data@0x10; delete ptr — heap std::string*; retypeJ-B: dtor 0x0070d3bc-0x0070d3d8: [x19+0x20] -> if (ptr[0]&1) delete ptr->data@0x10; delete ptr — heap libc++ SSO st
    float flField_0x28; // ctor 0x0070d164-0x0070d174: str w8(0x43340000 = 180.0f),[x20,#0x28]
    uint8_t UNKNOWN_0x2c[44]; // 0x2c..0x57 never written by ctor/dtor
    uint8_t UNKNOWN_0x58[8]; // ctor stp xzr,x19,[x20,#0x58] zeroes @0x58
    cApplication* pListNext; // ctor 0x0070d184: stp x19(this+0x60),xzr,[x20,#0x68]; dtor 0x0096.. no — cApplication dtor 0x0070d4a0-0x0070d508 walks list at [x19+0x60]/[x19+0x68] sentinel=this+0x60, nodes {next@8, string@0x10 with flag@0x10/data@0x20}; retypeJ-B: ctor 0x0070d184: stp x19(this+0x60),xzr,[x20,#0x68] self-ref; dtor walk — intrusive app list next
    cApplication* pListPrev; // same self-ref init + dtor walk ldp x8,x20,[x19,#0x60]; retypeJ-B: ctor 0x0070d184 self-ref init (this+0x60); dtor walk ldp x8,x20,[x19,#0x60] — intrusive app list prev
    uint64_t qwListSize; // dtor 0x0070d4a0: cbz x8(nonzero check on [x19+0x70]) before walking; ctor zeroes via stp @0x68 second slot
    float flField_0x78; // ctor 0x0070d178-0x0070d188: str w8(0x42700000 = 60.0f),[x20,#0x78]
    uint8_t UNKNOWN_0x7c[4]; // pad
    GameLibConfig* pGameLibConfig; // ctor 0x0070f274-0x0070f294 (same ctor, later block): new(0x218) GameLibConfig stored str x21,[x20,#0x80] and to cApplicationBase::sAppGameLibConfig; retypeJ-D
    uint8_t UNKNOWN_0x88[8]; // not written
    uint32_t dwField_0x90; // ctor 0x0070d18c: str wzr,[x20,#0x90]
    uint8_t UNKNOWN_0x94[4]; // tail pad to 0x98
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto HandleMount(char const*); // _ZN12cApplication11HandleMountEPKc @0x70d5cc
    auto SetViewSize(int, int, int); // _ZN12cApplication11SetViewSizeEiii @0x712470
    auto GetFocusGame(int&, int&); // _ZN12cApplication12GetFocusGameERiS0_ @0x71320c
    auto IsOnlineMode(); // _ZN12cApplication12IsOnlineModeEv @0x7133c0
    auto SDLEventLoop(); // _ZN12cApplication12SDLEventLoopEv @0x71382c
    auto StartClients(); // _ZN12cApplication12StartClientsEv @0x713344
    auto GetScreenRect(); // _ZN12cApplication13GetScreenRectEv @0x7131f8
    auto HandleUnMount(void*); // _ZN12cApplication13HandleUnMountEPv @0x70d810
    auto SetOnlineMode(int, bool); // _ZN12cApplication13SetOnlineModeEib @0x712f88
    auto TuneSimThread(int, bool); // _ZN12cApplication13TuneSimThreadEib @0x70ec48
    auto SetupDrawRects(); // _ZN12cApplication14SetupDrawRectsEv @0x711864
    auto TuneSimThreads(bool); // _ZN12cApplication14TuneSimThreadsEb @0x70ec44
    auto EnterBackground(); // _ZN12cApplication15EnterBackgroundEv @0x713340
    auto EnterForeground(); // _ZN12cApplication15EnterForegroundEv @0x71333c
    auto UpdateAndRender(float); // _ZN12cApplication15UpdateAndRenderEf @0x71249c
    auto IsOnRenderThread(); // _ZN12cApplication16IsOnRenderThreadEv @0x711da4
    auto ParseStartupArgs(int, char**, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&); // _ZN12cApplication16ParseStartupArgsEiPPcRNSt6__ndk112basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEES9_S9_ @0x7107b4
    auto QueueSetDrawRect(int, int, int, int, int); // _ZN12cApplication16QueueSetDrawRectEiiiii @0x8ae9bc
    auto TickSystemService(); // _ZN12cApplication17TickSystemServiceEv @0x712324
    auto GetUpdateJobThread(int); // _ZN12cApplication18GetUpdateJobThreadEi @0x711d7c
    auto IsGameInOnlineMode(int); // _ZN12cApplication18IsGameInOnlineModeEi @0x7133dc
    auto IsVoiceChatEnabled(); // _ZN12cApplication18IsVoiceChatEnabledEv @0x71340c
    auto LoadedToMainScreen(); // _ZN12cApplication18LoadedToMainScreenEv @0x70e168
    auto ProcessSetDrawRects(); // _ZN12cApplication19ProcessSetDrawRectsEv @0x713480
    auto SetNumGameInstances(int); // _ZN12cApplication19SetNumGameInstancesEi @0x7114e0
    auto EnableDynamicContent(); // _ZN12cApplication20EnableDynamicContentEv @0x70e170
    auto GetBaseGaletteFolder(); // _ZN12cApplication20GetBaseGaletteFolderEv @0x70e284
    auto GetPostUpdateTrigger(int); // _ZN12cApplication20GetPostUpdateTriggerEi @0x711d90
    auto RecreateGameInstance(int, bool); // _ZN12cApplication20RecreateGameInstanceEib @0x711e50
    auto VerifyOnRenderThread(); // _ZN12cApplication20VerifyOnRenderThreadEv @0x70d148
    auto DisableDynamicContent(); // _ZN12cApplication21DisableDynamicContentEv @0x70e174
    auto GetDynamicContentRoot(); // _ZN12cApplication21GetDynamicContentRootEv @0x70e2b4
    auto ConfigureMemoryManager(); // _ZN12cApplication22ConfigureMemoryManagerEv @0x70d540
    auto InitializeGameInstance(int, std::__ndk1::list<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::allocator<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > > >&); // _ZN12cApplication22InitializeGameInstanceEiRNSt6__ndk14listINS0_12basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEENS5_IS7_EEEE @0x70dbbc
    auto InitializeUpdateThread(); // _ZN12cApplication22InitializeUpdateThreadEv @0x7117c8
    auto ShutdownDynamicContent(); // _ZN12cApplication22ShutdownDynamicContentEv @0x70e8cc
    auto HasTransactionalGalette(); // _ZN12cApplication23HasTransactionalGaletteEv @0x70ec38
    auto InitializeGameInstances(std::__ndk1::list<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::allocator<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > > >&); // _ZN12cApplication23InitializeGameInstancesERNSt6__ndk14listINS0_12basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEENS5_IS7_EEEE @0x70e09c
    auto IsDynamicStagingEnabled(); // _ZN12cApplication23IsDynamicStagingEnabledEv @0x70e2ac
    auto IsDynamicContentDisabled(); // _ZN12cApplication24IsDynamicContentDisabledEv @0x70e178
    auto WaitGameInstanceFinished(int); // _ZN12cApplication24WaitGameInstanceFinishedEi @0x70db7c
    auto StartPreloadBackendAssets(); // _ZN12cApplication25StartPreloadBackendAssetsEv @0x711e04
    auto FinishDynamicContentUpdate(bool); // _ZN12cApplication26FinishDynamicContentUpdateEb @0x70e2bc
    auto GetRevisionedGaletteFolder(); // _ZN12cApplication26GetRevisionedGaletteFolderEv @0x70e794
    auto WriteDynamicStagingEnabled(); // _ZN12cApplication26WriteDynamicStagingEnabledEv @0x70e180
    auto CheckAndMountDynamicContent(); // _ZN12cApplication27CheckAndMountDynamicContentEv @0x70e378
    auto DeleteDynamicStagingEnabled(); // _ZN12cApplication27DeleteDynamicStagingEnabledEv @0x70e2a8
    auto HandleDynamicContentStartup(); // _ZN12cApplication27HandleDynamicContentStartupEv @0x70e98c
    auto DynamicContentUpdateComplete(); // _ZN12cApplication28DynamicContentUpdateCompleteEv @0x70e16c
    auto InitiateDynamicContentUpdate(); // _ZN12cApplication28InitiateDynamicContentUpdateEv @0x70e990
    auto GetTransactionalGaletteFolder(); // _ZN12cApplication29GetTransactionalGaletteFolderEv @0x70eb00
    auto PrepareInitializeGameInstance(int, std::__ndk1::list<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::allocator<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > > >&); // _ZN12cApplication29PrepareInitializeGameInstanceEiRNSt6__ndk14listINS0_12basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEENS5_IS7_EEEE @0x70d860
    auto Main(); // _ZN12cApplication29StartGameInstancesAsyncThread4MainEv @0x71372c
    auto FixDPI(); // _ZN12cApplication6FixDPIEv @0x7114dc
    auto Startup(int, char**, char*); // _ZN12cApplication7StartupEiPPcS0_ @0x70ec4c
    auto Shutdown(); // _ZN12cApplication8ShutdownEv @0x7118a8
};

// ---------------------------------------------------------------------------
// Net / RakNet
// ---------------------------------------------------------------------------
struct BitStream {
    uint64_t qwBitCounts; // ctor 0x009f1620: used@0, allocated@4
    uint32_t dwReadOffsetInBits;
    uint8_t pad_0x0c[4];
    uint8_t* pData; // stack: this+0x19; retypeK-B
    uint8_t fCopyData;
    uint8_t pStackData[256]; // 256B embedded
    uint8_t pad_0x119[7];
};

struct RakNetGUID {
    uint64_t qwG; // ctor 0x00a23de8: -1
    uint16_t wSystemIndex; // ctor 0xffff
    uint8_t pad_0x0a[6];
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
struct SystemAddress {
    uint8_t vAddressString[16]; // Connection_RM3 ctor: q1 copy 16B (inet addr storage)
    uint16_t wDebugPort;
    uint16_t wSystemIndex;
    uint8_t pad_0x14[4];
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct PRO {
    int32_t nPriority;
    int32_t nReliability;
    char cOrderingChannel;
    uint8_t p_pad[3];
    uint32_t dwSendReceipt;
};

// ---------------------------------------------------------------------------
// Net / RakNet
// ---------------------------------------------------------------------------
struct PluginInterface2 { // polymorphic (vtable _ZTVN6RakNet16PluginInterface2E @0xed9cf0); explicit pVtable dropped — implicit vptr
    RakPeerInterface* pRakPeerInterface; // SetRakPeerInterface @0x00a1ef60: str x1,[x0,#0x8]; retypeJ-D
    TCPInterface* pTCPInterface; // SetTCPInterface @0x00a1ef68: str x1,[x0,#0x10]; retypeJ-D
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~PluginInterface2(); // dtor D2 0xa1e69c / D0 next slot
    virtual __ret OnAttach(); // _ZN6RakNet16PluginInterface28OnAttachEv @0x97eb44
    virtual __ret OnDetach(); // _ZN6RakNet16PluginInterface28OnDetachEv @0x9cdd9c
    virtual __ret Update(); // _ZN6RakNet16PluginInterface26UpdateEv @0x9cf298
    virtual __ret OnReceive(Packet*); // slot 5 _ZN6RakNet16PluginInterface29OnReceiveEPNS_6PacketE @0x9cdda0
    virtual __ret OnRakPeerStartup(); // _ZN6RakNet16PluginInterface216OnRakPeerStartupEv @0x97eb48
    virtual __ret OnRakPeerShutdown(); // _ZN6RakNet16PluginInterface217OnRakPeerShutdownEv @0x9cdda8
    virtual __ret OnClosedConnection(SystemAddress const&, RakNetGUID, PI2_LostConnectionReason); // slot 8 _ZN6RakNet16PluginInterface218OnClosedConnectionERKNS_13SystemAddressENS_10RakNetGUIDENS_24PI2_LostConnectionReasonE @0x9cf29c
    virtual __ret OnNewConnection(SystemAddress const&, RakNetGUID, bool); // _ZN6RakNet16PluginInterface215OnNewConnectionERKNS_13SystemAddressENS_10RakNetGUIDEb @0x9cddac
    virtual __ret OnFailedConnectionAttempt(Packet*, PI2_FailedConnectionAttemptReason); // slot 10 _ZN6RakNet16PluginInterface225OnFailedConnectionAttemptEPNS_6PacketENS_33PI2_FailedConnectionAttemptReasonE @0x97eb4c
    virtual __ret UsesReliabilityLayer() const; // _ZNK6RakNet16PluginInterface220UsesReliabilityLayerEv @0x97eb50
    virtual __ret OnDirectSocketSend(char const*, unsigned int, SystemAddress); // _ZN6RakNet16PluginInterface218OnDirectSocketSendEPKcjNS_13SystemAddressE @0x97eb58
    virtual __ret OnDirectSocketReceive(char const*, unsigned int, SystemAddress); // _ZN6RakNet16PluginInterface221OnDirectSocketReceiveEPKcjNS_13SystemAddressE @0x97eb5c
    virtual __ret OnReliabilityLayerNotification(char const*, unsigned int, SystemAddress, bool); // _ZN6RakNet16PluginInterface230OnReliabilityLayerNotificationEPKcjNS_13SystemAddressEb @0x97eb60
    virtual __ret OnInternalPacket(InternalPacket*, unsigned int, SystemAddress, unsigned int, int); // slot 15 _ZN6RakNet16PluginInterface216OnInternalPacketEPNS_14InternalPacketEjNS_13SystemAddressEji @0x97eb64
    virtual __ret OnAck(unsigned int, SystemAddress, unsigned int); // _ZN6RakNet16PluginInterface25OnAckEjNS_13SystemAddressEj @0x97eb68
    virtual __ret OnPushBackPacket(char const*, unsigned int, SystemAddress); // _ZN6RakNet16PluginInterface216OnPushBackPacketEPKcjNS_13SystemAddressE @0x97eb6c
};

struct NetworkIDObject { // polymorphic (vtable _ZTVN6RakNet15NetworkIDObjectE @0xed95d0); explicit pVtable dropped — implicit vptr
    uint64_t qwNetworkID; // ctor -1
    NetworkIDManager* pNetworkIDManager; // ctor zero; retypeJ-D
    NetworkIDObject* pParent; // ctor zero; retypeJ-D: RakNet::NetworkIDObject::GetParent() const @0x91d91c; name prior pParent
    NetworkIDObject* pNextInstanceForNetworkIDManager; // ctor zero (u64 to avoid 4B void* parse); retypeJ-D: RakNet source shape: nextInstanceForNetworkIDManager is intrusive list of NetworkIDObject (RakNet::NetworkIDOb
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~NetworkIDObject(); // dtor D2 0xa1d780 / D0 next slot
    virtual __ret SetNetworkIDManager(NetworkIDManager*); // _ZN6RakNet15NetworkIDObject19SetNetworkIDManagerEPNS_16NetworkIDManagerE @0xa1d7f8
    virtual __ret GetNetworkIDManager() const; // _ZNK6RakNet15NetworkIDObject19GetNetworkIDManagerEv @0xa1d884
    virtual __ret GetNetworkID() const; // _ZNK6RakNet15NetworkIDObject12GetNetworkIDEv @0xa1d88c
    virtual __ret SetNetworkID(unsigned long); // _ZN6RakNet15NetworkIDObject12SetNetworkIDEm @0xa1d894
    virtual __ret SetParent(void*); // _ZN6RakNet15NetworkIDObject9SetParentEPv @0xa1d914
    virtual __ret GetParent() const; // _ZNK6RakNet15NetworkIDObject9GetParentEv @0xa1d91c
};

struct RakNetList {
    void* pListArray; // ReplicaManager3 ctor: new(0x80) stored @0x880
    uint32_t dwListSize; // str 1 @0x888
    uint32_t dwAllocationSize; // str 0x10 @0x88c
};

struct LastSerializationResult {
    Replica3* pReplica; // ctor 0x00a4f870 zero; retypeJ-A: hpp_dynsig: RakNet::Connection_RM3::Replica3LSRComp(RakNet::Replica3* const&, RakNet::LastSerializationResult*
    uint64_t qwWhenLastSerialized;
    LastSerializationResultBS* pLastSerializationResultBS; // retypeJ-A: hpp_dynsig: RakNet::LastSerializationResult::AllocBS() allocates the BS stored in this slot + exact name match
};

struct LastSerializationResultBS {
    BitStream bitStream; // Replica3 ctor BitStream call @0x50
    uint8_t fIndicesToSend; // tail bool
    uint8_t pad_0x121[7];
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct SerializeParameters {
    BitStream outputBitstream; // BitStream 0x120 已由 Phase E 4 ctor overload (0x009f1620/0x9f1644/0x9f16b4/0x9f1768) 证实
    BitStream* pLastSentBitstream; // 基线字段序 + BitStream 0x120 边界; retypeJ-D: name prior; RakNet SerializeParameters::lastSentBitstream = BitStream*; header: BitStream ends at 0x120 (phase
    uint64_t qwMessageTimestamp; // 基线字段序(指针加宽 4→8)
    PRO pro; // PRO 0x10 证实:ReplicaManager3 ctor 0x00a4f90c 于 +0x18..0x27 存 defaultSendParameters(priority@0x18 d0 常量, channel u8@+0x20 strb, receipt u32@+0x24 str)
    Connection_RM3* pDestinationConnection; // 基线字段序; retypeJ-D: name prior; RakNet SerializeParameters::destinationConnection = Connection_RM3*; cNetworkComponent::Serialize(
    uint32_t dwBitsWrittenSoFar; // 基线字段序;后接 pad 4
    uint8_t pad_0x14c[4]; // merge gap-fill
    uint64_t qwWhenLastSerialized; // 基线字段序
    uint64_t qwCurTime; // 基线字段序
};

struct DeserializeParameters {
    BitStream serializationBitstream; // BitStream 0x120(Phase E)
    bool fBitstreamWrittenTo; // 基线字段序
    uint8_t p_pad[7]; // 对齐填充
    uint64_t qwTimeStamp; // 基线字段序(指针/时间加宽)
    Connection_RM3* pSourceConnection; // 基线字段序; retypeJ-D: RakNet ReplicaManager3 source: DeserializeParameters ( serializationBitstream; bitstreamWrittenTo; timeStamp; 
};

struct RM3World {
    RakNetList connectionList; // ctor 0x00a52174: str xzr,[this] + str xzr,[this+8] zeroes RakNetList {listArray@0,size@8,alloc@0xc} (0x10, phaseE)
    RakNetList userReplicaList; // ctor: str xzr,[this+0x10] + str xzr,[this+0x18]
    uint8_t bWorldId; // ctor does NOT zero 0x20 (only 0x00,0x08,0x10,0x18,0x28 stored) — uninit WorldId; matches RakNet source shape
    uint8_t pad_0x21[7]; // merge gap-fill
    NetworkIDManager* pNetworkIDManager; // ctor: str xzr,[this+0x28]; last field -> new(0x30) total; retypeJ-D: name prior exact; RakNet RM3World holds NetworkIDManager* (vtable_NetworkIDManager in vocabulary); ctor zero, 
};

struct cNatPunchthroughDebugInterfaceImpl : public NatPunchthroughDebugInterface {
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cNatPunchthroughDebugInterfaceImpl(); // dtor D2 0x96d504 / D0 next slot
    virtual __ret OnClientMessage(char const*); // _ZN13cNatTraversal34cNatPunchthroughDebugInterfaceImpl15OnClientMessageEPKc @0x96d508
};

// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct cSteamFriendsManager { // MISSING_ON_ANDROID: never instantiated in this build; flat C form kept
    void* pVtable; // -> vtable_cSteamFriendsManager; retypeJ-B: _ZTV15cFriendsManager @0xec5c20 keyed cSteamFriendsManager (vtables_done); vtable_cSteamFriendsManager in type
    uint8_t pM_friends[8];
    uint8_t pM_clans[8];
    uint8_t pM_clanMembers[8];
    uint8_t bField_0x1C;
};

// ---------------------------------------------------------------------------
// Net / RakNet
// ---------------------------------------------------------------------------
struct Connection_RM3 { // polymorphic (vtable _ZTVN6RakNet14Connection_RM3E @0xeda448); explicit pVtable dropped — implicit vptr
    uint8_t fIsValidated;
    uint8_t fIsFirstConstruction;
    uint8_t pad_0x0a[2];
    SystemAddress systemAddress; // q1+x8 copy @0x0c
    uint8_t pad_0x24[4];
    RakNetGUID guid;
    uint8_t rakNetLists[96]; // 6 x RakNetList @0x38..0x97
    uint8_t fGotDownloadComplete; // strb 0 @0x98
    uint8_t pad_0x99[7];
    BitStream bitStream1; // BitStream ctor @x0+0xa0
    BitStream bitStream2; // BitStream ctor @x0+0x1c0
    uint64_t qwTail; // to 0x2e8 (alloc 0x2f0 w/ derived +8)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~Connection_RM3(); // dtor D2 0xa55b14 / D0 next slot
    // slot 2 __cxa_pure_virtual @0x100000 (pure; name unrecoverable)
    // [dropped: signature failed clang] virtual __ret GetConstructedReplicas(DataStructures::List<Replica3*>&); // _ZN6RakNet14Connection_RM322GetConstructedReplicasERN14DataStructures4ListIPNS_8Replica3EEE @0xa55c84
    virtual __ret SerializeMessageHeader(BitStream&, unsigned char, unsigned char) const; // _ZNK6RakNet14Connection_RM322SerializeMessageHeaderERNS_9BitStreamEhh @0xa57248
    virtual __ret SerializeOnDownloadStarted(BitStream*); // _ZN6RakNet14Connection_RM326SerializeOnDownloadStartedEPNS_9BitStreamE @0x980200
    virtual __ret DeserializeOnDownloadStarted(BitStream*); // _ZN6RakNet14Connection_RM328DeserializeOnDownloadStartedEPNS_9BitStreamE @0x980204
    virtual __ret SerializeOnDownloadComplete(BitStream*); // _ZN6RakNet14Connection_RM327SerializeOnDownloadCompleteEPNS_9BitStreamE @0x980208
    virtual __ret DeserializeOnDownloadComplete(BitStream*); // _ZN6RakNet14Connection_RM329DeserializeOnDownloadCompleteEPNS_9BitStreamE @0x98020c
    virtual __ret QueryGroupDownloadMessages() const; // _ZNK6RakNet14Connection_RM326QueryGroupDownloadMessagesEv @0xa57854
    virtual __ret QueryConstructionMode() const; // _ZNK6RakNet14Connection_RM321QueryConstructionModeEv @0xa5785c
    // [dropped: signature failed clang] virtual __ret QueryReplicaList(DataStructures::List<Replica3*>&, DataStructures::List<Replica3*>&); // _ZN6RakNet14Connection_RM316QueryReplicaListERN14DataStructures4ListIPNS_8Replica3EEES6_ @0xa57864
    // [dropped: signature failed clang] virtual __ret QuerySerializationList(DataStructures::List<Replica3*>&); // _ZN6RakNet14Connection_RM322QuerySerializationListERN14DataStructures4ListIPNS_8Replica3EEE @0x980218
    virtual __ret SendSerialize(Replica3*, bool*, BitStream*, unsigned long, PRO*, RakPeerInterface*, unsigned char, ReplicaManager3*, unsigned long); // _ZN6RakNet14Connection_RM313SendSerializeEPNS_8Replica3EPbPNS_9BitStreamEmPNS_3PROEPNS_16RakPeerInterfaceEhPNS_15ReplicaManager3Em @0xa55eb0
    virtual __ret SendSerializeIfChanged(LastSerializationResult*, SerializeParameters*, RakPeerInterface*, unsigned char, ReplicaManager3*, unsigned long); // _ZN6RakNet14Connection_RM322SendSerializeIfChangedEPNS_23LastSerializationResultEPNS_19SerializeParametersEPNS_16RakPeerInterfaceEhPNS_15ReplicaManager3Em @0xa560c0
    // [dropped: signature failed clang] virtual __ret SendConstruction(DataStructures::List<Replica3*>&, DataStructures::List<Replica3*>&, PRO, RakPeerInterface*, unsigned char, ReplicaManager3*, unsigned long); // _ZN6RakNet14Connection_RM316SendConstructionERN14DataStructures4ListIPNS_8Replica3EEES6_NS_3PROEPNS_16RakPeerInterfaceEhPNS_15ReplicaManager3Em @0xa568ac
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cNetworkFileTransferCB : public FileListTransferCBInterface {
    void* pTransferContext; // GetNetworkManager @0x0096d620: *(*(this+8)+0x38) = cNetworkManager* (also OnDownloadComplete 0x0096d548); OnFile 0x0096d70c / OnFileProgress 0x0096d62c read no other members
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cNetworkFileTransferCB(); // dtor D2 0x96d758 / D0 next slot
    // [dropped: signature failed clang] virtual __ret OnFile(RakNet::FileListTransferCBInterface::OnFileStruct*); // _ZN22cNetworkFileTransferCB6OnFileEPN6RakNet27FileListTransferCBInterface12OnFileStructE @0x96d70c
    // [dropped: signature failed clang] virtual __ret OnFileProgress(RakNet::FileListTransferCBInterface::FileProgressStruct*); // _ZN22cNetworkFileTransferCB14OnFileProgressEPN6RakNet27FileListTransferCBInterface18FileProgressStructE @0x96d62c
    // [dropped: signature failed clang] virtual __ret OnDownloadComplete(RakNet::FileListTransferCBInterface::DownloadCompleteStruct*); // _ZN22cNetworkFileTransferCB18OnDownloadCompleteEPN6RakNet27FileListTransferCBInterface22DownloadCompleteStructE @0x96d548
};

struct cNatTraversal {
    uint8_t pNatPunchthroughClient[488]; // NatPunchthroughClient ctor bl 0x00ea6da0 (thunk of 0x00a19714) on this @0x0096cfd0; base sub-object spans 0x00-0x1e7 (derived tail stores start at 0x1e8)
    cNatPunchthroughDebugInterfaceImpl pDebugInterface; // str x8,[x20,#0x1e8] vtable f18000+0xf50+0x10 of cNatTraversal::cNatPunchthroughDebugInterfaceImpl @0x0096cfec
    uint32_t nField_0x1f0; // str w9(5),[x20,#0x1f0] @0x0096cfe0
    uint8_t pPad_0x1f4[4]; // alignment pad
    cNetworkManager* pNetworkManager; // str x19,[x20,#0x1f8] ctor param (cNetworkManager*) @0x0096cfe4; mangled _ZN13cNatTraversalC1EP15cNetworkManager @0x00234f7b; retypeJ-B
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto OnConnectedToPunchThrough(RakNetGUID, SystemAddress const&); // _ZN13cNatTraversal25OnConnectedToPunchThroughEN6RakNet10RakNetGUIDERKNS0_13SystemAddressE @0x96d434
    auto OnFailedToConnectToPunchThrough(); // _ZN13cNatTraversal31OnFailedToConnectToPunchThroughEv @0x96d4e0
    auto OnClientMessage(char const*); // _ZN13cNatTraversal34cNatPunchthroughDebugInterfaceImpl15OnClientMessageEPKc @0x96d508
    auto NewPeer(RakPeerInterface*); // _ZN13cNatTraversal7NewPeerEPN6RakNet16RakPeerInterfaceE @0x96d41c
    auto OpenUPNP(unsigned short); // _ZN13cNatTraversal8OpenUPNPEt @0x96d2e0
};

// ---------------------------------------------------------------------------
// Net / RakNet
// ---------------------------------------------------------------------------
struct Replica3 {
    NetworkIDObject base; // NetworkIDObject ctor
    RakNetGUID creatingSystemGUID; // RakNetGUID ctor @0x28
    RakNetGUID deletingSystemGUID; // RakNetGUID ctor @0x38
    ReplicaManager3* pReplicaManager; // str xzr @0x48; retypeJ-D: name prior exact; RakNet Replica3::replicaManager is ReplicaManager3*; str xzr @0x48
    LastSerializationResultBS lastSentSerialization; // BitStream ctor @0x50; next field @0x178
    uint8_t bForceSendUntilNextUpdate; // strb 0 @0x178
    uint8_t pad_0x179[7];
    LastSerializationResult* pLsr; // str xzr @0x180; retypeJ-D: name prior pLsr = RakNet Replica3::lsr; OrderedList<Replica3*, LastSerializationResult*> @0x9565b4 confirms ty
    uint32_t dwReferenceIndex; // str -1 @0x188
    uint8_t bFlag_0x18c; // strb 0
    uint8_t pad_0x18d[3];
};

struct alignas(8) cNetID2 { // 2.3.1: POD embedding a libc++ string; ctor 0x93be4c, copy ctor 0x943d48, dtor 0x93e740; sizeof 0x40
    uint32_t dwField_0x00; // 2.3.1: resized 8->4 (was qwField_0x00); 0x9393e0 copies the 4B type, 0x939abc writes it then advances this by +4
    char idText[0x21]; // 0x04..0x24; 33B text buffer; 0x939ab8-0x939ac0 snprintf(this+4, 0x21, ...), 0x939b88-0x939ba0 copies text + terminator here; 0x9393e8-0x9393fc copies two 16B chunks + last byte
    uint8_t UNKNOWN_0x25[3]; // 0x25-0x27; not copied by the assign path // 2.3.1: unverified
    cStdString str_0x28; // 0x28-0x3f; ctor 0x93be4c zeroes 0x28-0x3f (0x93be60/0x93be64); dtor 0x93e740 flag@0x28, data@0x38 -> delete 0x93e750; libc++ {cap@0x28,size@0x30,buf@0x38}; alignas(8) on the struct keeps the 8B type alignment that uint64_t members previously supplied
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Deserialize(BitStream&); // _ZN7cNetID211DeserializeERN6RakNet9BitStreamE @0x939834
    auto CheckFromLua(lua_State*, int); // _ZN7cNetID212CheckFromLuaEP9lua_Statei @0x93a444
    auto StringDecode(char const*, unsigned long); // _ZN7cNetID212StringDecodeEPKcm @0x939f80
    auto SetNXIDInternal(unsigned long, unsigned long, unsigned char); // _ZN7cNetID215SetNXIDInternalEmmh @0x939d7c
    auto SetPsnIDInternal(unsigned long); // _ZN7cNetID216SetPsnIDInternalEm @0x939d50
    auto SetXbuidInternal(char const*); // _ZN7cNetID216SetXbuidInternalEPKc @0x939d6c
    auto SetRailIDInternal(unsigned long); // _ZN7cNetID217SetRailIDInternalEm @0x939d34
    auto SetSteamIDInternal(unsigned long); // _ZN7cNetID218SetSteamIDInternalEm @0x939d18
    auto StringDecodeLegacyPSN(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&); // _ZN7cNetID221StringDecodeLegacyPSNERNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES6_ @0x93a484
    auto SetProductUserIDInternal(char const*); // _ZN7cNetID224SetProductUserIDInternalEPKc @0x9395dc
    auto Clear(); // _ZN7cNetID25ClearEv @0x939618
    auto operator=(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN7cNetID2aSERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x939544
    auto operator=(cNetID2 const&); // _ZN7cNetID2aSERKS_ @0x939638
};

struct alignas(8) tServerListing { // 2.3.1: POD, no vptr; default ctor 0x943404 zeroes 0x00-0x14f, dtor 0x943a18; sizeof 0x2d0 (copy ctor stride 0x9631a8-0x9631ac); alignas(8) keeps the 8B alignment supplied by the embedded cNetID2 values
    uint8_t strName[24]; // 2.3.1: JSON "name" (0x4ebc18) -> +0x00 at 0x9a223c-0x9a2240; dtor 0x943ad4 (recovered from baseline strName@0x28)
    uint8_t strAddr[24]; // 2.3.1: added @0x18; JSON "__addr" -> +0x18 at 0x9a1fd0, operator= 0x95eed8, dtor 0x943acc
    uint8_t strRow[24]; // 2.3.1: JSON "__rowId" -> +0x30 at 0x9a1ff4, operator= 0x95eea4 (shifted +0x20)
    uint8_t str_0x48[24]; // 0x48; operator= 0x95f0b0 targets +0x48; correspondence to baseline strIp unproven // 2.3.1: unverified
    uint8_t strSession[24]; // 2.3.1: operator= 0x95eef4 targets this+0x60 (shifted +0x08)
    uint8_t strHost[24]; // 2.3.1: operator= 0x95ef48 targets this+0x78 (shifted +0x08)
    uint8_t strDescription[24]; // 2.3.1: operator= 0x95ef10 targets this+0x90 (shifted +0x08)
    uint8_t strTags[24]; // 2.3.1: operator= 0x95f004 targets this+0xa8 (shifted +0x08)
    uint8_t strMode[24]; // 2.3.1: operator= 0x95f010 targets this+0xc0 (shifted +0x08)
    uint8_t strGameData[24]; // 2.3.1: operator= 0x95f01c targets this+0xd8 (shifted +0x08)
    uint8_t strWorldGenData[24]; // 2.3.1: operator= 0x95f034 targets this+0xf0 (shifted +0x08)
    uint8_t strPlayersData[24]; // 2.3.1: operator= 0x95f040 targets this+0x108 (shifted +0x08)
    uint8_t strSeason[24]; // 2.3.1: operator= 0x95f04c targets this+0x120 (shifted +0x08)
    uint8_t strIntention[24]; // 2.3.1: operator= 0x95f028 targets this+0x138 (shifted +0x08)
    uint8_t listModsInfo[24]; // 2.3.1: operator= 0x95ef2c targets this+0x150 (std::list assign, shifted +0x08)
    uint8_t UNKNOWN_0x168[24]; // 2.3.1: opaque 0x168-0x17f (baseline UNKNOWN_0x168 head; 0x943464 inits a tree header, 0x943a58-0x943a60 destroys map<string,tServerSecondaryInfo>) // 2.3.1: unverified
    uint16_t wPort; // 2.3.1: JSON "port" (0x4d65ab) -> 0x9a2194 strh [x19,#0x180]; operator= 0x95efdc/0x95efe8 (shifted +0x20)
    uint8_t pad_0x182[2]; // 2.3.1: unverified
    uint16_t wMaxConnections; // 0x184; JSON "maxconnections" 0x9a2174 strh; merged byte copy 0x95efec-0x95eff0
    uint16_t wConnected; // 0x186; JSON "connected" 0x9a2184 strh; same merged byte copy
    uint8_t UNKNOWN_0x188[24]; // 2.3.1: opaque 0x188-0x19f (baseline UNKNOWN_0x168 tail; independent scalars per 0x9a2174-0x9a2194 / 0x95ef78-0x95ef84) // 2.3.1: unverified
    cNetID2 netId; // 2.3.1: cNetID2 value 0x1a0-0x1df; Clear 0x943478-0x943484, operator= 0x95ef64/0x95efd8, copy ctor 0x9634a4
    cNetID2 steamclanid; // 2.3.1: added @0x1e0; second cNetID2; Clear 0x943488/0x94349c, operator= 0x95f064/0x95f068, StringDecode 0x9a21cc/0x9a21e8, copy ctor 0x9634c0
    uint32_t dwFlags_0x220; // 2.3.1: 0x95ef60 ldr / 0x95ef70 str; ctor 0x9434b8 stores 0xf
    uint8_t bFlag_0x224; // 2.3.1: 0x95ef6c ldrb / 0x95ef7c strb; ctor 0x9434b8 strh 0x100 initialises 0x224-0x225 (bFlag + first UNKNOWN byte)
    uint8_t UNKNOWN_0x225[11]; // 2.3.1: opaque 0x225-0x22f (baseline UNKNOWN_0x225 head) // 2.3.1: unverified
    cNetID2 ownernetid; // 2.3.1: added @0x230; third cNetID2; Clear 0x9434ac/0x9434cc, operator= 0x95efe4/0x95effc, dtor 0x943a38/0x943b08, copy ctor 0x9634e0
    uint8_t UNKNOWN_0x270[8]; // 2.3.1: opaque 0x270-0x277 (baseline UNKNOWN_0x225 tail) // 2.3.1: unverified
    uint16_t wField_0x278; // 2.3.1: resized 8->2 (was qwField_0x278); 0x95efb0 read / 0x95efc4 write
    uint8_t pad_0x27a[6]; // 2.3.1: unverified
    uint32_t dwField_0x280; // 2.3.1: resized 8->4 (was qwField_0x280); 0x95efb8 read / 0x95efcc write, 0x9a23e8 4B write
    uint8_t bField_0x284; // 2.3.1: 0x95efd0 writes a single byte at +0x284 // 2.3.1: unverified
    uint8_t UNKNOWN_0x285[11]; // 0x285-0x28f; copied by 0x95f06c-0x95f0a0 (internal semantics not decoded) // 2.3.1: unverified
    uint8_t strModsConfigData[24]; // 2.3.1: 24B string assigned at +0x290 (0x95f054-0x95f05c), dtor bounds 0x943a30/0x943af8; resized 40->24 (shifted +0x08)
    uint8_t UNKNOWN_0x2a8[8]; // 0x2a8-0x2af; copied by 0x95ef94/0x95efa4 (internal semantics not decoded) // 2.3.1: unverified
    uint8_t UNKNOWN_0x2b0[24]; // 2.3.1: 24B string assigned at +0x2b0 (0x95f078-0x95f0a4) // 2.3.1: unverified
    uint16_t wField_0x2c8; // 2.3.1: independent 2B copy at +0x2c8 (0x95f0a8-0x95f0b4) // 2.3.1: unverified
    uint8_t pad_0x2ca[6]; // 2.3.1: unverified
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Deserialize(json_t_TYPE const*); // _ZN14tServerListing11DeserializeEPK11json_t_TYPE @0x9a0ba4
    auto Deserialize(BitStream&, bool, bool); // _ZN14tServerListing11DeserializeERN6RakNet9BitStreamEbb @0x99f1c4
    auto SerializeSimple(BitStream&); // _ZN14tServerListing15SerializeSimpleERN6RakNet9BitStreamE @0x99e3f8
    auto DeserializeSimple(BitStream&); // _ZN14tServerListing17DeserializeSimpleERN6RakNet9BitStreamE @0x99e91c
    auto Serialize(BitStream&, bool); // _ZN14tServerListing9SerializeERN6RakNet9BitStreamEb @0x99ef8c
    auto operator=(tServerListing const&); // _ZN14tServerListingaSERKS_ @0x95ebc0
    auto operator==(tServerListing const&); // _ZN14tServerListingeqERKS_ @0x96a77c
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cNetworkRPCManager {
    void* pField_0x0; // ctor 0x0096e548: stp q0,q0,[x0] 32B 清零覆盖;非多态(无 vptr store)
    RPC4* pRPC4; // ctor 0x0096e5c4: str x20,[x19,#0x8](new(0x190) RPC4);随后向其注册 73 个 slot; retypeJ-D
    void* pSlotProcessor; // ctor 0x0096e5ac: str x20,[x19,#0x10](new(0x120),ctor 0x00e9b4d0)
    void* pSlotNames; // ctor 0x0096e564: str x0,[x22](new[](0x168)=73×8 槽数组,每槽 new(2)+{序号 u8,0});x22=this+0x18
    uint8_t UNKNOWN_0x20[8]; // ctor stur xzr @0x1d-0x24 部分清零;内部未建模
    cNetworkManager* pManager; // ctor 0x0096e544: str x1,[x0,#0x28](param);并转发给 RPC4+0x188; retypeJ-A: ctor 0x0096e544 stores param x1 @+0x28 and forwards to RPC4+0x188; every cNetworkRPCManager::Receive* member i
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    // [dropped: signature failed clang] auto ReceiveSay(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager10ReceiveSayEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x9711fc
    // [dropped: signature failed clang] auto ReceiveTalk(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager11ReceiveTalkEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x971680
    // [dropped: signature failed clang] auto ReceiveLuaRPC(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager13ReceiveLuaRPCEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x96eb00
    // [dropped: signature failed clang] auto OnReceiveLuaRPC(BitStream*, RakNet::Packet*, bool); // _ZN18cNetworkRPCManager15OnReceiveLuaRPCEPN6RakNet9BitStreamEPNS0_6PacketEb @0x975820
    // [dropped: signature failed clang] auto ReceiveAnnounce(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager15ReceiveAnnounceEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x9704f0
    // [dropped: signature failed clang] auto ReceiveDiceRoll(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager15ReceiveDiceRollEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x9709a0
    // [dropped: signature failed clang] auto ReceiveSlashCmd(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager15ReceiveSlashCmdEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x96fb50
    // [dropped: signature failed clang] auto ReceiveLuaModRPC(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager16ReceiveLuaModRPCEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x96eb18
    auto SendItemReceipts(BitStream*); // _ZN18cNetworkRPCManager16SendItemReceiptsEPN6RakNet9BitStreamE @0x97ca9c
    // [dropped: signature failed clang] auto ReceiveBanRequest(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager17ReceiveBanRequestEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x972094
    // [dropped: signature failed clang] auto ReceivePlayerLeft(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager17ReceivePlayerLeftEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x970050
    // [dropped: signature failed clang] auto ReceiveVoteFailed(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager17ReceiveVoteFailedEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x972f50
    // [dropped: signature failed clang] auto ReceiveVotePassed(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager17ReceiveVotePassedEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x972dc0
    // [dropped: signature failed clang] auto ReceiveKickRequest(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager18ReceiveKickRequestEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x971b00
    // [dropped: signature failed clang] auto ReceivePlayerDeath(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager18ReceivePlayerDeathEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x9702c0
    // [dropped: signature failed clang] auto ReceiveShardLuaRPC(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager18ReceiveShardLuaRPCEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x96eb58
    // [dropped: signature failed clang] auto ReceiveVoteRequest(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager18ReceiveVoteRequestEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x972b54
    auto UpdateRichPresence(char const*, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN18cNetworkRPCManager18UpdateRichPresenceEPKcRKNSt6__ndk112basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEE @0x97d444
    auto BroadcastVoteFailed(unsigned int, char const*); // _ZN18cNetworkRPCManager19BroadcastVoteFailedEjPKc @0x97c938
    auto BroadcastVotePassed(unsigned int, char const*); // _ZN18cNetworkRPCManager19BroadcastVotePassedEjPKc @0x97c7d4
    // [dropped: signature failed clang] auto ReceiveClientLuaRPC(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager19ReceiveClientLuaRPCEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x96eb30
    // [dropped: signature failed clang] auto ReceiveModOutOfDate(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager19ReceiveModOutOfDateEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x970688
    // [dropped: signature failed clang] auto ReceivePlayerJoined(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager19ReceivePlayerJoinedEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x96ff38
    // [dropped: signature failed clang] auto ReceiveSkinAnnounce(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager19ReceiveSkinAnnounceEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x97074c
    // [dropped: signature failed clang] auto ReceiveSpawnRequest(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager19ReceiveSpawnRequestEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x96f0b0
    // [dropped: signature failed clang] auto OnReceiveShardLuaRPC(BitStream*, RakNet::Packet*, bool); // _ZN18cNetworkRPCManager20OnReceiveShardLuaRPCEPN6RakNet9BitStreamEPNS0_6PacketEb @0x978440
    // [dropped: signature failed clang] auto ReceiveRemoteExecute(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager20ReceiveRemoteExecuteEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x96fc10
    // [dropped: signature failed clang] auto ReceiveResumeRequest(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager20ReceiveResumeRequestEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x96eb80
    // [dropped: signature failed clang] auto ReceiveResyncRequest(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager20ReceiveResyncRequestEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x96f93c
    // [dropped: signature failed clang] auto ReceiveSystemMessage(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager20ReceiveSystemMessageEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x971a3c
    // [dropped: signature failed clang] auto OnReceiveClientLuaRPC(BitStream*, RakNet::Packet*, bool); // _ZN18cNetworkRPCManager21OnReceiveClientLuaRPCEPN6RakNet9BitStreamEPNS0_6PacketEb @0x976f88
    auto ReceiveShardBroadcast(char, BitStream*); // _ZN18cNetworkRPCManager21ReceiveShardBroadcastEcPN6RakNet9BitStreamE @0x97480c
    // [dropped: signature failed clang] auto ReceiveShardLuaModRPC(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager21ReceiveShardLuaModRPCEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x96eb6c
    // [dropped: signature failed clang] auto ReceiveClientLuaModRPC(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager22ReceiveClientLuaModRPCEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x96eb44
    // [dropped: signature failed clang] auto ReceivePlayerResurrect(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager22ReceivePlayerResurrectEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x9703d8
    // [dropped: signature failed clang] auto ReceiveStopVoteRequest(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager22ReceiveStopVoteRequestEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x972a30
    // [dropped: signature failed clang] auto SpawnNewPlayerOnServer(char const*, char const*, char const*, char const*, char const*, char const*, std::__ndk1::map<cHashedString, cHashedString, std::__ndk1::less<cHashedString>, std::__ndk1::allocator<std::__ndk1::pair<cHashedString const, cHashedString> > > const&, unsigned int, cNetworkClientObject2*); // _ZN18cNetworkRPCManager22SpawnNewPlayerOnServerEPKcS1_S1_S1_S1_S1_RKNSt6__ndk13mapI13cHashedStringS4_NS2_4lessIS4_EENS2_9allocatorINS2_4pairIKS4_S4_EEEEEEjP21cNetworkClientObject2 @0x979e78
    // [dropped: signature failed clang] auto ReceiveStartVoteRequest(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager23ReceiveStartVoteRequestEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x972600
    // [dropped: signature failed clang] auto ReceiveUnverifiedReceipt(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager24ReceiveUnverifiedReceiptEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x9730e0
    // [dropped: signature failed clang] auto ReceiveWorldResetRequest(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager24ReceiveWorldResetRequestEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x96f9f8
    auto SendPresenceNotification(char const*, int, int, char const*); // _ZN18cNetworkRPCManager24SendPresenceNotificationEPKciiS1_ @0x97d25c
    auto SendProgressNotification(char const*, float, char const*); // _ZN18cNetworkRPCManager24SendProgressNotificationEPKcfS1_ @0x97d0ac
    // [dropped: signature failed clang] auto ReceivePlayingWithFriends(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager25ReceivePlayingWithFriendsEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x973d50
    // [dropped: signature failed clang] auto ReceiveResumeNotification(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager25ReceiveResumeNotificationEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x96f00c
    // [dropped: signature failed clang] auto ReceiveRichPresenceUpdate(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager25ReceiveRichPresenceUpdateEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x9734a0
    // [dropped: signature failed clang] auto ReceiveServerPauseRequest(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager25ReceiveServerPauseRequestEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x973e2c
    auto SendInventoryNotification(BitStream*, RakNetGUID const&); // _ZN18cNetworkRPCManager25SendInventoryNotificationEPN6RakNet9BitStreamERKNS0_10RakNetGUIDE @0x97caa8
    // [dropped: signature failed clang] auto ReceiveFrameAdvanceRequest(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager26ReceiveFrameAdvanceRequestEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x974198
    auto SendItemOpenedNotification(unsigned long const&); // _ZN18cNetworkRPCManager26SendItemOpenedNotificationERKm @0x97cc1c
    auto OnResumeRequestLoadComplete(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN18cNetworkRPCManager27OnResumeRequestLoadCompleteEbPKcS1_jjPv @0x979248
    // [dropped: signature failed clang] auto ReceivePresenceNotification(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager27ReceivePresenceNotificationEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x974320
    // [dropped: signature failed clang] auto ReceiveProgressNotification(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager27ReceiveProgressNotificationEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x9744ac
    auto SendAchievementNotification(cHashedString const&, char const*); // _ZN18cNetworkRPCManager27SendAchievementNotificationERK13cHashedStringPKc @0x97ccc0
    // [dropped: signature failed clang] auto ReceiveInventoryNotification(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager28ReceiveInventoryNotificationEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x9730fc
    // [dropped: signature failed clang] auto ReceiveLobbyCharacterRequest(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager28ReceiveLobbyCharacterRequestEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x9736d0
    // [dropped: signature failed clang] auto ReceiveItemOpenedNotification(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager29ReceiveItemOpenedNotificationEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x973118
    // [dropped: signature failed clang] auto ReceiveServerAutoPauseRequest(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager29ReceiveServerAutoPauseRequestEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x9740a0
    // [dropped: signature failed clang] auto ReceiveAchievementNotification(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager30ReceiveAchievementNotificationEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x9733a4
    auto SpawnSeamlessPlayerReplacement(char const*, char const*, char const*, char const*, char const*, char const*, cNetworkClientObject2*); // _ZN18cNetworkRPCManager30SpawnSeamlessPlayerReplacementEPKcS1_S1_S1_S1_S1_P21cNetworkClientObject2 @0x97a830
    // [dropped: signature failed clang] auto ReceiveDisableLoadingProtection(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager31ReceiveDisableLoadingProtectionEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x974298
    auto SendAchievementProgressNotification(cHashedString const&, char const*, int); // _ZN18cNetworkRPCManager35SendAchievementProgressNotificationERK13cHashedStringPKci @0x97ce98
    // [dropped: signature failed clang] auto ReceiveAchievementProgressNotification(BitStream*, RakNet::Packet*, cNetworkManager*); // _ZN18cNetworkRPCManager38ReceiveAchievementProgressNotificationEPN6RakNet9BitStreamEPNS0_6PacketEP15cNetworkManager @0x9745c8
    auto Ban(char const*, float const*); // _ZN18cNetworkRPCManager3BanEPKcPKf @0x97c5bc
    auto Kick(char const*, float); // _ZN18cNetworkRPCManager4KickEPKcf @0x97c4f0
    auto Vote(unsigned char); // _ZN18cNetworkRPCManager4VoteEh @0x97c760
    auto StopVote(); // _ZN18cNetworkRPCManager8StopVoteEv @0x97c754
    auto StartVote(unsigned int, char const*); // _ZN18cNetworkRPCManager9StartVoteEjPKc @0x97c67c
};

// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct cSteamPunchthrough { // MISSING_ON_ANDROID: never instantiated in this build; flat C form kept
    void* pVtable; // -> vtable_cSteamPunchthrough; retypeJ-B: _ZTV19cMobilePunchthrough @0xed0410 keyed cSteamPunchthrough (vtables_done)
    int32_t nCallbackId;
    RakPeerInterface* pRakPeer; // retypeJ-D: name prior: pRakPeer == RakPeerInterface (vtable_RakPeerInterface in types_android.h); no ctor evidence in hin
    uint8_t pCcallResult[32];
    void* pVecPendingClanGUID_begin;
    int32_t nVecPendingClanGUID_end;
    int32_t nVecPendingClanGUID_cap;
    cSteamPunchthroughPlugin* pPlugin; // retypeJ-D: name prior: pPlugin == punchthrough plugin of this (cMobilePunchthrough owns cMobilePunchthroughPlugin); cStea
    uint8_t p_gap_0x3c[1];
    uint8_t bIsSteamGameServer;
    uint8_t bGameConnectionInitiated;
    int32_t nAuthTargetIP;
    uint16_t wAuthTargetPort;
};

struct cNetworkConnection : public Connection_RM3 {
    uint64_t qwField_0x2e8; // AllocConnection 0x0097eb70: *(pCVar1+0x2e8)=uVar2
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cNetworkConnection(); // dtor D2 0x9801dc / D0 next slot
    virtual __ret AllocReplica(BitStream*, ReplicaManager3*); // _ZN18cNetworkConnection12AllocReplicaEPN6RakNet9BitStreamEPNS0_15ReplicaManager3E @0x97ef34
    virtual __ret QueryGroupDownloadMessages() const; // _ZNK18cNetworkConnection26QueryGroupDownloadMessagesEv @0x980210
    virtual __ret QueryConstructionMode() const; // _ZNK18cNetworkConnection21QueryConstructionModeEv @0x9801c0
    // [dropped: signature failed clang] virtual __ret QueryReplicaList(DataStructures::List<Replica3*>&, DataStructures::List<Replica3*>&); // _ZN18cNetworkConnection16QueryReplicaListERN14DataStructures4ListIPN6RakNet8Replica3EEES6_ @0x97f3f8
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto GetClientIndex(cNetworkClientObject2*); // _ZN18cNetworkConnection14GetClientIndexEP21cNetworkClientObject2 @0x97f3cc
    auto AllocEntityReplica(BitStream*, ReplicaManager3*); // _ZN18cNetworkConnection18AllocEntityReplicaEPN6RakNet9BitStreamEPNS0_15ReplicaManager3E @0x97f068
    auto AllocClientObjectReplica2(BitStream*, ReplicaManager3*); // _ZN18cNetworkConnection25AllocClientObjectReplica2EPN6RakNet9BitStreamEPNS0_15ReplicaManager3E @0x97f2ac
};

// ---------------------------------------------------------------------------
// Net / RakNet
// ---------------------------------------------------------------------------
struct ReplicaManager3 {
    uint8_t pluginBase[16]; // PluginInterface2 base
    uint64_t qwUnknown_0x10;
    uint8_t qwTimers[8]; // str d0 @0x18
    uint8_t bAutoCreateConnections; // strb 0
    uint8_t pad_0x21[3];
    uint32_t dwField_0x24; // str wzr
    uint8_t bAutoDestroyConnections; // strb 0
    uint8_t UNKNOWN_0x29[39]; // ctor zero q1s 0x30..0x59 + tail
    uint8_t proDefaultSend[16]; // str xzr @0x78? — region 0x50..0x7f ctor-zeroed + xzr@0x78
    uint8_t qwTimers2[16]; // str q0 @0x60
    uint16_t wFlags_0x70; // strh 0x101
    uint8_t pad_0x72[22];
    uint8_t pWorldsArray[2040]; // memset 0x7f8 = 255 ptr slots
    RakNetList worldsList;
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cNetworkReplica {
    Replica3 base; // phaseO: RTTI _ZTI15cNetworkReplica base RakNet::Replica3@0; inlined ctors of ALL users (cNetworkComponent 0x007e4b08 / cNetworkTileRegion 0x00982e90 / cNetworkClientObject2 0x0093a5fc) call Replica3 ctor 0x00a572a0 directly and place derived fields at 0x190 — NO own data members; old 0x190-0x1c0 fields belonged to the derived classes
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto UnregisterWithReplicaManager(cNetworkManager&); // _ZN15cNetworkReplica28UnregisterWithReplicaManagerER15cNetworkManager @0x97d7a4
};

struct cNetworkReplicaManager {
    ReplicaManager3 base;
    cGame* pField_0x890; // str x20(param); retypeJ-C
    uint32_t dwField_0x898;
    uint16_t wField_0x89c;
    uint8_t pad_0x89e[2];
    uint32_t dwFrameCounter;
    uint8_t pad_0x8a4[4];
    uint8_t replicaStateArrays[7704]; // 0x50-stride per-slot records; ctor bytes@0x1020-base step 0x28, q0s @0x1e60..0x2630 step 0x50, bytes @0x2038-base step 0x28 — covers 0x8a8..0x26bf
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto RemoveFromLists(Replica3*); // _ZN22cNetworkReplicaManager15RemoveFromListsEPN6RakNet8Replica3E @0x97df38
    auto GetEntitiesAwake(int); // _ZN22cNetworkReplicaManager16GetEntitiesAwakeEi @0x97e280
    auto CleanupConnection(unsigned long); // _ZN22cNetworkReplicaManager17CleanupConnectionEm @0x97db18
    // [dropped: signature failed clang] auto OnClosedConnection(SystemAddress const&, RakNetGUID, RakNet::PI2_LostConnectionReason); // _ZN22cNetworkReplicaManager18OnClosedConnectionERKN6RakNet13SystemAddressENS0_10RakNetGUIDENS0_24PI2_LostConnectionReasonE @0x97e8b8
    auto SetAwakeForConnection(Replica3*, int); // _ZN22cNetworkReplicaManager21SetAwakeForConnectionEPN6RakNet8Replica3Ei @0x97dab8
    auto SetAsleepForConnection(Replica3*, int); // _ZN22cNetworkReplicaManager22SetAsleepForConnectionEPN6RakNet8Replica3Ei @0x97d9a4
    auto SetAutoSerializePerTicks(unsigned char); // _ZN22cNetworkReplicaManager24SetAutoSerializePerTicksEh @0x97e2a8
    auto GetEntitiesPotentialAwake(int); // _ZN22cNetworkReplicaManager25GetEntitiesPotentialAwakeEi @0x97e270
    auto GetEntitiesConstructedRemotely(int); // _ZN22cNetworkReplicaManager30GetEntitiesConstructedRemotelyEi @0x97e294
    auto Tick(); // _ZN22cNetworkReplicaManager4TickEv @0x97e2c0
    auto Update(); // _ZN22cNetworkReplicaManager6UpdateEv @0x97e82c
    auto SetAsleep(cNetworkReplica*, unsigned long, unsigned long); // _ZN22cNetworkReplicaManager9SetAsleepEP15cNetworkReplicamm @0x97d7ec
};

struct cNetworkTileRegion {
    cNetworkReplica base; // ctor 0x00982eb4: bl 0x00e9bff0(cNetworkReplica C2)于 this;Phase E 已证 cNetworkReplica=0x1c0
    cNetworkManager* pNetworkManager; // ctor 0x00982ec8: str xzr,[x19,#0x190]; retypeJ-D
    uint16_t wField_0x198; // ctor 0x00982eb8: strh wzr,[x19,#0x198]
    uint8_t pad_0x19a[2]; // merge gap-fill
    uint32_t nRegionIndex; // ctor 0x00982ed0: str w21(w1 param),[x19,#0x19c]
    uint32_t nRegionIndexY; // ctor 0x00982ed4: str w20(w2 param),[x19,#0x1a0]
    uint8_t pad_0x1a4[4]; // merge gap-fill
    TileGrid* pTileGrid; // ctor 0x00982f00: stp x9,x23,[x19,#0x1a8](x9=[x23+0x120]); retypeJ-D
    MapComponent* pMapComponent; // 同上 stp 高位 x23(param3); retypeJ-D
    void* pTileData; // ctor 0x00982f60: str x0,[x19,#0x1b8](new[](0x200),0xff 填充 64×qword)
    uint8_t bFlag_0x1c0; // ctor 0x00982ef0: strb w9(=1),[x19,#0x1c0]
    uint8_t p_pad[3]; // 对齐填充
    uint32_t dwFlag_0x1c4; // ctor 0x00982ef4: str w9(=1),[x19,#0x1c4]
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Deserialize(DeserializeParameters*); // _ZN18cNetworkTileRegion11DeserializeEPN6RakNet21DeserializeParametersE @0x98356c
    auto ReadTypeData(BitStream*); // _ZN18cNetworkTileRegion12ReadTypeDataEPN6RakNet9BitStreamE @0x983820
    auto StopTracking(RakNetGUID const&); // _ZN18cNetworkTileRegion12StopTrackingERKN6RakNet10RakNetGUIDE @0x9839cc
    auto WriteTypeData(BitStream*); // _ZN18cNetworkTileRegion13WriteTypeDataEPN6RakNet9BitStreamE @0x98342c
    auto DeallocReplica(Connection_RM3*); // _ZN18cNetworkTileRegion14DeallocReplicaEPN6RakNet14Connection_RM3E @0x9839bc
    auto QueryConstruction(Connection_RM3*, ReplicaManager3*); // _ZN18cNetworkTileRegion17QueryConstructionEPN6RakNet14Connection_RM3EPNS0_15ReplicaManager3E @0x983894
    auto QuerySerialization(Connection_RM3*); // _ZN18cNetworkTileRegion18QuerySerializationEPN6RakNet14Connection_RM3E @0x983988
    auto SerializeConstruction(BitStream*, Connection_RM3*); // _ZN18cNetworkTileRegion21SerializeConstructionEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x983178
    auto DeserializeConstruction(BitStream*, Connection_RM3*); // _ZN18cNetworkTileRegion23DeserializeConstructionEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x9831cc
    auto QueryRemoteConstruction(Connection_RM3*); // _ZN18cNetworkTileRegion23QueryRemoteConstructionEPN6RakNet14Connection_RM3E @0x983900
    auto SerializeConstructionExisting(BitStream*, Connection_RM3*); // _ZN18cNetworkTileRegion29SerializeConstructionExistingEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x98322c
    auto DeserializeConstructionExisting(BitStream*, Connection_RM3*); // _ZN18cNetworkTileRegion31DeserializeConstructionExistingEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x983230
    auto NotifyReplicaOfMessageDeliveryStatus(RakNetGUID, unsigned int, bool); // _ZN18cNetworkTileRegion36NotifyReplicaOfMessageDeliveryStatusEN6RakNet10RakNetGUIDEjb @0x9839f4
    auto SerializeConstructionRequestAccepted(BitStream*, Connection_RM3*); // _ZN18cNetworkTileRegion36SerializeConstructionRequestAcceptedEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x9839e4
    auto SerializeConstructionRequestRejected(BitStream*, Connection_RM3*); // _ZN18cNetworkTileRegion36SerializeConstructionRequestRejectedEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x9839ec
    auto DeserializeConstructionRequestAccepted(BitStream*, Connection_RM3*); // _ZN18cNetworkTileRegion38DeserializeConstructionRequestAcceptedEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x9839e8
    auto DeserializeConstructionRequestRejected(BitStream*, Connection_RM3*); // _ZN18cNetworkTileRegion38DeserializeConstructionRequestRejectedEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x9839f0
    auto IsRetired(); // _ZN18cNetworkTileRegion9IsRetiredEv @0x9839d0
    auto Serialize(SerializeParameters*); // _ZN18cNetworkTileRegion9SerializeEPN6RakNet19SerializeParametersE @0x983234
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct alignas(8) cPlayerListingData {
    uint8_t strName[24]; // 0x00; ctor 0x999fe8/0x999fec clears 24B; move ctor 0x7f6908-0x7f6910 copies q0+x8
    uint8_t netId[64]; // 0x18; cNetID2 resized 0x2c->0x40 (Clear 0x999fe0; string at +0x28, 0x9393b4)
    uint8_t rakStr[8]; // 0x58; RakNet::RakString ctor 0x999ffc/0x99a000 at +0x58; 8B (prefab region begins +0x60)
    uint32_t hashPrefab; // 0x60; SetPrefab setter 0x99a970 (was dwHash0)
    uint32_t hashLobbyCharacter; // 0x64; SetLobbyCharacter setter 0x99a994 (was dwHash1)
    uint32_t dwColour; // 0x68; SetColour 0x99a9b8
    uint8_t userFlags; // 0x6c; SetUserFlags 0x99a9d8; 2.3.1 added
    uint8_t performance; // 0x6d; SetPerformance 0x99aa18; 2.3.1 added
    uint16_t playerAge; // 0x6e; SetPlayerAge 0x99aa48; 2.3.1 added
    uint8_t isServerAdmin; // 0x70; SetIsServerAdmin 0x99aa6c; 2.3.1 added
    uint8_t pad_0x71[3]; // 0x71; 2.3.1: pad unverified (next anchor +0x74)
    uint32_t hashSkinBase; // 0x74; SetSkinBase 0x99aa90 (was hashSkin3)
    uint32_t hashSkinBody; // 0x78; SetSkinBody 0x99aab4 (was hashPrefab; name attribution was wrong)
    uint32_t hashSkinHand; // 0x7c; SetSkinHand 0x99aad8 (was field_0x7c)
    uint32_t hashSkinLegs; // 0x80; SetSkinLegs 0x99aafc (was hashSkin1)
    uint32_t hashSkinFeet; // 0x84; SetSkinFeet 0x99ab20 (was dwHashSkin4)
    uint8_t vecEquips[24]; // 0x88; begin/end/cap 0x88/0x90/0x98; move ctor 0x7f6990/0x7f6998; element valid byte +4 (0x99ac88)
    uint8_t vecVanityItems[24]; // 0xa0; begin/end/cap; SetVanityItems 0x99acfc uses +0xa0; move ctor 0x7f69ac-0x7f69c8
    uint16_t eventLevel; // 0xb8; SetEventLevel 0x99acdc; 2.3.1 added
    uint8_t pad_0xba[2]; // 0xba; 2.3.1: pad unverified
    uint32_t skillSelection; // 0xbc; SetSkillSelection 0x99ad58 low half of stp w1,w8
    uint32_t dirtyFlags; // 0xc0; high half of same stp; SetNetID 0x99a948 also writes this slot
    uint8_t pad_0xc4[4]; // 0xc4..0xc7: 8B tail alignment; no direct access // 2.3.1: unverified
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ClearEquips(); // _ZN18cPlayerListingData11ClearEquipsEv @0x999b1c
    auto Deserialize(BitStream&, unsigned int); // _ZN18cPlayerListingData11DeserializeERN6RakNet9BitStreamEj @0x99a3c0
    auto SetSkinBase(cHashedString const&); // _ZN18cPlayerListingData11SetSkinBaseERK13cHashedString @0x999978
    auto SetSkinBody(cHashedString const&); // _ZN18cPlayerListingData11SetSkinBodyERK13cHashedString @0x99999c
    auto SetSkinFeet(cHashedString const&); // _ZN18cPlayerListingData11SetSkinFeetERK13cHashedString @0x999a08
    auto SetSkinHand(cHashedString const&); // _ZN18cPlayerListingData11SetSkinHandERK13cHashedString @0x9999c0
    auto SetSkinLegs(cHashedString const&); // _ZN18cPlayerListingData11SetSkinLegsERK13cHashedString @0x9999e4
    auto SetFromOther(cPlayerListingData const&); // _ZN18cPlayerListingData12SetFromOtherERKS_ @0x999088
    auto SetPlayerAge(unsigned short); // _ZN18cPlayerListingData12SetPlayerAgeEt @0x999924
    auto SetUserFlags(unsigned char); // _ZN18cPlayerListingData12SetUserFlagsEh @0x9998c4
    auto SetEventLevel(unsigned short); // _ZN18cPlayerListingData13SetEventLevelEt @0x999bc8
    auto SetPerformance(signed char); // _ZN18cPlayerListingData14SetPerformanceEa @0x9998e4
    auto SetVanityItems(std::__ndk1::vector<cHashedString, std::__ndk1::allocator<cHashedString> > const&); // _ZN18cPlayerListingData14SetVanityItemsERKNSt6__ndk16vectorI13cHashedStringNS0_9allocatorIS2_EEEE @0x999be8
    auto ClearVanityItems(); // _ZN18cPlayerListingData16ClearVanityItemsEv @0x999c28
    auto SetIsServerAdmin(bool); // _ZN18cPlayerListingData16SetIsServerAdminEb @0x999954
    auto SetLobbyCharacter(cHashedString const&); // _ZN18cPlayerListingData17SetLobbyCharacterERK13cHashedString @0x99987c
    auto SetSkillSelection(unsigned int); // _ZN18cPlayerListingData17SetSkillSelectionEj @0x999c40
    auto SetDirtyForClientTable(); // _ZN18cPlayerListingData22SetDirtyForClientTableEv @0x99b450
    auto DeserializeForClientTable(BitStream&); // _ZN18cPlayerListingData25DeserializeForClientTableERN6RakNet9BitStreamE @0x99ae74
    auto DeserializeForClusterListing(BitStream&); // _ZN18cPlayerListingData28DeserializeForClusterListingERN6RakNet9BitStreamE @0x99a3b8
    auto SetName(char const*); // _ZN18cPlayerListingData7SetNameEPKc @0x9997a0
    auto SetClean(); // _ZN18cPlayerListingData8SetCleanEv @0x99b3e0
    auto SetEquip(unsigned char, cHashedString const&); // _ZN18cPlayerListingData8SetEquipEhRK13cHashedString @0x999a60
    auto SetNetID(cNetID2 const&); // _ZN18cPlayerListingData8SetNetIDERK7cNetID2 @0x9997f4
    auto SetColour(Colour const&); // _ZN18cPlayerListingData9SetColourERK6Colour @0x9998a0
    auto SetPrefab(cHashedString const&); // _ZN18cPlayerListingData9SetPrefabERK13cHashedString @0x999858
    auto operator=(cPlayerListingData&&); // _ZN18cPlayerListingDataaSEOS_ @0x8053c4
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cNetworkClientObject2 {
    cNetworkReplica base; // 2.3.1: ctor 0x93a38c calls Replica3 ctor 0x93a3ac bl 0xf92f40 (cNetworkReplica inlined, no own fields); own fields from 0x190
    uint64_t qwField_0x190; // 2.3.1: 0x93a3bc str xzr,[x19,#0x190]
    uint16_t wField_0x198; // 2.3.1: 0x93a3c0 strh wzr,[x19,#0x198]; second byte 0x93a4f8 strb w8,[x19,#0x199], dtor 0x93a778 ldrb
    uint8_t UNKNOWN_0x19a[6]; // 2.3.1: ctor leaves 0x19a-0x19f unwritten // 2.3.1: unverified
    uint8_t qwField_0x1a0[16]; // 2.3.1: 0x93a3d4 str q0,[x19,#0x1a0] (16B param copy)
    uint8_t qwField_0x1b0[16]; // 2.3.1: 0x93a3d0 stp xzr,xzr,[x19,#0x1b0]
    cPlayerListingData listing; // 2.3.1: 0x93a3b4 add x20,x19,#0x1c0 + 0x93a3dc bl 0xf9ca10 (cPlayerListingData ctor)
    uint8_t qwField_0x288[8]; // 2.3.1: 0x93a3ec clears 32B region first slot, 0x93a580 str x22,[x23]; dtor 0x93a7c0 ldr x0,[x19,#0x288]
    uint8_t UNKNOWN_0x290[24]; // 2.3.1: same stp q0 covers 0x290-0x2a7
    uint8_t timer[8]; // 2.3.1: 0x93a3e8 add x0,x19,#0x2a8 + 0x93a3f0 bl 0xf8b100 (Timer ctor)
    uint8_t UNKNOWN_0x2b0[8]; // 2.3.1: ctor leaves 0x2b0-0x2b7 unwritten // 2.3.1: unverified
    uint32_t dwField_0x2b8; // 2.3.1: 0x93a3f8 str wzr,[x19,#0x2b8]
    uint8_t pad_0x2bc; // 2.3.1: unverified
    uint8_t bFlag_0x2bd; // 2.3.1: 0x93a400 strb wzr,[x19,#0x2bd]
    uint8_t pad_0x2be[2]; // 2.3.1: unverified
    uint8_t qwField_0x2c0[8]; // 2.3.1: 0x93a414 str q0,[x19,#0x2c0] (16B zero 0x2c0-0x2cf)
    uint8_t qwField_0x2c8[8]; // 2.3.1: same q0 covers 0x2c8
    uint16_t wField_0x2d0; // 2.3.1: 0x93a408 strh w8(0xff),[x19,#0x2d0]
    uint8_t bFlag_0x2d2; // 2.3.1: 0x93a418 strb w8(0x7f),[x19,#0x2d2]
    uint8_t pad_0x2d3[9]; // 2.3.1: 0x93a42c/0x93a430 zero 0x2d3-0x2d9; 0x93a6ec ldrb w12,[x19,#0x2d3] shows first byte used, rest unproven // 2.3.1: unverified
    uint32_t dwField_0x2dc; // 2.3.1: 0x93a404 str wzr,[x19,#0x2dc]
    uint16_t wField_0x2e0; // 2.3.1: 0x93a410 strh wzr,[x19,#0x2e0]
    uint8_t pad_0x2e2[6]; // 2.3.1: unverified
    void* pNew50; // 2.3.1: 0x93a444 str x0,[x19,#0x2e8] x0=new(0x50)
    void* pField_0x2f0; // 2.3.1: 0x93a45c str x8,[x19,#0x2f0] x8=obj+0x50
    void* pField_0x2f8; // 2.3.1: 0x93a44c str x8,[x19,#0x2f8]
    uint8_t UNKNOWN_0x300[8]; // 2.3.1: 0x93a460 str xzr,[x19,#0x300]
    uint8_t UNKNOWN_0x308[8]; // 2.3.1: 0x93a448 str xzr,[x19,#0x308]
    uint8_t UNKNOWN_0x310[8]; // 2.3.1: 0x93a464 strb wzr,[x19,#0x310]
    uint8_t UNKNOWN_0x318[8]; // 2.3.1: 0x93a468 strb wzr,[x19,#0x318]
    void* pBuffer_begin; // 2.3.1: added @0x320; 0x93a478-0x93a488 alloc 0x28 and store result @0x320; dtor 0x93a7d4-0x93a7e0 reads it to free
    void* pBuffer_end; // 2.3.1: added @0x328; 0x93a498 str x8,[x19,#0x328] (alloc+0x28); dtor 0x93a7dc resets it to begin
    void* pBuffer_cap; // 2.3.1: added @0x330; 0x93a490 str x8,[x19,#0x330] (alloc+0x28)
    uint8_t UNKNOWN_0x338[8]; // 2.3.1: added @0x338; 0x93a4a0 str xzr,[x19,#0x338], semantics unknown
    uint8_t UNKNOWN_0x340[8]; // 2.3.1: added @0x340; 0x93a49c str xzr,[x19,#0x340], semantics unknown
    uint8_t UNKNOWN_0x348[1]; // 2.3.1: added @0x348; 0x93a4a4 strb wzr,[x19,#0x348], semantics unknown
    uint8_t UNKNOWN_0x349[7]; // 2.3.1: 0x349-0x34f no direct access, not classified as filler // 2.3.1: unverified
    uint8_t UNKNOWN_0x350[1]; // 2.3.1: added @0x350; 0x93a4a8 strb wzr,[x19,#0x350], semantics unknown
    uint8_t UNKNOWN_0x351[7]; // 2.3.1: 0x351-0x357 no direct access, not classified as filler // 2.3.1: unverified
    void* pNetworkManager; // 2.3.1: moved from hpp 0x320 to 0x358; 0x93a4ac str x22,[x19,#0x358] then 0x93a4b8 calls NotifyNetworkClientAdded, dtor 0x93a6b0 reads it; object ends 0x360
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Deserialize(DeserializeParameters*); // _ZN21cNetworkClientObject211DeserializeEPN6RakNet21DeserializeParametersE @0x93b33c
    auto SetIsOnMyLAN(bool); // _ZN21cNetworkClientObject212SetIsOnMyLANEb @0x93ade0
    auto StopTracking(RakNetGUID const&); // _ZN21cNetworkClientObject212StopTrackingERKN6RakNet10RakNetGUIDE @0x93bacc
    auto ClearImmigrant(); // _ZN21cNetworkClientObject214ClearImmigrantEv @0x93ae08
    auto DeallocReplica(Connection_RM3*); // _ZN21cNetworkClientObject214DeallocReplicaEPN6RakNet14Connection_RM3E @0x93bac0
    auto ResetIdleTimer(); // _ZN21cNetworkClientObject214ResetIdleTimerEv @0x93b450
    auto SetIsImmigrant(bool); // _ZN21cNetworkClientObject214SetIsImmigrantEb @0x93adf4
    auto UpdateNetStats(); // _ZN21cNetworkClientObject214UpdateNetStatsEv @0x93b540
    auto SetAuthenticated(); // _ZN21cNetworkClientObject216SetAuthenticatedEv @0x93ae10
    auto SetIsServerAdmin(bool); // _ZN21cNetworkClientObject216SetIsServerAdminEb @0x93adc8
    auto QueryConstruction(Connection_RM3*, ReplicaManager3*); // _ZN21cNetworkClientObject217QueryConstructionEPN6RakNet14Connection_RM3EPNS0_15ReplicaManager3E @0x93b344
    auto QuerySerialization(Connection_RM3*); // _ZN21cNetworkClientObject218QuerySerializationEPN6RakNet14Connection_RM3E @0x93b38c
    auto SerializeDestruction(BitStream*, Connection_RM3*); // _ZN21cNetworkClientObject220SerializeDestructionEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x93bae4
    auto SerializeConstruction(BitStream*, Connection_RM3*); // _ZN21cNetworkClientObject221SerializeConstructionEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x93ae20
    auto DeserializeDestruction(BitStream*, Connection_RM3*); // _ZN21cNetworkClientObject222DeserializeDestructionEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x93bae8
    auto DeserializeConstruction(BitStream*, Connection_RM3*); // _ZN21cNetworkClientObject223DeserializeConstructionEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x93af58
    auto QueryRemoteConstruction(Connection_RM3*); // _ZN21cNetworkClientObject223QueryRemoteConstructionEPN6RakNet14Connection_RM3E @0x93b378
    auto UpdateServerPerformance(); // _ZN21cNetworkClientObject223UpdateServerPerformanceEv @0x93b254
    auto OnUserReplicaPostSerializeTick(); // _ZN21cNetworkClientObject230OnUserReplicaPostSerializeTickEv @0x93b3a0
    auto NotifyReplicaOfMessageDeliveryStatus(RakNetGUID, unsigned int, bool); // _ZN21cNetworkClientObject236NotifyReplicaOfMessageDeliveryStatusEN6RakNet10RakNetGUIDEjb @0x93bb00
    auto SerializeConstructionRequestAccepted(BitStream*, Connection_RM3*); // _ZN21cNetworkClientObject236SerializeConstructionRequestAcceptedEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x93baf0
    auto SerializeConstructionRequestRejected(BitStream*, Connection_RM3*); // _ZN21cNetworkClientObject236SerializeConstructionRequestRejectedEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x93baf8
    auto DeserializeConstructionRequestAccepted(BitStream*, Connection_RM3*); // _ZN21cNetworkClientObject238DeserializeConstructionRequestAcceptedEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x93baf4
    auto DeserializeConstructionRequestRejected(BitStream*, Connection_RM3*); // _ZN21cNetworkClientObject238DeserializeConstructionRequestRejectedEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x93bafc
    auto Restart(); // _ZN21cNetworkClientObject27RestartEv @0x93abcc
    auto SetName(char const*); // _ZN21cNetworkClientObject27SetNameEPKc @0x93ace0
    auto SetNetID(cNetID2 const&); // _ZN21cNetworkClientObject28SetNetIDERK7cNetID2 @0x93adb0
    auto IsRetired(); // _ZN21cNetworkClientObject29IsRetiredEv @0x93bad0
    auto Serialize(SerializeParameters*); // _ZN21cNetworkClientObject29SerializeEPN6RakNet19SerializeParametersE @0x93b2c8
    auto SetPaused(bool); // _ZN21cNetworkClientObject29SetPausedEb @0x93b47c
    auto SetPlayer(cNetworkComponent*); // _ZN21cNetworkClientObject29SetPlayerEP17cNetworkComponent @0x93aa8c
    auto SetUserID(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool); // _ZN21cNetworkClientObject29SetUserIDERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEb @0x93acf8
};

struct MyMotionState : public btMotionState { // sizeof 0x50; OnSetEntity 0x7e3b28: operator new(0x50) (ELF 0x6e3b9c)
    cTransformComponent* mTrans; // @0x08; OnSetEntity 0x7e3b28 stores entity+0x180 ("mTrans"); setWorldTransform 0x7e6ec8 null-checks it and calls cTransformComponent::SetPosition
    uint8_t mGraphicsWorldTrans[64]; // @0x10..0x4f btTransform (m_basis 0x10..0x3f, m_origin 0x40..0x4b, pad 0x4c..0x4f); getWorldTransform 0x7e6ea4 copies 64B from this+0x10; OnSetEntity inits identity + entity position
    // --- virtuals (vtable slot order; Phase H); _ZTV13MyMotionState 0x00fc4710, address point 0x00fc4720 ---
    virtual ~MyMotionState(); // slot0 complete D1 aliased to btMotionState D2 0x007c5ed8; slot1 deleting D0 0x007e6ea0
    virtual __ret getWorldTransform(btTransform&) const; // _ZNK13MyMotionState17getWorldTransformER11btTransform @0x7e6ea4 (ELF 0x6e6ea4)
    virtual __ret setWorldTransform(btTransform const&); // _ZN13MyMotionState17setWorldTransformERK11btTransform @0x7e6ec8 (ELF 0x6e6ec8)
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
struct SimplexNoise : public cSingleton<SimplexNoise> {
    int32_t pPerm[256]; // 0x8e73a0 ctor: memcpy(this+0x8, 0x545de0, 0x400) - 256 int32 permutation values (0x8..0x407); 0x8e7430/0x8e7438 ldrsw
    int32_t pPermMod12[256]; // 0x8e73e0 ctor: memcpy(this+0x408, 0x545de0, 0x400) - second table, same source (0x408..0x807); hpp old name kept, use unverified
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~SimplexNoise(); // dtor D1 0x8e770c / D0 0x8e7710
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cCameraInfo {
    uint8_t vPos[12]; // 2.3.1: @0x00; 0x86ffc4/0x86ffd4/0x86ffe4 ldr s0,[x0]/[x0,#0x4]/[x0,#0x8]; 0x870008 str x10,[x0] writes back
    uint8_t vDir[12]; // 2.3.1: @0x0c; 0x87002c ldr s0,[x8,#0xc]!, 0x870038 ldr s0,[x19,#0x10], 0x870048 ldr s0,[x19,#0x14]; 0x870060/0x870064 write back
    uint8_t vUp[12]; // 2.3.1: @0x18; 0x8700b0 ldr s0,[x8,#0x18]!, 0x8700bc ldr s0,[x0,#0x1c], 0x8700cc ldr s0,[x0,#0x20]
    uint8_t vScreenSize[8]; // 2.3.1: @0x24; 0x870100 ldp s1,s2,[x0,#0x24], 0x87011c stur x9,[x0,#0x24]
    uint8_t vViewportSize[8]; // 2.3.1: added @0x2c; SetViewportSize 0x87012c ldp s1,s2,[x0,#0x2c], 0x870148 stur x9,[x0,#0x2c]
    float flFov; // 2.3.1: @0x34; 0x870154 ldr s1,[x0,#0x34] + 0x870164 str s0,[x0,#0x34]
    float flHeading; // 2.3.1: @0x38; SetDir 0x870068/0x87006c read dir.z/dir.x, 0x870070 atan2f, 0x87008c convert+180, 0x870098 str s0,[x19,#0x38]
    float flMinDist; // 2.3.1: @0x3c; 0x870174 ldr s1,[x0,#0x3c] + 0x870184 str s0,[x0,#0x3c]
    float flMaxDist; // 2.3.1: @0x40; 0x870194 ldr s1,[x0,#0x40] + 0x8701a4 str s0,[x0,#0x40]
    float flField_0x44; // 2.3.1: added @0x44; SetCorrection param1 0x8706cc str s0,[x0,#0x44]
    float flField_0x48; // 2.3.1: added @0x48; SetCorrection param2 0x8706d0 str s1,[x0,#0x48]
    uint8_t mViewMatrix[64]; // 2.3.1: @0x4c..0x8b; 0x86fef0 stur q0,[x19,#0x4c], 0x86fef8 stur q1,[x19,#0x5c], 0x86ff04 stur q2,[x19,#0x6c], 0x86ff0c stur q0,[x19,#0x7c]
    uint8_t mProjMatrix[64]; // 2.3.1: @0x8c..0xcb; 0x86ff7c stur q0,[x19,#0x8c], 0x86ff84 stur q1,[x19,#0x9c], 0x86ff90 stur q2,[x19,#0xac], 0x86ff98 stur q0,[x19,#0xbc]
    uint8_t nFlags; // 2.3.1: @0xcc, byte-wide (1.1.28 modeled uint32_t @0xc0); 0x870094 strb w8,[x19,#0xcc] sets dirty, 0x86ff08 strb w8,[x19,#0xcc] clears
    uint8_t pad_0xcd[3]; // 2.3.1: 0xcd-0xcf no direct access // 2.3.1: unverified
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetMaxDist(float); // _ZN11cCameraInfo10SetMaxDistEf @0x870194 (2.3.1)
    auto SetMinDist(float); // _ZN11cCameraInfo10SetMinDistEf @0x870174 (2.3.1)
    auto SetCorrection(float, float); // _ZN11cCameraInfo13SetCorrectionEff @0x8706cc (2.3.1)
    auto SetScreenSize(KleiMath::Vector2<float> const&); // _ZN11cCameraInfo13SetScreenSizeERKN8KleiMath7Vector2IfEE @0x8700fc (2.3.1)
    auto SetViewportSize(KleiMath::Vector2<float> const&); // _ZN11cCameraInfo15SetViewportSizeERKN8KleiMath7Vector2IfEE @0x870128 (2.3.1)
    auto SetUp(KleiMath::Vector3<float> const&); // _ZN11cCameraInfo5SetUpERKN8KleiMath7Vector3IfEE @0x8700a8 (2.3.1)
    auto SetDir(KleiMath::Vector3<float> const&); // _ZN11cCameraInfo6SetDirERKN8KleiMath7Vector3IfEE @0x870014 (2.3.1)
    auto SetFOV(float); // _ZN11cCameraInfo6SetFOVEf @0x870154 (2.3.1)
    auto SetPos(KleiMath::Vector3<float> const&); // _ZN11cCameraInfo6SetPosERKN8KleiMath7Vector3IfEE @0x86ffc4 (2.3.1)
    auto SetCamera(KleiMath::Vector3<float> const&, KleiMath::Vector3<float> const&, KleiMath::Vector3<float> const&, float, float); // _ZN11cCameraInfo9SetCameraERKN8KleiMath7Vector3IfEES4_S4_ff @0x8701b4 (2.3.1)
};

struct SceneGraphNode { // polymorphic (2.3.1 vtable _ZTV14SceneGraphNode @0xfc73a8; 1.1.28 @0xeccfd0, same slot order); explicit pVtable dropped -- implicit vptr
    uint16_t wFlags; // 2.3.1: @0x08; C2 ctor 0x852a14 strb wzr,[x0,#0x8] + 0x852a34 strb w9(=1),[x0,#0x9] -> 0x0100
    uint8_t bFlag_0x0a[1]; // 2.3.1: 0x0a no direct access, possibly a separate flag after wFlags // 2.3.1: unverified
    uint8_t pad_0x0b[1]; // 2.3.1: no direct access, before matrix start 0x0c // 2.3.1: unverified
    uint8_t mMatrix[64]; // 2.3.1: @0x0c..0x4b; 0x852a04 stur q0,[x0,#0xc], 0x852a18 stur q0,[x0,#0x1c], 0x852a3c stur q0,[x0,#0x2c], 0x852a48 stur q0,[x0,#0x3c]
    uint32_t dwRenderFlags; // 2.3.1: 0x8529ec str w9(6),[x0,#0x4c]
    uint8_t bFlag_0x50[1]; // 2.3.1: 0x852a10 strb wzr,[x0,#0x50]
    uint8_t pad_0x51[1]; // 2.3.1: no direct access, between byte @0x50 and halfword @0x52 // 2.3.1: unverified
    uint16_t wField_0x52; // 2.3.1: 0x8529f8 strh wzr,[x0,#0x52]
    uint8_t pad_0x54[4]; // 2.3.1: alignment pad, no direct access // 2.3.1: unverified
    SceneGraphNode** pChildren_begin; // 2.3.1: @0x58; 0x852a28 str xzr,[x20,#0x58]! (x20=this)
    SceneGraphNode** pChildren_end; // 2.3.1: @0x60; 0x8529fc stp xzr,xzr,[x0,#0x60] zeroes 0x60/0x68
    uint8_t UNKNOWN_0x68[8]; // 2.3.1: same stp covers 0x68
    cGame* pGame; // 2.3.1: @0x70; C2 0x852a24 str xzr,[x0,#0x70]; Init 0x852af0 stores cGame*
    uint8_t UNKNOWN_0x78[8]; // 2.3.1: 0x852a0c stp xzr,xzr,[x0,#0x78] zeroes 0x78/0x80
    uint8_t UNKNOWN_0x80[16]; // 2.3.1: same stp covers 0x80; 0x852a90 ldr x9,[x0,#0x80] used as pointer
    float flField_0x90; // 2.3.1: ctor zeroes 0x90, the 1.1.28 5.0f semantics is not observed // 2.3.1: unverified
    uint8_t pad_0x94[4]; // 2.3.1: same stp zeroes 0x94
    uint8_t vAabbMin[16]; // 2.3.1: @0x98; 0x852a2c stur q0,[x0,#0x98] (16B from global zero vector)
    uint8_t vAabbMaxPart[8]; // 2.3.1: @0xa8; 0x8529e8 str d0,[x0,#0xa8] (8B)
    uint8_t bAABBDirty[1]; // 2.3.1: @0xb0; 0x852a94 strb w8(=1),[x0,#0xb0] (SetAABBDirty), 0x852ab4 ldrb w8,[x19,#0xb0]
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret RendersAlpha() const; // _ZNK14SceneGraphNode12RendersAlphaEv @0x7af3b4
    virtual __ret RendersOpaque() const; // _ZNK14SceneGraphNode13RendersOpaqueEv @0x7a7e94
    virtual __ret ManualSortOrder() const; // _ZNK14SceneGraphNode15ManualSortOrderEv @0x7af3bc
    virtual __ret FinalOffset() const; // _ZNK14SceneGraphNode11FinalOffsetEv @0x7a7ea4
    virtual __ret EmitsLight() const; // _ZNK14SceneGraphNode10EmitsLightEv @0x7a7eac
    virtual ~SceneGraphNode(); // 2.3.1: dtor 0x852bcc (slots 5/6); 1.1.28 D2 0x85ce74
    virtual __ret GetPrototype() const; // _ZNK14SceneGraphNode12GetPrototypeEv @0x7af3c4
    virtual __ret DoCacheForRender(KleiMath::Matrix4 const&, std::__ndk1::vector<TDataCacheSceneNode*, std::__ndk1::allocator<TDataCacheSceneNode*> >&) const; // slot 8 _ZNK14SceneGraphNode16DoCacheForRenderERKN8KleiMath7Matrix4IfEERNSt6__ndk16vectorIPNS_19TDataCacheSceneNodeENS5_9allocatorIS8_EEEE @0x7af424
    virtual __ret DrawCacheRender(GameRenderer*, TDataCacheBase const*, Camera const&, TRenderCache*, bool) const; // slot 9 _ZNK14SceneGraphNode15DrawCacheRenderEP12GameRendererPKNS_14TDataCacheBaseERK6CameraP12TRenderCacheb @0x7af478
    virtual __ret CollectNodes(Camera const&, KleiMath::Matrix4 const&, std::__ndk1::vector<NodeRecord, std::__ndk1::allocator<NodeRecord> >&, SortKey const*); // slot 10 _ZN14SceneGraphNode12CollectNodesERK6CameraRKN8KleiMath7Matrix4IfEERNSt6__ndk16vectorI10NodeRecordNS8_9allocatorISA_EEEEPK7SortKey @0x85d674
    virtual __ret AddChild(SceneGraphNode*, bool); // slot 11 _ZN14SceneGraphNode8AddChildEPS_b @0x85d058
    virtual __ret RemoveChild(SceneGraphNode*); // slot 12 _ZN14SceneGraphNode11RemoveChildEPS_ @0x85d514
    virtual __ret CalculateAABB(KleiMath::Matrix4 const&, KleiMath::Matrix4 const&) const; // slot 13 _ZNK14SceneGraphNode13CalculateAABBERKN8KleiMath7Matrix4IfEES4_ @0x85dc2c
    virtual __ret ResolveSortZPos(KleiMath::Matrix4 const&, KleiMath::Vector3<float> const&) const; // slot 14 _ZNK14SceneGraphNode15ResolveSortZPosERKN8KleiMath7Matrix4IfEERKNS0_7Vector3IfEE @0x85dafc
    virtual __ret DoRender(GameRenderer*, KleiMath::Matrix4 const&, Camera const&) const; // slot 15 _ZNK14SceneGraphNode8DoRenderEP12GameRendererRKN8KleiMath7Matrix4IfEERK6Camera @0x7a7f54
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto MoveToBack(); // _ZN14SceneGraphNode10MoveToBackEv @0x85d004
    auto MoveToFront(); // _ZN14SceneGraphNode11MoveToFrontEv @0x85cfb0
    auto SetAABBDirty(); // _ZN14SceneGraphNode12SetAABBDirtyEv @0x85cd24
    // [dropped: signature failed clang] auto SetTransform(KleiMath::Matrix4<float> const&); // _ZN14SceneGraphNode12SetTransformERKN8KleiMath7Matrix4IfEE @0x85d5b4
    auto SetFinalOffset(signed char); // _ZN14SceneGraphNode14SetFinalOffsetEa @0x7a4414
    // [dropped: signature failed clang] auto RecalculateAABB(KleiMath::Matrix4<float> const&); // _ZN14SceneGraphNode15RecalculateAABBERKN8KleiMath7Matrix4IfEE @0x85db3c
    auto Init(cGame*, cHashedString); // _ZN14SceneGraphNode4InitEP5cGame13cHashedString @0x85cd98
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct cSimCamera { // polymorphic (vtable _ZTV10cSimCamera @0xfc80a0); explicit pVtable dropped - implicit vptr
    cSimulation* pSimulation; // 0x08; 0x87bae4 ldr x8,[x0,#0x8]; retypeJ-D
    cCameraInfo cameraInfo; // 0x10..0xdf: embedded camera data (SetPos/Dir/Up/ScreenSize/Viewport/FOV/Heading/MinDist/MaxDist @0x10..0x53, matrices @0x5c/0x9c, flags @0xdc); 0x78dac8 add x0,x0,#0x10
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cSimCamera(); // 0x87bb8c (D1) / D0 next slot; vtable 0xfc80a0
    virtual __ret Update(float); // 0x87bac4
    virtual __ret GetCameraInfo() const; // 0x78dac8 returns this+0x10 (embedded cCameraInfo)
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct EnvelopeTemplate : public Envelope {
    uint32_t dwNumDataPoints; // AddEnvelope: *(undefined4*)(puVar9+1)=0 then incremented per lua_next point; assert 'mNumDataPoints < mMaxNumDataPoints' cites util/envelope.h
    uint8_t UNKNOWN_0x0C[4]; // alignment pad
    void* pDataPoints; // AddEnvelope: puVar9[2] = new(count<<3) — {time,value} float pairs, 8B stride
    uint32_t dwMaxNumDataPoints; // AddEnvelope: *(uint*)(puVar9+3) = lua_objlen(L,2)
    uint8_t pad_0x1c[4]; // tail pad to anchor size
    // secondary vtable group v1g0 @0xec7c20 (offset-to-top 0, 3 slots — thunks; inherited)
    // secondary vtable group v2g0 @0xec6048 (offset-to-top 0, 3 slots — thunks; inherited)
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct WorldSim {
    void* pCallbackObj; // ctor 0x0089506c delegate
    void* pCallbackFunc;
    uint64_t qwCallbackData;
    cSimulation* pSimThread; // retypeJ-C: J2-verify ctor 0x89506c param_4(cSimulation*) stored; SimThread* is pWorldSimActual
    SimThread* pWorldSimActual; // new(0xd8); retypeJ-B: android-port-phaseC.md L81: "new(0xd8) SimThread @0x20"; WorldSim ctor delegates params to WorldSim::SimThread
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Run(); // _ZN8WorldSim3RunEv @0x895140
    auto Main(); // _ZN8WorldSim9SimThread4MainEv @0x8960b4
    auto Register(lua_State*); // _ZN8WorldSim9SimThread8RegisterEP9lua_State @0x895f5c
    auto lua_alloc(void*, void*, unsigned long, unsigned long); // _ZN8WorldSim9SimThread9lua_allocEPvS1_mm @0x8963ec
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct VFXEmitterManager { // polymorphic (vtable _ZTV17VFXEmitterManager @0xecccd8); explicit pVtable dropped — implicit vptr
    uint8_t pEmitterSlots[8192]; // ctor loop 0x00853108-0x0085311c: for j=0..0x1ff0 step 0x10 { str wzr,[x0+8+j]; str xzr,[x0+0x10+j] } = 512 slots x 0x10 starting at +8; slot = {uint8 bInUse@0, uint8 bActive@1, pad[6], void* pEmitter@8}; StartEmitter 0x0085312c walks puVar2+=0x10, uVar1!=0x200 (512); GetEmitter 0x00853288 returns *(this+slots+id*0x10+8) for id<0x200; StopEmitter 0x008531b8 clears slot+1 and emitter+8; KillEmitter 0x008531d8 vcalls [vtable+8] and zeroes slot bytes
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~VFXEmitterManager(); // dtor D2 0x853124 / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto GetEmitter(unsigned int); // _ZN17VFXEmitterManager10GetEmitterEj @0x853288
    auto KillEmitter(unsigned int); // _ZN17VFXEmitterManager11KillEmitterEj @0x8531d8
    auto SetSleeping(unsigned int, bool); // _ZN17VFXEmitterManager11SetSleepingEjb @0x8532a4
    auto StopEmitter(unsigned int); // _ZN17VFXEmitterManager11StopEmitterEj @0x8531b8
    auto StartEmitter(); // _ZN17VFXEmitterManager12StartEmitterEv @0x85312c
    // [dropped: signature failed clang] auto CollectEmitterNodes(Camera const&, std::__ndk1::vector<NodeRecord, std::__ndk1::allocator<NodeRecord> >&, SortKey const*); // _ZN17VFXEmitterManager19CollectEmitterNodesERK6CameraRNSt6__ndk16vectorI10NodeRecordNS3_9allocatorIS5_EEEEPK7SortKey @0x853380
    auto Update(float); // _ZN17VFXEmitterManager6UpdateEf @0x8532bc
    auto FlushAll(); // _ZN17VFXEmitterManager8FlushAllEv @0x853228
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct cFrameWalker {
    sAnim* pAnim; // retypeJ-D
    int32_t nEPlayMode;
    int32_t nFrameIndex;
    int32_t nFramesRemaining;
};

struct cPController {
    float flCurrent; // 2.3.1: inline block @0x104 read 0x78d5cc ldr s2,[x19,#0x104], write 0x78d5f0 str s1,[x19,#0x104]; second block @0x120 via 0x78d628/0x78d64c
    float flTarget; // 2.3.1: @0x108/0x124; 0x78d5c8/0x78d624 read target for target-current update
    float flRate; // 2.3.1: @0x10c/0x128; 0x78d5d0/0x78d62c read scale used by 0x78d5e8/0x78d640 multiply-add
    float flField_0x0C; // 2.3.1: @0x110/0x12c; 0x78d60c/0x78d668 read clamp lower bound
    float flField_0x10; // 2.3.1: @0x114/0x130; 0x78d600/0x78d65c read clamp upper bound
    float flDeadzone; // 2.3.1: @0x118/0x134; 0x78d5d4/0x78d630 read threshold compared against abs(target-current)
    uint8_t bField_0x18; // 2.3.1: renamed from flField_0x18 (byte, not float); strb init 0x78d3b8/0x78d3cc, ldrb 0x78d5f4/0x78d650 read from 0x11c/0x138 and gate clamp via cbz
    uint8_t pad_0x19[3]; // 2.3.1: 3B tail no direct access; block stride 0x1c confirmed // 2.3.1: unverified
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct WorldSimActual {
    uint8_t UNKNOWN_0x00[8]; // ctor writes nothing at 0x00 (no vptr store)
    void* pObj_0x08; // ctor 0x0089e4f0 str x23(new(0x10) obj, init 0x00ea1a00),[x19,#0x8]; dtor deletes via 0x00ea19f0
    TileGrid* pTileGrid_0x10; // dtor 0x0089e55c ldr x20,[x0,#0x10]; ~TileGrid(0x00e9a090)+delete; ctor zero region; retypeJ-B: dtor 0x0089e55c/578/594/5cc: ldr x20,[x0,#0x10]; bl ~TileGrid(0x00e9a090)+delete
    TileGrid* pTileGrid_0x18; // dtor 0x0089e578 same pattern; retypeJ-B: dtor 0x0089e55c/578/594/5cc: ldr x20,[x0,#0x18]; bl ~TileGrid(0x00e9a090)+delete
    TileGrid* pTileGrid_0x20; // dtor 0x0089e594 same pattern; retypeJ-B: dtor 0x0089e55c/578/594/5cc: ldr x20,[x0,#0x20]; bl ~TileGrid(0x00e9a090)+delete
    TileGrid* pTileGrid_0x28; // dtor 0x0089e5cc same pattern; retypeJ-B: dtor 0x0089e55c/578/594/5cc: ldr x20,[x0,#0x28]; bl ~TileGrid(0x00e9a090)+delete
    void* pField_0x30; // ctor 0x0089e4f4 str x22(param x2),[x19,#0x30]
    uint32_t nField_0x38; // ctor 0x0089e4f8 str w21(param w3),[x19,#0x38]
    uint32_t nField_0x3C; // ctor 0x0089e500 stur d1(0xfffffffe per lane),[x19,#0x3c]
    uint32_t nField_0x40; // same stur d1
    uint16_t wField_0x44; // ctor 0x0089e504 strh wzr,[x19,#0x44]
    uint8_t UNKNOWN_0x46[26]; // untouched 0x46..0x5f
    void* pField_0x60; // ctor 0x0089e508 str x20(param x1),[x19,#0x60]
    uint8_t UNKNOWN_0x68[16]; // ctor 0x0089e4e8 add x0,x19,#0x68; bl 0x00ea19e0 (subobject init); tail to 0x78
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto RandomSeed(lua_State*); // _ZN14WorldSimActual10RandomSeedEP9lua_State @0x89e184
    auto RemoveLink(lua_State*); // _ZN14WorldSimActual10RemoveLinkEP9lua_State @0x8974fc
    auto GetSiteArea(lua_State*); // _ZN14WorldSimActual11GetSiteAreaEP9lua_State @0x89b1e0
    auto PointInSite(lua_State*); // _ZN14WorldSimActual11PointInSiteEP9lua_State @0x89b020
    auto ReserveTile(lua_State*); // _ZN14WorldSimActual11ReserveTileEP9lua_State @0x89d1f4
    auto SetNodeType(lua_State*); // _ZN14WorldSimActual11SetNodeTypeEP9lua_State @0x897804
    auto DrawCellLine(lua_State*); // _ZN14WorldSimActual12DrawCellLineEP9lua_State @0x89d490
    auto GetWorldSize(lua_State*); // _ZN14WorldSimActual12GetWorldSizeEP9lua_State @0x897ab0
    auto GetWormholes(lua_State*); // _ZN14WorldSimActual12GetWormholesEP9lua_State @0x89bafc
    auto ReserveSpace(lua_State*); // _ZN14WorldSimActual12ReserveSpaceEP9lua_State @0x89ca04
    auto SetSiteFlags(lua_State*); // _ZN14WorldSimActual12SetSiteFlagsEP9lua_State @0x8973c4
    auto SetWorldSize(lua_State*); // _ZN14WorldSimActual12SetWorldSizeEP9lua_State @0x897a58
    auto AddEdgePoints(lua_State*); // _ZN14WorldSimActual13AddEdgePointsEP9lua_State @0x8973bc
    auto GetEncodedMap(lua_State*); // _ZN14WorldSimActual13GetEncodedMapEP9lua_State @0x8999a8
    auto GetSaveString(lua_State*); // _ZN14WorldSimActual13GetSaveStringEP9lua_State @0x89e14c
    auto RetryWorldgen(lua_State*); // _ZN14WorldSimActual13RetryWorldgenEP9lua_State @0x89e2d0
    auto SetTileNodeId(lua_State*); // _ZN14WorldSimActual13SetTileNodeIdEP9lua_State @0x898714
    auto ClearNodeLinks(lua_State*); // _ZN14WorldSimActual14ClearNodeLinksEP9lua_State @0x8976f4
    auto DrawGroundLine(lua_State*); // _ZN14WorldSimActual14DrawGroundLineEP9lua_State @0x89d774
    auto GetSitePolygon(lua_State*); // _ZN14WorldSimActual14GetSitePolygonEP9lua_State @0x89ade4
    auto InitSaveString(lua_State*); // _ZN14WorldSimActual14InitSaveStringEP9lua_State @0x89e0f8
    auto IsTileReserved(lua_State*); // _ZN14WorldSimActual14IsTileReservedEP9lua_State @0x89d298
    auto AddExternalLink(lua_State*); // _ZN14WorldSimActual15AddExternalLinkEP9lua_State @0x896c64
    auto CallLuaFunction(int, int); // _ZN14WorldSimActual15CallLuaFunctionEii @0x89e5f4
    auto GetSiteCentroid(lua_State*); // _ZN14WorldSimActual15GetSiteCentroidEP9lua_State @0x89ac8c
    auto ProfilerLoadPop(lua_State*); // _ZN14WorldSimActual15ProfilerLoadPopEP9lua_State @0x896990
    auto PushPointsToLua(lua_State*, std::__ndk1::vector<KleiMath::Vector2<float>, std::__ndk1::allocator<KleiMath::Vector2<float> > >&); // _ZN14WorldSimActual15PushPointsToLuaEP9lua_StateRNSt6__ndk16vectorIN8KleiMath7Vector2IfEENS2_9allocatorIS6_EEEE @0x89e78c
    auto SeparateIslands(lua_State*); // _ZN14WorldSimActual15SeparateIslandsEP9lua_State @0x898070
    auto WorldGen_Commit(lua_State*); // _ZN14WorldSimActual15WorldGen_CommitEP9lua_State @0x897d3c
    auto AppendSaveString(lua_State*); // _ZN14WorldSimActual16AppendSaveStringEP9lua_State @0x89e114
    auto ConvertToTileMap(lua_State*); // _ZN14WorldSimActual16ConvertToTileMapEP9lua_State @0x897e28
    auto DetectDisconnect(lua_State*); // _ZN14WorldSimActual16DetectDisconnectEP9lua_State @0x89da4c
    auto GetPointsForSite(lua_State*); // _ZN14WorldSimActual16GetPointsForSiteEP9lua_State @0x89a94c
    auto ProfilerLoadPush(lua_State*); // _ZN14WorldSimActual16ProfilerLoadPushEP9lua_State @0x896988
    auto ForceConnectivity(lua_State*); // _ZN14WorldSimActual17ForceConnectivityEP9lua_State @0x898120
    auto GetWormholesExtra(lua_State*); // _ZN14WorldSimActual17GetWormholesExtraEP9lua_State @0x89c38c
    auto SetRoadParameters(lua_State*); // _ZN14WorldSimActual17SetRoadParametersEP9lua_State @0x8982e4
    auto FinalizeSaveString(lua_State*); // _ZN14WorldSimActual18FinalizeSaveStringEP9lua_State @0x89e168
    auto GenerateBlendedMap(lua_State*); // _ZN14WorldSimActual18GenerateBlendedMapEP9lua_State @0x89879c
    auto GenerateVoronoiMap(lua_State*); // _ZN14WorldSimActual18GenerateVoronoiMapEP9lua_State @0x897afc
    auto GetChildrenForSite(lua_State*); // _ZN14WorldSimActual18GetChildrenForSiteEP9lua_State @0x89b508
    auto CreateNodeIdTileMap(lua_State*); // _ZN14WorldSimActual19CreateNodeIdTileMapEP9lua_State @0x89837c
    auto GetPointsForMetaMaze(lua_State*); // _ZN14WorldSimActual20GetPointsForMetaMazeEP9lua_State @0x8993d8
    auto ResolveNoiseFunction(unsigned short, double); // _ZN14WorldSimActual20ResolveNoiseFunctionEtd @0x89e69c
    auto WorldGen_VoronoiPass(lua_State*); // _ZN14WorldSimActual20WorldGen_VoronoiPassEP9lua_State @0x897cd4
    auto ForceDisconectedCells(lua_State*); // _ZN14WorldSimActual21ForceDisconectedCellsEP9lua_State @0x89793c
    auto ReserveAreaInLandmass(Landmass*, KleiMath::Vector2<float>&); // _ZN14WorldSimActual21ReserveAreaInLandmassEP8LandmassRN8KleiMath7Vector2IfEE @0x89edbc
    auto SetImpassibleTileType(lua_State*); // _ZN14WorldSimActual21SetImpassibleTileTypeEP9lua_State @0x897e20
    auto GetRandomPointsForSite(lua_State*); // _ZN14WorldSimActual22GetRandomPointsForSiteEP9lua_State @0x89aadc
    auto MakeSafeFromDisconnect(lua_State*); // _ZN14WorldSimActual22MakeSafeFromDisconnectEP9lua_State @0x89d908
    auto ClearSafeFromDisconnect(lua_State*); // _ZN14WorldSimActual23ClearSafeFromDisconnectEP9lua_State @0x89d8cc
    auto GetVisualTileAtPosition(lua_State*); // _ZN14WorldSimActual23GetVisualTileAtPositionEP9lua_State @0x89b728
    auto SetResolveNoiseFunction(lua_State*); // _ZN14WorldSimActual23SetResolveNoiseFunctionEP9lua_State @0x896998
    auto WorldGen_AddNewPositions(lua_State*); // _ZN14WorldSimActual24WorldGen_AddNewPositionsEP9lua_State @0x897c3c
    auto GenerateSessionIdentifier(lua_State*); // _ZN14WorldSimActual25GenerateSessionIdentifierEP9lua_State @0x89dff8
    auto RemoveLastCommaSaveString(lua_State*); // _ZN14WorldSimActual25RemoveLastCommaSaveStringEP9lua_State @0x89e130
    auto ReplaceSingleNonLandTiles(lua_State*); // _ZN14WorldSimActual25ReplaceSingleNonLandTilesEP9lua_State @0x89a764
    auto ValidateGroundTileFunction(unsigned short); // _ZN14WorldSimActual26ValidateGroundTileFunctionEt @0x89e720
    auto SetPointsBarrenOrReservedTile(lua_State*); // _ZN14WorldSimActual29SetPointsBarrenOrReservedTileEP9lua_State @0x896bb8
    auto SetValidateGroundTileFunction(lua_State*); // _ZN14WorldSimActual29SetValidateGroundTileFunctionEP9lua_State @0x896aa8
    auto WorldGen_InitializeNodePoints(lua_State*); // _ZN14WorldSimActual29WorldGen_InitializeNodePointsEP9lua_State @0x897c88
    auto RunCA(lua_State*); // _ZN14WorldSimActual5RunCAEP9lua_State @0x898c50
    auto Random(lua_State*); // _ZN14WorldSimActual6RandomEP9lua_State @0x89e1b0
    auto AddLink(lua_State*); // _ZN14WorldSimActual7AddLinkEP9lua_State @0x896e5c
    auto GetRoad(lua_State*); // _ZN14WorldSimActual7GetRoadEP9lua_State @0x89b8a0
    auto GetSite(lua_State*); // _ZN14WorldSimActual7GetSiteEP9lua_State @0x89b378
    auto GetTile(lua_State*); // _ZN14WorldSimActual7GetTileEP9lua_State @0x89d3f8
    auto RunMaze(lua_State*); // _ZN14WorldSimActual7RunMazeEP9lua_State @0x898e10
    auto SetTile(lua_State*); // _ZN14WorldSimActual7SetTileEP9lua_State @0x89d330
    auto AddChild(lua_State*); // _ZN14WorldSimActual8AddChildEP9lua_State @0x897054
    auto LuaPrint(lua_State*); // _ZN14WorldSimActual8LuaPrintEP9lua_State @0x89d880
    auto ResetAll(lua_State*); // _ZN14WorldSimActual8ResetAllEP9lua_State @0x896bec
    auto DrawRoads(lua_State*); // _ZN14WorldSimActual9DrawRoadsEP9lua_State @0x898234
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cTransformationHistoryCell {
    uint32_t dwTimeMS; // ctor 0x009a57b8: str wzr,[x0]
    float flPosX; // ctor 0x009a57c4: stur x9,[x0,#0x4] — 8B from KleiMath Zero vec global (0xf16000+0xf18)
    float flPosY; // same stur x9 12B Zero copy
    float flPosZ; // ctor 0x009a57c8: stp w8,wzr,[x0,#0xc] — Zero vec 3rd word
    float flRotation; // ctor stp w8,wzr,[x0,#0xc] second lane = 0; ends at 0x14 stride
};

struct cTransformationHistory {
    cTransformationHistoryCell* pBuffer; // 2.3.1 ctor 0x9a688c: stp xzr,xzr,[x19]; 0x9a6908 stp x0,xzr,[x19] writes the new() result back
    uint32_t dwRingIndexA_0x08; // renamed from pUnknown_0x08; 2.3.1 0x9a6a00 str w8,[x0,#0x8] updates the low half independently
    uint32_t dwRingIndexB_0x0c; // second 32-bit index of the 0x08 pair; 2.3.1 0x9a6940 ldp w8,w9,[x0,#0x8] high half (1.1.28 0x9a58a0 same ldp)
    uint32_t dwCapacity; // 2.3.1 ctor 0x9a68b0 str wzr,[x19,#0x10]; 0x9a6910 str w20(n+1),[x19,#0x10]; Clear 0x9a6ff4 ldr w8,[x0,#0x10]
    uint8_t UNKNOWN_0x14[4]; // 2.3.1 ctor/Clear have no 0x14 write; 0x9a6a30 reads only 0x18/0x1c // 2.3.1: unverified
    uint32_t dwMaxEntries; // 2.3.1 ctor 0x9a68bc stp w20,w1,[x19,#0x18]; Write 0x9a69e8 ldr w11,[x0,#0x18]
    uint32_t dwTickIntervalMS; // 2.3.1 ctor 0x9a68bc stp high half @0x1c; Write 0x9a697c ldr w14,[x0,#0x1c]
    bool bEnabled; // 2.3.1 ctor 0x9a6914 strb wzr,[x19,#0x20]
    uint8_t UNKNOWN_0x21[7]; // 2.3.1 ctor only writes the 1 byte @0x20; no independent 0x21-0x27 write // 2.3.1: unverified
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Read(KleiMath::Vector3<float>*, float*, unsigned int, unsigned int); // _ZN22cTransformationHistory4ReadEPN8KleiMath7Vector3IfEEPfjj @0x9a5c90
    auto Clear(); // _ZN22cTransformationHistory5ClearEv @0x9a5f48
    auto Write(KleiMath::Vector3<float> const&, float, unsigned int, bool); // _ZN22cTransformationHistory5WriteERKN8KleiMath7Vector3IfEEfjb @0x9a5884
    auto Flatten(float); // _ZN22cTransformationHistory7FlattenEf @0x9a614c
    auto Flatten(); // _ZN22cTransformationHistory7FlattenEv @0x9a60a4
    auto Truncate(KleiMath::Vector3<float> const&, float); // _ZN22cTransformationHistory8TruncateERKN8KleiMath7Vector3IfEEf @0x9a5f8c
};

struct cFreeCamera_sParams {
    float flFl0; // cFreeCamera ctor: aParams region +0 default
    float flFl1; // aParams[4]=3 (3.0f)
    float flFl2; // aParams[8..0xb]=0x40000000 (2.0); copied into zoomController.flField_0x10
    float flFl3; // aParams[0xc..0xf]=0x455ac000 (3500.0)
    float flFl4; // aParams[0x10..0x13]=0; +0x14 qword copied into headingController.flField_0x10
    float flFl5; // aParams[0x14..0x17]=0x3db2b8c2 (~0.1)
};

struct cFreeCamera : public cSimCamera {
    uint8_t params[24]; // 2.3.1 ctor 0x78d314 stp/str/q stores 0xe0-0xf7 (same 24B as cFreeCamera::sParams); 1.1.28 also wrote 0xe0-0xf7 (0x79c830/0x79c81c)
    uint8_t vFocusPos[12]; // 2.3.1 ctor 0x78d318 zeroes 0xf8-0x107; SetFocusPos 0x78d590/0x78d594 writes 12B; renamed from vPosition
    cPController zoomController; // 2.3.1 anchor this+0x104 (0x78d2a0); zeroes 0x104-0x11f; Update reads 0x104/0x108/0x10c/0x118
    cPController headingController; // 2.3.1 anchor this+0x120 (0x78d2a4); SetHeading writes 0x13c/0x140
    float flField_0x13c; // 2.3.1 SetHeading 0x78dabc: str s0,[x19,#0x13c]
    float flField_0x140; // 2.3.1 SetHeading 0x78dac0: str s1,[x19,#0x140]
    uint8_t UNKNOWN_0x144[20]; // 2.3.1 0x78d34c strb @0x154, 0x78d334 str d0 @0x14c-0x153; 20B from 0x144 unverified // 2.3.1: unverified
    uint8_t UNKNOWN_0x158[16]; // 2.3.1 0x78d350/0x78d354 overlapping zero init 0x158-0x167; size 0x168 confirmed by alloc 0x772db8/0x772dc8 // 2.3.1: unverified
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cFreeCamera(); // dtor D2 0x78d570 / D0 0x78d584
    virtual __ret Update(float); // _ZN11cFreeCamera6UpdateEf - 2.3.1 body reads 0x104/0x108/0x10c/0x118 @0x78d5c8-0x78d5d4
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetHeading(float); // _ZN11cFreeCamera10SetHeadingEf @0x79cfc8
    auto UpdateInfo(); // _ZN11cFreeCamera10UpdateInfoEv @0x79c8f8
    auto SetFocusPos(KleiMath::Vector3<float> const&); // _ZN11cFreeCamera11SetFocusPosERKN8KleiMath7Vector3IfEE @0x79caa4
};

struct TextNode : public SceneGraphNode {
    uint32_t UNKNOWN_0xb4; // 2.3.1 ctor 0x853ad0 has no 0xb4 write // 2.3.1: unverified
    uint32_t dwField_0xB8; // 2.3.1 0x853bdc str w9(-1),[x19,#0xb8]
    uint8_t pColourBlock_0xBC[16]; // 2.3.1 0x853b28 stur q0,[x19,#0xbc]
    uint32_t dwField_0xCC; // 2.3.1 0x853b30 str wzr,[x19,#0xcc]
    uint8_t bField_0xD0; // 2.3.1 0x853b34 strh wzr,[x19,#0xd0] (2B clear also covers 0xd1)
    uint8_t bVAnchor_0xD1; // 2.3.1: SetVAnchor 0x853e2c writes the 32-bit enum @0xd8 and 0x853e30 sets the base dirty byte @0xb1; no independent 0xd1 use // 2.3.1: unverified
    uint8_t UNKNOWN_0xD2[2]; // 2.3.1 ctor has no 0xd2 write // 2.3.1: unverified
    uint32_t dwHAnchor_0xD4; // renamed from pVField_D4; 2.3.1 SetHAnchor 0x853dfc str w8,[x0,#0xd4]; ctor 0x853b18 stur d0.2S,#2 inits 0xd4/0xd8
    uint32_t dwVAnchor_0xD8; // renamed from pVField_D4 hi half; 2.3.1 SetVAnchor 0x853e2c str w8,[x0,#0xd8]
    uint8_t pVField_DC[8]; // 2.3.1 0x853b78 stp w8,wzr,[x19,#0xdc]
    uint8_t pad_0xe4[4]; // 2.3.1: no independent write; next field at 0xe8 // 2.3.1: unverified
    uint64_t qwField_E8; // 2.3.1 0x853b40 str xzr,[x19,#0xe8]
    uint64_t qwField_F0; // 2.3.1 0x853b44 stp q0,q0,[x19,#0xf0] (-1)
    uint64_t qwField_F8; // same q0 pair covers 0xf8
    uint64_t qwField_100; // 2.3.1 0x853b44/0x853b48 stp q0,q0 at 0xf0/0x110 cover 0x100-0x10f; all -1
    uint64_t qwField_108; // same
    uint64_t qwField_110; // 2.3.1 0x853b48 stp q0,q0,[x19,#0x110]
    uint64_t qwField_118; // same
    uint32_t dwVBHandles_0x120[12]; // 2.3.1 dtor 0x853c20-0x853d74 reads and Releases 12 consecutive 32-bit VB handles @0x120-0x14f (replaces qwField_120/128/130)
    uint8_t UNKNOWN_0x150[0x30]; // 2.3.1 ctor 0x853b6c/0x853b68 zeroes 0x150-0x17f; old-field mapping unresolved // 2.3.1: unverified
    uint8_t bField_0x180; // 2.3.1 0x853bb8 strb wzr,[x19,#0x180] (1.1.28 0x85dea4 wrote 0x138); shifted +0x48
    uint8_t UNKNOWN_0x181[3]; // 2.3.1: no explicit write in ctor; old 0x139-0x13b gap // 2.3.1: unverified
    uint8_t qwField_0x184[8]; // 2.3.1 0x853b88 add x12,x19,#0x184; 0x853bd8 str x10,[x12] stores the same global string pointer (unaligned 8B)
    uint32_t dwField_0x18C; // 2.3.1 0x853bd4 str w11,[x12,#0x8] -> 0x18c (string length), 4B
    uint64_t qwField_0x190; // 2.3.1 0x853bd0 str x10,[x19,#0x190] (same empty-string data pointer as 0x184)
    uint32_t dwField_0x198; // 2.3.1 0x853bcc str w11,[x19,#0x198] (same empty-string length)
    uint16_t wField_0x19C; // 2.3.1 0x853b94 strh w8(1),[x19,#0x19c] (16-bit 1)
    uint8_t bField_0x19E; // 2.3.1 0x853b5c strb wzr,[x19,#0x19e]
    uint8_t pad_0x19F; // 2.3.1: no explicit write // 2.3.1: unverified
    uint64_t qwField_0x1A0; // 2.3.1 0x853b64 str xzr,[x19,#0x1a0]; dtor 0x853d78 ldrb w8,[x19,#0x1a0] tests bit0 // 2.3.1: unverified
    uint64_t qwField_0x1A8; // 2.3.1 0x853b60 stp xzr,xzr,[x19,#0x1a8] // 2.3.1: unverified
    uint64_t qwField_0x1B0; // 2.3.1 dtor 0x853d80 ldr x0,[x19,#0x1b0] then delete when 0x1a0 bit0 is set; ctor 0x853b60 zeroes it // 2.3.1: unverified
    uint8_t bField_0x1B8; // 2.3.1 0x853b80 strb wzr,[x19,#0x1b8] (1.1.28 0x85de6c wrote 0x170); shifted +0x48
    uint8_t wField_0x1B9[2]; // 2.3.1 0x853b84 strh w12(0x101),[x11], x11=x19+0x1b9 (unaligned 2B)
    uint8_t pad_0x1BB; // 2.3.1: 0x1bb independent layout unverified // 2.3.1: unverified
    uint32_t dwField_0x1BC; // 2.3.1 0x853b9c str wzr,[x19,#0x1bc]
    uint32_t dwField_0x1C0; // 2.3.1 0x853ba4 str wzr,[x19,#0x1c0]
    uint32_t dwField_0x1C4; // 2.3.1 0x853be0 str w9(-1),[x19,#0x1c4]
    uint8_t pVField_0x1C8[16]; // 2.3.1 0x853b8c str q0,[x10] (x10=this+0x1c8) 16B constant
    uint8_t pVField_0x1D8[8]; // 2.3.1 0x853bb0 str d0,[x19,#0x1d8] (mvni constant)
    uint8_t UNKNOWN_0x1E0[24]; // 2.3.1 ctor has no writes in 0x1e0-0x1f7 (1.1.28 old unknown region 0x198) // 2.3.1: unverified
    uint64_t qwField_0x1F8; // 2.3.1 0x853bac str xzr,[x19,#0x1f8] // 2.3.1: unverified
    uint32_t dwField_0x200; // 2.3.1 0x853bc0 str w9,[x19,#0x200] (same global dword as the 0xdc init)
    uint8_t pad_0x204[4]; // 2.3.1: tail padding to new(0x208) (hpp pad_0x1BC removed; 0x853b9c writes 0x1bc as data)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret RendersAlpha() const; // _ZNK8TextNode12RendersAlphaEv @0x85f9b8
    virtual ~TextNode(); // dtor D2 0x853c08 / D0 0x853db4
    virtual __ret GetPrototype() const; // _ZNK8TextNode12GetPrototypeEv @0x85f9c0
    // [dropped: signature failed clang] virtual __ret DoCacheForRender(KleiMath::Matrix4<float> const&, std::__ndk1::vector<TDataCacheSceneNode*, std::__ndk1::allocator<TDataCacheSceneNode*> >&) const; // _ZNK8TextNode16DoCacheForRenderERKN8KleiMath7Matrix4IfEERNSt6__ndk16vectorIPN14SceneGraphNode19TDataCacheSceneNodeENS5_9allocatorIS9_EEEE @0x85e5b4
    virtual __ret DrawCacheRender(GameRenderer*, TDataCacheBase const*, Camera const&, TRenderCache*, bool) const; // _ZNK8TextNode15DrawCacheRenderEP12GameRendererPKN14SceneGraphNode14TDataCacheBaseERK6CameraP12TRenderCacheb @0x85f908
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetRegionSize(KleiMath::Vector2<float> const&); // _ZN8TextNode13SetRegionSizeERKN8KleiMath7Vector2IfEE @0x85e2ec
    auto EnableWordWrap(bool); // _ZN8TextNode14EnableWordWrapEb @0x85e328
    auto ShowEditCursor(bool); // _ZN8TextNode14ShowEditCursorEb @0x85e390
    auto ResetRegionSize(); // _ZN8TextNode15ResetRegionSizeEv @0x85e304
    auto SetEditCursorPos(unsigned int); // _ZN8TextNode16SetEditCursorPosEj @0x85e2a8
    auto SetEditCursorState(bool); // _ZN8TextNode18SetEditCursorStateEb @0x85e3bc
    auto EnableWhitespaceWrap(bool); // _ZN8TextNode20EnableWhitespaceWrapEb @0x85e370
    auto SetHorizontalSqueeze(float); // _ZN8TextNode20SetHorizontalSqueezeEf @0x85e320
    auto EnableScrollEditWindow(bool); // _ZN8TextNode22EnableScrollEditWindowEb @0x85e3c4
    auto SetFont(cHashedString); // _ZN8TextNode7SetFontE13cHashedString @0x85e07c
    auto SetString(char const*); // _ZN8TextNode9SetStringEPKc @0x85e210
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct TextureManager {
    uint8_t base[288]; // FrameDelayedResourceManager<Texture>::FrameDelayedResourceManager @0x009d2d04 full store table (vptr, Mutex@0x08, containers, Mutex@0xb0, pRenderer@0x118)
    void* pField_0x120; // ctor @0x009d2cc8: *(ptr)(this+0x120) = this+0x128 (self/sub-object pointer)
    uint8_t UNKNOWN_0x128[16]; // ctor zeroes 16 bytes at this+0x128..0x137; new(0x138) bounds the region
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto GetResource(unsigned int, bool); // _ZN14TextureManager11GetResourceEjb @0x9d3e84
    auto Load_Internal(char const*, bool, bool, AsyncLoadRequestInfo*); // _ZN14TextureManager13Load_InternalEPKcbbP20AsyncLoadRequestInfo @0x9d2eb0
    auto ResolveAssetPath(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN14TextureManager16ResolveAssetPathERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x9d3610
    auto AddTextureToGroup(unsigned int, char const*); // _ZN14TextureManager17AddTextureToGroupEjPKc @0x8b04e4
    auto GetResourceByHash(cHashedString); // _ZN14TextureManager17GetResourceByHashE13cHashedString @0x9d361c
    auto GetResourceInternal(TextureResourceRecord&, Texture*, bool, bool); // _ZN14TextureManager19GetResourceInternalER21TextureResourceRecordP7Texturebb @0x9d36d8
    auto GetResourceUnlocked(unsigned int, bool); // _ZN14TextureManager19GetResourceUnlockedEjb @0x9d3f78
    auto UnloadUnrefResources(unsigned int); // _ZN14TextureManager20UnloadUnrefResourcesEj @0x9d38dc
    auto ApplyFromAsyncRequest(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::vector<char, std::__ndk1::allocator<char> >&); // _ZN14TextureManager21ApplyFromAsyncRequestERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERNS0_6vectorIcS5_EE @0x9d4384
    auto PrintLoadedTextureInfo(); // _ZN14TextureManager22PrintLoadedTextureInfoEv @0x9d41c8
    auto Add(Texture*, char const*, AsyncLoadRequestInfo*); // _ZN14TextureManager3AddEP7TexturePKcP20AsyncLoadRequestInfo @0x8f52fc
    auto DoLoad(char const*, bool, bool, float); // _ZN14TextureManager6DoLoadEPKcbbf @0x9d3360
    auto Release(unsigned int); // _ZN14TextureManager7ReleaseEj @0x71f9ec
    auto DoUnload(unsigned int); // _ZN14TextureManager8DoUnloadEj @0x9d45f4
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct MapRenderer {
    GameRenderer* pGameRenderer; // 0x00; ctor 0x81890c stp x1,xzr,[x0] (param x1); retypeJ-D
    MapLayerManagerComponent* pLayerMgr; // 0x08; same stp high slot (ctor stores 0); retypeJ-D
    OceanRenderer* pField_0x10; // 0x10; ctor 0x818914 str x5,[x0,#0x10] (param x5); retypeK-A
    uint32_t dwVertDescHandle; // 0x18; ctor 0x81891c str w8(-1); 0x818988 str w0 (CreateVertexDescription); dtor 0x818a58
    uint32_t dwEffectHandle_1; // 0x1c; ctor 0x8189b8 str w0; dtor 0x818a64
    uint32_t dwEffectHandle_2; // 0x20; ctor 0x8189e8 str w0; dtor 0x818a74
    uint32_t dwBlendTextureHandle; // 0x24; ctor 0x818a14 str w0; dtor 0x818a84
    uint8_t bField_0x28; // 0x28; ctor 0x818924 strb wzr
    uint8_t UNKNOWN_0x29[3]; // 0x29; pad, no independent write
    uint8_t nField_0x2C[8]; // 0x2c; ctor 0x818928 stur x8(-1),[x0,#0x2c] — 8B opaque, start anchored at 0x2c (uint64_t declaration would be pushed to 0x30 by natural alignment)
    uint8_t UNKNOWN_0x34[4]; // 0x34; tail to 0x38 (alloc size anchor, MapComponent::OnSetEntity 0x7b392c) // 2.3.1: unverified
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto RenderOcean(Camera const&, std::__ndk1::vector<unsigned int, std::__ndk1::allocator<unsigned int> > const&, bool); // _ZN11MapRenderer11RenderOceanERK6CameraRKNSt6__ndk16vectorIjNS3_9allocatorIjEEEEb @0x827750
    auto DoOceanRender(bool); // _ZN11MapRenderer13DoOceanRenderEb @0x826de4
    auto PopBlendFactor(GameRenderer*); // _ZN11MapRenderer14PopBlendFactorEP12GameRenderer @0x826dd4
    auto PushBlendFactor(GameRenderer*); // _ZN11MapRenderer15PushBlendFactorEP12GameRenderer @0x826d40
    auto SetOverlayTexture(char const*); // _ZN11MapRenderer17SetOverlayTextureEPKc @0x827324
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct sAnim {
    void* pFrameElemsUncompressed; // 2.3.1 dtor 0x8e9cb4 ldr x0,[x0] then delete; BuildInternalData 0x8e7d0c str x0,[x19]
    void* pElementRemap; // 2.3.1 BuildInternalData 0x8e7914 str x0,[x19,#0x8]; dtor 0x8e9d0c reads and frees
    void* pChannels; // 2.3.1 BuildInternalData 0x8e7e24 str x25,[x20,#0x10] (x20=sAnim)
    void* pRotLines; // 2.3.1 BuildInternalData 0x8e7e34 str x0,[x20,#0x18]
    uint32_t dwField_0x20; // 2.3.1 BuildInternalData 0x8e7e7c str wzr,[x20,#0x20]
    uint32_t UNKNOWN_0x24; // 2.3.1 BuildInternalData/dtor have no 0x24 access // 2.3.1: unverified
    void* pTransLines; // 2.3.1 BuildInternalData 0x8e7e4c str x0,[x20,#0x28]; dtor 0x8e9ce8
    uint32_t dwNumRotLines; // 2.3.1 BuildInternalData 0x8e7e80 str w22,[x20,#0x30]
    uint32_t UNKNOWN_0x34; // 2.3.1: no 0x34 access // 2.3.1: unverified
    void* pTxtSeqLines; // 2.3.1 BuildInternalData 0x8e7e60 str x0,[x20,#0x38]; dtor 0x8e9cf4
    uint32_t dwLineOffsetBase; // 2.3.1 BuildInternalData 0x8e7e84 str w19,[x20,#0x40]
    uint32_t UNKNOWN_0x44; // 2.3.1: no 0x44 access // 2.3.1: unverified
    void* pLineFlags; // 2.3.1 BuildInternalData 0x8e7e78 str x0,[x20,#0x48]; dtor 0x8e9d00
    uint32_t dwNumTotalLines; // 2.3.1 BuildInternalData 0x8e7e6c str w8,[x20,#0x50]
    uint32_t dwNumChannels; // 2.3.1 BuildInternalData 0x8e7e28 str w21,[x20,#0x54]
    uint32_t dwNumRotLinesCopy; // renamed from UNKNOWN_0x58; 2.3.1 0x8e7e3c/0x8e7e80 store the same w22 here and at 0x30
    uint32_t dwNumTransLines; // 2.3.1 0x8e7e50 str w24,[x20,#0x5c]; 1.1.28 0x8f07f8 wrote the same 0x5c (hpp's 0x3c was inside the pTxtSeqLines pointer)
    uint32_t dwNumTxtSeqLines; // 2.3.1 BuildInternalData 0x8e7e68 str w23,[x20,#0x60]
    uint32_t dwNameHash; // 2.3.1: no 0x64 access in BuildInternalData/dtor // 2.3.1: unverified
    void* pFrameElems; // 2.3.1 dtor 0x8e9cc0 ldr x8,[x19,#0x68] + sub x0,x8,#0x8 then delete
    AnimationFile* pParent; // 2.3.1 dtor does not delete it; no read site // 2.3.1: unverified
    float flFps; // 2.3.1: no 0x78 access // 2.3.1: unverified
    uint32_t dwBankHash; // 2.3.1: no 0x7c access // 2.3.1: unverified
    uint32_t dwNumFrames; // 2.3.1: no 0x80 access // 2.3.1: unverified
    float flDuration; // 2.3.1: no 0x84 access // 2.3.1: unverified
    uint8_t bFacingMask; // 2.3.1: no 0x88 access // 2.3.1: unverified
    uint8_t bValid; // 2.3.1 0x8e7c60 strb wzr,[x19,#0x89]; 0x8e81c4 strb w8,[x20,#0x89]
    uint8_t UNKNOWN_0x8a[6]; // 2.3.1: no write; 0x90 is the stride // 2.3.1: unverified
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto BuildInternalData(InternalFrameElement const*, unsigned int); // _ZN5sAnim17BuildInternalDataEPK20InternalFrameElementj @0x8e787c
    auto ValidateCompressedData(); // _ZN5sAnim22ValidateCompressedDataEv @0x8f197c
    auto PrintAnimationStatistics(); // _ZN5sAnim24PrintAnimationStatisticsEv @0x8f0220
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct Batcher {
    GameRenderer* pRenderer; // 2.3.1: renamed from qwRendererHandle - ctor 0x828240 str x1,[x0] (full GameRenderer*); Flush 0x8284d4 passes the same pointer to Renderer methods
    uint32_t dwTexHandles[3]; // 2.3.1: resized from qwTexHandles (8B) to 12B - SetTexture 0x82893c indexes this+8+4*i; Flush 0x8284d4 consumes handles 0x08/0x0c/0x10
    uint32_t dwTextureStates[3]; // 2.3.1: added @0x14 - SetTextureState 0x828970 indexes this+0x14+4*i; Flush uses 3 entries
    uint32_t dwVertexDescriptionHandle; // 2.3.1: split from qwTexHandles tail @0x20 - ctor 0x828308 str w0,[x19,#0x20] saves creation result; Flush passes it to Renderer::SetVertexDescription
    uint32_t dwBlendMode; // 2.3.1: shifted to 0x24 - 0x82826c initializes +0x24; 0x8289b0/0x8289c8 read/write the same slot
    uint32_t dwEffectHandle; // 2.3.1: shifted to 0x28 - SetEffect 0x828a24 ldr w8,[x0,#0x28] + 0x828a3c str w20,[x19,#0x28]
    float alphaRange[2]; // 2.3.1: added @0x2c - SetAlphaRange 0x828a08 stur x8,[x19,#0x2c]; Flush submits both floats from +0x2c
    uint8_t flEffectParams[32]; // 2.3.1: shifted to 0x34 - SetEffectParams 0x828ab8 stur q0,[x19,#0x34] (Vector4 @0x34..0x43); SetEffectParams2 0x828b38 stur q0,[x19,#0x44] (Vector4 @0x44..0x53)
    uint8_t scissorData[8]; // 2.3.1: added @0x54 - SetScissor 0x828bac writes 8B from +0x54; ClearScissor 0x828be0 writes the low 16 bits at the same start
    uint8_t bHasEffectParams; // 2.3.1: shifted to 0x5c - 0x828abc sets the first group's flag; consumed by Flush
    uint8_t bHasEffectParams2; // 2.3.1: added @0x5d - 0x828b3c strb w8,[x19,#0x5d]; second group's flag, consumed separately by Flush
    uint8_t pad_0x5e[2]; // 2.3.1: alignment gap before the 0x60 slot
    uint32_t dwCtorArg2; // 0x60: 0x8283d4 str w20,[x19,#0x60] confirms a 32-bit store of the ctor's second argument; purpose unverified
    uint8_t UNKNOWN_0x64[4]; // 0x64..0x67: no independent access // 2.3.1: unverified
    uint8_t vecField_0x68[24]; // 2.3.1: unverified - 24B vector at +0x68 (0x8283b0/0x8283b4); per-member mapping of the old 0x3c blob not recovered
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ResetState(); // _ZN7Batcher10ResetStateEv
    auto SetScissor(ScissorData const&); // _ZN7Batcher10SetScissorERK11ScissorData
    auto SetTexture(int, unsigned int); // _ZN7Batcher10SetTextureEij
    auto ClearScissor(); // _ZN7Batcher12ClearScissorEv
    // [dropped: signature failed clang] auto SetBlendMode(BlendMode_Type); // _ZN7Batcher12SetBlendModeEN9BlendMode4TypeE
    auto SetAlphaRange(KleiMath::Vector2<float> const&); // _ZN7Batcher13SetAlphaRangeERKN8KleiMath7Vector2IfEE
    auto SetEffectParams(KleiMath::Vector4<float> const&); // _ZN7Batcher15SetEffectParamsERKN8KleiMath7Vector4IfEE
    auto SetEffectParams2(KleiMath::Vector4<float> const&); // _ZN7Batcher16SetEffectParams2ERKN8KleiMath7Vector4IfEE
    auto Flush(); // _ZN7Batcher5FlushEv
    // [dropped: signature failed clang] auto BatchQuad(KleiMath::Matrix4<float> const&, Colour const&, float const*); // _ZN7Batcher9BatchQuadERKN8KleiMath7Matrix4IfEERK6ColourPKf
    auto SetEffect(unsigned int); // _ZN7Batcher9SetEffectEj
};

struct VFXParticleBufferRenderer : public SceneGraphNode {
    uint8_t UNKNOWN_0xb4[4]; // alignment padding
    VFXEffectEmitter* pEmitter; // ctor 0x00850a98 str x20(param_1),[x19,#0xb8]; retypeJ-A: ctor VFXParticleBufferRenderer(VFXEffectEmitter*) @0x00750a78 (dynsym dem); comment: ctor 0x00850a98 str x20(p
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret RendersAlpha() const; // _ZNK25VFXParticleBufferRenderer12RendersAlphaEv @0x85308c
    virtual __ret ManualSortOrder() const; // _ZNK25VFXParticleBufferRenderer15ManualSortOrderEv @0x853094
    virtual __ret FinalOffset() const; // _ZNK25VFXParticleBufferRenderer11FinalOffsetEv @0x8530a0
    virtual ~VFXParticleBufferRenderer(); // dtor D2 0x850abc / D0 next slot
    virtual __ret GetPrototype() const; // _ZNK25VFXParticleBufferRenderer12GetPrototypeEv @0x8530ac
    // [dropped: signature failed clang] virtual __ret DoCacheForRender(KleiMath::Matrix4<float> const&, std::__ndk1::vector<TDataCacheSceneNode*, std::__ndk1::allocator<TDataCacheSceneNode*> >&) const; // _ZNK25VFXParticleBufferRenderer16DoCacheForRenderERKN8KleiMath7Matrix4IfEERNSt6__ndk16vectorIPN14SceneGraphNode19TDataCacheSceneNodeENS5_9allocatorIS9_EEEE @0x8515f0
    virtual __ret DrawCacheRender(GameRenderer*, TDataCacheBase const*, Camera const&, TRenderCache*, bool) const; // _ZNK25VFXParticleBufferRenderer15DrawCacheRenderEP12GameRendererPKN14SceneGraphNode14TDataCacheBaseERK6CameraP12TRenderCacheb @0x851980
    // [dropped: signature failed clang] virtual __ret CalculateAABB(KleiMath::Matrix4<float> const&, KleiMath::Matrix4<float> const&) const; // _ZNK25VFXParticleBufferRenderer13CalculateAABBERKN8KleiMath7Matrix4IfEES4_ @0x850ae4
};

struct ParticleBuffer {
    uint32_t dwColour0; // ctor 0x008449fc str d0(0xff000000ff000000),[x0]
    uint32_t dwColour1; // ctor 0x008449fc str d0,[x0] (pair)
    uint16_t wActiveCount; // ctor 0x008449f8 strh wzr,[x0,#0x8]
    uint8_t UNKNOWN_0x0a[6]; // alignment padding
    void* pParticleDataA; // ctor 0x00844a14 str x0(new n*0xc+8),[x19,#0x10]
    void* pParticleDataB; // ctor 0x00844a28 str x0(new n*0xc+8),[x19,#0x18]
    void* pRotationData; // ctor 0x00844a60 str x21(new n*8+8, cond),[x19,#0x20]
    void* pDataC; // ctor 0x00844a04 stp xzr,xzr,[x0,#0x28]; dtor 0x00844a90 deletes
    void* pDataD; // ctor 0x00844a04 (pair); dtor deletes
    void* pDataE; // ctor 0x00844a6c str x0(new n*4),[x19,#0x38]
    void* pDataF; // ctor 0x00844a78 str x0(new n*4),[x19,#0x40]
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto AddParticle(float, KleiMath::Vector3<float> const&, KleiMath::Vector3<float> const&); // _ZN14ParticleBuffer11AddParticleEfRKN8KleiMath7Vector3IfEES4_ @0x844b6c
    auto AddParticleUV(float, KleiMath::Vector3<float> const&, KleiMath::Vector3<float> const&, KleiMath::Vector2<float> const&); // _ZN14ParticleBuffer13AddParticleUVEfRKN8KleiMath7Vector3IfEES4_RKNS0_7Vector2IfEE @0x844bd0
    auto ClearAllParticles(); // _ZN14ParticleBuffer17ClearAllParticlesEv @0x844b28
    auto AddRotatingParticle(float, KleiMath::Vector3<float> const&, KleiMath::Vector3<float> const&, float, float); // _ZN14ParticleBuffer19AddRotatingParticleEfRKN8KleiMath7Vector3IfEES4_ff @0x844c44
    auto AddRotatingParticleUV(float, KleiMath::Vector3<float> const&, KleiMath::Vector3<float> const&, float, float, KleiMath::Vector2<float> const&); // _ZN14ParticleBuffer21AddRotatingParticleUVEfRKN8KleiMath7Vector3IfEES4_ffRKNS0_7Vector2IfEE @0x844cb8
    auto CreateRotationComponents(unsigned short); // _ZN14ParticleBuffer24CreateRotationComponentsEt @0x844b30
    auto Update(float, KleiMath::Vector3<float> const&, float, float, float, bool); // _ZN14ParticleBuffer6UpdateEfRKN8KleiMath7Vector3IfEEfffb @0x844d3c
};

struct HWBuffer : public BaseBuffer {
    uint32_t dwStride;
    uint32_t dwCount;
    uint32_t dwField_0x0C;
    uint32_t dwEUsage;
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~HWBuffer(); // dtor D2 0x9e7678 / D0 next slot
    virtual __ret Init(void const*); // _ZN8HWBuffer4InitEPKv @0x9e76ac
    // slot 3 __cxa_pure_virtual @0x100000 (pure; name unrecoverable)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    // [dropped: signature failed clang] auto Lock(unsigned int, unsigned int, RenderLock_Type); // _ZN8HWBuffer4LockEjjN10RenderLock4TypeE @0x9e77c8
    auto Unlock(); // _ZN8HWBuffer6UnlockEv @0x9e7828
};

struct IndexBuffer : public HWBuffer {
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~IndexBuffer(); // dtor D2 0x9f0e78 / D0 next slot
    virtual __ret TargetType(); // _ZN11IndexBuffer10TargetTypeEv @0x9f0e70
};

struct RenderState {
    uint8_t UNKNOWN_0x00[68]; // 0x00..0x43 CommonReset 0x9ed678/0x9ed690 writes +0x00..0x23; Reset 0x9ed5d8/0x9ed4d8 writes the 8 texture handles +0x24..0x43; Renderer::SetTexture 0x9ee840 indexes from outer +0x50
    TextureStage pTexStages[8]; // 0x44 stride 0x18; Reset 0x9ed5e0 writes stage 0 (+0x44), 0x9ed4e4 writes stage 7 (+0xec); outer ctor 0x9f05d8 writes from outer +0x70
    uint32_t dwActiveTexUnit; // 2.3.1: renamed from UNKNOWN_0x104 - 0x9ee8d4/0x9ee8f4 compare and store outer +0x130 before glActiveTexture (current sampler unit)
    uint8_t bColorMask; // 0x108 outer +0x134; 0x9f034c read, 0x9f0514 glColorMask
    uint8_t bStencilMaskEnable; // 0x109 outer +0x135; 0x9f033c gates the glStencilMask argument at 0x9f03ec
    uint8_t bColorMaskMirror; // 0x10a outer +0x136; 0x9f051c store
    uint8_t bStencilMaskMirror; // 0x10b outer +0x137; 0x9f03f4 store
    uint32_t dwBlendMode; // 2.3.1: renamed from UNKNOWN_0x10C - 0x9ef50c/0x9ef5c8 compare and save the blend mode at outer +0x138
    uint8_t bAlphaBlendSrc; // 0x110 unverified - 0x9f05e0 writes outer +0x13c low byte and 0x9ed654 writes the same region; no independent semantic read
    uint8_t bAlphaBlendDst; // 0x111 unverified - 0x9f05e0 writes outer +0x13d
    uint8_t bAlphaTestEnable; // 0x112 unverified - 0x9f05e0 writes outer +0x13e
    uint8_t bAlphaRef; // 0x113 unverified - 0x9f05e0 writes outer +0x13f
    uint8_t UNKNOWN_0x114[4]; // 2.3.1: unverified - renamed from dwActiveTexUnit (confirmed sampler lives at 0x104) - 0x9ed6a4 writes an 8B default at +0x114; no independent consumer
    uint8_t UNKNOWN_0x118[4]; // 2.3.1: unverified - 0x118 - the 0x9ed6a4 8B store covers +0x114..+0x11b; no independent read
    uint8_t bDepthStateDirtyMirror; // 0x11c: renamed from bDepthTestMirror - outer +0x148 is the committed depth-state first byte; 0x9f0464 commit gating, 0x9f057c/0x9f058c clear dirty and copy state
    uint8_t bDepthWriteMirror; // 2.3.1: renamed from bDepthTestMirror - outer +0x149 compared with +0x155 (0x9f04b8/0x9f04c0) and drives glDepthMask 0x9f04cc
    uint8_t UNKNOWN_0x11E[2]; // 0x11e no independent read // 2.3.1: unverified
    uint32_t dwDepthFuncMirror; // 0x120 outer +0x14c; ctor 0x9f0624 init, 0x9f04e4 compares against +0x158
    float flPolygonOffsetMirror; // 0x124 outer +0x150; 0x9f0568 compares against the current value
    uint8_t bDepthStateDirty; // 0x128: renamed from bDepthTest - outer +0x154 is the current depth-state dirty byte; SetDepthBias 0x9dfc88 sets it, Commit 0x9f057c clears it
    uint8_t bDepthWrite; // 2.3.1: renamed from bDepthTest - outer +0x155; EnableDepthWrite 0x9dfc20 writes it; 0x9f04b8/0x9f04cc feed glDepthMask
    uint8_t UNKNOWN_0x12A[2]; // 0x12a copied wholesale by 0x9f0584/0x9f058c; no independent read // 2.3.1: unverified
    uint32_t dwDepthFunc; // 0x12c outer +0x158; 0x9ed694 init, 0x9dfc48 write, 0x9f0540/0x9f0550 glDepthFunc via table
    float flPolygonOffset; // 0x130 outer +0x15c; 0x9ed62c read, 0x9dfc70 write, 0x9f055c/0x9f0578 glPolygonOffset
    StencilState stencilFront; // 0x134 outer +0x160; 0x9f0658 writes constant {8,0,0,3} (0x4c7d30), 0x9f065c/0x9f0638/0x9f0660 write ref/mask/dirty, 0x9f0458/0x9f045c copy the current unit here
    StencilState stencilBack; // 0x154 outer +0x180; 0x9ed6f0 writes +0x154, 0x9f0664 writes {8,0,0,3}, 0x9f0424/0x9f0430/0x9f0434 read func/ref/mask
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto CommonReset(); // _ZN11RenderState11CommonResetEv @0x9ed618
    auto Reset(); // _ZN11RenderState5ResetEv @0x9ed458
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct Matrix4 {
    float m[16]; // GameRenderer ctor 0x008423c0: 18x64B identity matrices @0x328..0x7a7 (q0 stores at [x8+0x00..0x1f0]); cFreeCamera/cCameraInfo 64B matrix regions
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct Renderer : public HWRenderer {
    uint8_t treeResources[16]; // 0x208: ctor 0x9dd1ac str x20,[x19,#0x208] (self-reference x20=this+0x208) + 0x9dd1b0 str x20,[x19,#0x210]; dtor 0x9dd2ac add x20,x19,#0x208
    uint8_t qwField_0x208[8]; // 0x218: ctor 0x9dd1b4 str xzr,[x19,#0x218]; dtor 0x9dd2a0 ldr x8,[x19,#0x218] (tree node count)
    uint8_t cmdBuf[144]; // 0x220: ctor 0x9dd1a4 add x0,x19,#0x220 + 0x9dd1c4 bl 0xfa0290 (CommandBuffer ctor); dtor 0x9dd298/0x9dd29c
    uint64_t threadId; // 0x2b0: 0x9de434/0x9de450/0x9de454 select and read it, 0x9de458 compares with GetCurrentThreadID(); GameRenderer base ctor 0x837ca4 runs unadjusted, then 0x837ccc/0x837d08 write the first matrix to +0x2b8 (2.3.1: replaced mgrPointers[136])
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~Renderer(); // dtor D2 0x9dd258 / D0 0x9dd334
    // slot 2 __cxa_pure_virtual @0x11c9110 (pure; name unrecoverable)
    // slot 3 CommitRenderState 0x9f0324 (inherited from HWRenderer; committed inherited slot 0xfcbae8)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto BeginFrame(); // _ZN8Renderer10BeginFrameEv
    auto SetScissor(int, int, int, int); // _ZN8Renderer10SetScissorEiiii
    auto SetTexture(unsigned int, unsigned int); // _ZN8Renderer10SetTextureEjj
    auto ClearColour(); // _ZN8Renderer11ClearColourEv
    // [dropped: signature failed clang] auto DrawIndexed(unsigned int, Primitive_Type); // _ZN8Renderer11DrawIndexedEjN9Primitive4TypeE
    // [dropped: signature failed clang] auto DrawIndexed(Primitive_Type); // _ZN8Renderer11DrawIndexedEN9Primitive4TypeE
    // [dropped: signature failed clang] auto DrawIndexed(KleiMath::Matrix4<float> const&, unsigned int, Primitive_Type); // _ZN8Renderer11DrawIndexedERKN8KleiMath7Matrix4IfEEjN9Primitive4TypeE
    // [dropped: signature failed clang] auto DrawIndexed(KleiMath::Matrix4<float> const&, Primitive_Type); // _ZN8Renderer11DrawIndexedERKN8KleiMath7Matrix4IfEEN9Primitive4TypeE
    auto SetViewport(int, int, int, int); // _ZN8Renderer11SetViewportEiiii
    auto FlushAndWait(); // _ZN8Renderer12FlushAndWaitEv
    // [dropped: signature failed clang] auto SetBlendMode(BlendMode_Type); // _ZN8Renderer12SetBlendModeEN9BlendMode4TypeE
    auto SetDepthBias(float); // _ZN8Renderer12SetDepthBiasEf
    // [dropped: signature failed clang] auto SetDepthFunc(CompareFunc_Type); // _ZN8Renderer12SetDepthFuncEN11CompareFunc4TypeE
    // [dropped: signature failed clang] auto SetStencilOp(StencilOp_Type, StencilOp_Type, StencilOp_Type); // _ZN8Renderer12SetStencilOpEN9StencilOp4TypeES1_S1_
    auto SubmitRender(); // _ZN8Renderer12SubmitRenderEv
    auto CanFreeAssets(); // _ZN8Renderer13CanFreeAssetsEv
    auto CanInitAssets(); // _ZN8Renderer13CanInitAssetsEv
    auto CreateTexture(unsigned int, void const*, char const*, AsyncLoadRequestInfo*); // _ZN8Renderer13CreateTextureEjPKvPKcP20AsyncLoadRequestInfo
    auto ResetViewport(); // _ZN8Renderer13ResetViewportEv
    auto UpdateTexture(Texture*, unsigned int, char*); // _ZN8Renderer13UpdateTextureEP7TexturejPc
    auto DestroyTexture(HWTexture*); // _ZN8Renderer14DestroyTextureEP9HWTexture
    auto DisableScissor(); // _ZN8Renderer14DisableScissorEv
    auto SetClearColour(Colour); // _ZN8Renderer14SetClearColourE6Colour
    // [dropped: signature failed clang] auto SetFaceWinding(Winding_Type); // _ZN8Renderer14SetFaceWindingEN7Winding4TypeE
    auto SetIndexBuffer(unsigned int); // _ZN8Renderer14SetIndexBufferEj
    // [dropped: signature failed clang] auto SetStencilFunc(CompareFunc_Type, int, unsigned int); // _ZN8Renderer14SetStencilFuncEN11CompareFunc4TypeEij
    auto SetStencilMask(unsigned int); // _ZN8Renderer14SetStencilMaskEj
    auto EndRenderTarget(); // _ZN8Renderer15EndRenderTargetEv
    // [dropped: signature failed clang] auto SetFaceCullMode(CullMode_Type); // _ZN8Renderer15SetFaceCullModeEN8CullMode4TypeE
    auto SetVertexBuffer(unsigned int); // _ZN8Renderer15SetVertexBufferEj
    auto EnableDepthWrite(bool); // _ZN8Renderer16EnableDepthWriteEb
    auto GetCurrentEffect(); // _ZN8Renderer16GetCurrentEffectEv
    auto InitializeEffect(Effect*); // _ZN8Renderer16InitializeEffectEP6Effect
    auto ResetRenderState(); // _ZN8Renderer16ResetRenderStateEv
    // [dropped: signature failed clang] auto SetTextureFilter(unsigned int, FilterMode_Type, FilterMode_Type, MipFilterMode_Type); // _ZN8Renderer16SetTextureFilterEjN10FilterMode4TypeES1_N13MipFilterMode4TypeE
    // [dropped: signature failed clang] auto BeginRenderTarget(unsigned int, FBClear); // _ZN8Renderer17BeginRenderTargetEj7FBClear
    // [dropped: signature failed clang] auto BeginRenderTarget(unsigned int, unsigned int, FBClear); // _ZN8Renderer17BeginRenderTargetEjj7FBClear
    auto ClearDepthStencil(); // _ZN8Renderer17ClearDepthStencilEv
    auto EnableColourWrite(bool); // _ZN8Renderer17EnableColourWriteEb
    auto InitializeTexture(Texture*, unsigned int, void const*, bool); // _ZN8Renderer17InitializeTextureEP7TexturejPKvb
    auto LockUpdateTexture(Texture*, unsigned int, char*); // _ZN8Renderer17LockUpdateTextureEP7TexturejPc
    auto PopShaderConstant(char const*); // _ZN8Renderer17PopShaderConstantEPKc
    auto CreateRenderBuffer(unsigned int, unsigned int, unsigned int); // _ZN8Renderer18CreateRenderBufferEjjj
    auto CreateRenderTarget(unsigned int, unsigned int, unsigned int); // _ZN8Renderer18CreateRenderTargetEjjj
    auto EnableStencilWrite(bool); // _ZN8Renderer18EnableStencilWriteEb
    auto PushShaderConstant(char const*, unsigned int, float const*); // _ZN8Renderer18PushShaderConstantEPKcjPKf
    auto DestroyRenderBuffer(unsigned int); // _ZN8Renderer19DestroyRenderBufferEj
    auto DestroyRenderTarget(unsigned int); // _ZN8Renderer19DestroyRenderTargetEj
    auto SetVertexDescription(unsigned int); // _ZN8Renderer20SetVertexDescriptionEj
    // [dropped: signature failed clang] auto BeginRenderTargetImpl(RenderTarget*, unsigned int, FBClear); // _ZN8Renderer21BeginRenderTargetImplEP12RenderTargetj7FBClear
    auto PopShaderConstantEnum(unsigned int); // _ZN8Renderer21PopShaderConstantEnumEj
    auto PopShaderConstantHash(unsigned int); // _ZN8Renderer21PopShaderConstantHashEj
    auto GetShaderConstantValue(unsigned int); // _ZN8Renderer22GetShaderConstantValueEj
    auto InitializeOnMainThread(unsigned int); // _ZN8Renderer22InitializeOnMainThreadEj
    auto PushShaderConstantEnum(unsigned int, unsigned int, float const*); // _ZN8Renderer22PushShaderConstantEnumEjjPKf
    // [dropped: signature failed clang] auto PushShaderConstantEnum(unsigned int, KleiMath::Matrix4<float> const&); // _ZN8Renderer22PushShaderConstantEnumEjRKN8KleiMath7Matrix4IfEE
    auto PushShaderConstantHash(unsigned int, unsigned int, float const*); // _ZN8Renderer22PushShaderConstantHashEjjPKf
    // [dropped: signature failed clang] auto PushShaderConstantHash(unsigned int, KleiMath::Matrix4<float> const&); // _ZN8Renderer22PushShaderConstantHashEjRKN8KleiMath7Matrix4IfEE
    auto InitializeOffMainThread(); // _ZN8Renderer23InitializeOffMainThreadEv
    auto CreateRenderBuffer_Internal(unsigned int, unsigned int, unsigned int, RenderBufferWrapper*); // _ZN8Renderer27CreateRenderBuffer_InternalEjjjP19RenderBufferWrapper
    // [dropped: signature failed clang] auto Draw(unsigned int, unsigned int, Primitive_Type); // _ZN8Renderer4DrawEjjN9Primitive4TypeE
    // [dropped: signature failed clang] auto Draw(unsigned int, Primitive_Type); // _ZN8Renderer4DrawEjN9Primitive4TypeE
    // [dropped: signature failed clang] auto Draw(KleiMath::Matrix4<float> const&, unsigned int, unsigned int, Primitive_Type); // _ZN8Renderer4DrawERKN8KleiMath7Matrix4IfEEjjN9Primitive4TypeE
    // [dropped: signature failed clang] auto Draw(KleiMath::Matrix4<float> const&, unsigned int, Primitive_Type); // _ZN8Renderer4DrawERKN8KleiMath7Matrix4IfEEjN9Primitive4TypeE
    auto Clear(); // _ZN8Renderer5ClearEv
    auto DemoTest(int); // _ZN8Renderer8DemoTestEi
    auto EndFrame(); // _ZN8Renderer8EndFrameEv
    auto Finalize(); // _ZN8Renderer8FinalizeEv
    auto SetEffect(unsigned int); // _ZN8Renderer9SetEffectEj
};

struct ShaderConstantSet {
    uint32_t dwFreeConstantIdx; // ctor: str xzr,[x0] (@0x009db220); Push @0x009e6820: assert 'mFreeConstantIdx + num_floats <= MAX_NUM_FLOATS' vs 0x2000, then dwField_0x00 += num_floats
    uint32_t dwPushCounter; // ctor @0x009db238-0x009db25c: ldr w9,[x19,#4]; add w9,#1; str
    uint32_t dwCommittedIdx; // ctor: str wzr,[x0,#0x8]; after SetShaderConstantDefaults: ldr w8,[x19]; str w8,[x19,#8]
    uint8_t UNKNOWN_0x0C[4]; // alignment gap
    uint8_t pDataStack[32768]; // ctor calls eastl::fixed_hash_map<u32,u32,32,33> ctor on this+0x8010 (@0x009db234, thunk 0x00ea8c10) -> stack spans 0x10..0x8010; Push assert MAX_NUM_FLOATS=0x2000 floats = 0x8000 bytes; memcpy(pDataStack + idx*4, ...)
    uint8_t fixedHashMap[896]; // eastl fixed_hash_map ctor @this+0x8010; ctor walks bucket pointers at this+0x8018..0x8068 (0x8018+0x20/0x30/0x48/0x50)
    uint8_t nodePool[4648]; // ctor @0x009db250: first=this+0x83b8, [0x8390]=end=this+0x95b8 -> pool 0x8390..0x95b8; new(0x95b8) confirms total
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto PopShaderConstant(DataVecInfo&); // _ZN17ShaderConstantSet17PopShaderConstantERNS_11DataVecInfoE @0x9e6a28
    auto PushShaderConstant(DataVecInfo&, unsigned int, unsigned int, float const*); // _ZN17ShaderConstantSet18PushShaderConstantERNS_11DataVecInfoEjjPKf @0x9e6820
    auto PushShaderConstantHash(unsigned int, unsigned int, unsigned int, float const*); // _ZN17ShaderConstantSet22PushShaderConstantHashEjjjPKf @0x9dceb8
    auto SetShaderConstantDefaults(); // _ZN17ShaderConstantSet25SetShaderConstantDefaultsEv @0x9e5f4c
};

struct VertexBuffer : public HWBuffer {
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~VertexBuffer(); // dtor D2 0x9f0ea4 / D0 next slot
    virtual __ret TargetType(); // _ZN12VertexBuffer10TargetTypeEv @0x9f0e9c
};

struct UIRenderAssetManager { // polymorphic (2.3.1 vtable 0xfc6f50, 2 slots); explicit pVtable dropped - implicit vptr
    GameRenderer* pRenderer; // added @0x08: 2.3.1 ctor 0x846110 stp x8,x1,[x0] stores renderer ptr, read back @0x846364 (1.1.28 ctor 0x85076c same store)
    uint32_t dwVertDescHandle; // @0x10: 2.3.1 0x84617c stores handle (1.1.28 0x8507d8 wrote 0x10) - shifted +0x08
    uint32_t dwEffectHandle_ui; // @0x14: 2.3.1 0x8461a8 (1.1.28 0x850804 wrote 0x14) - shifted +0x08
    uint32_t dwEffectHandle_yuv; // @0x18: 2.3.1 0x8461d4 (1.1.28 0x850830 wrote 0x18) - shifted +0x08
    uint32_t dwEffectHandle_anim; // @0x1c: 2.3.1 0x846200 (1.1.28 0x85085c wrote 0x1c) - shifted +0x08
    uint32_t dwEffectHandle_anim_holo; // @0x20: 2.3.1 0x846228 loads shaders/ui_anim_holo.ksh and 0x846280 saves the effect handle, released via EffectManager @0x8463b0/0x8463b8 (1.1.28 0x8508dc wrote 0x20) - shifted +0x08
    uint32_t dwVbHandle; // @0x24: 2.3.1 0x8462e4/0x8462e8 CreateVB and save the vertex buffer, released via VertexBuffer manager @0x8463c0/0x8463c8 - renamed from dwField_0x1c (shifted +0x08)
    Batcher* pBatcher; // @0x28: 2.3.1 0x846304 stores, read back @0x8463cc (1.1.28 0x850960 wrote 0x20) - shifted +0x08
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~UIRenderAssetManager(); // dtor D1/D2 0x84634c / D0 0x8463f8 (2.3.1 vtable 0xfc6f50)
};

struct TDataCacheBase { // 2.3.1: polymorphic, 4 slots, implicit vptr @0x00 (non-polymorphic pVtable was shifting every derived field by 8B)
    // --- virtuals (vtable slot order; Phase H; 4 slots) ---
    virtual __ret DrawCacheRender(GameRenderer*, Camera const&, TRenderCache*) const = 0; // slot 0 (TDataCacheMiniMapRenderer 0x7d42e0, TDataCacheMiniMapComponent 0x7cbff0)
    virtual __ret HasMaskOutline() const; // slot 1 (0x7b5d24; inherited unless overridden)
    virtual ~TDataCacheBase(); // slots 2-3 (empty dtor 0x7c4c9c); derived D1/D0 0x7d42e4/0x7d42e8
};

struct TDataCacheMiniMapRenderer : public TDataCacheBase {
    void* apCommands; // @0x08: 2.3.1 0x7cf20c str x20,[x9,#0x8] (32-slot fixed array 0x08..0x107); 0x7d3c9c ldr x0,[x21,x20<<3]
    uint8_t pad_0x10[248]; // 0x10..0x107 merge gap-fill; 2.3.1 AddQueuedCommand 0x7cf1b8 caps at 0x20 and writes this+8+8*i
    uint32_t nNumQueuedCommands; // @0x108: 2.3.1 ctor 0x7d42b8 str wzr; 0x7cf1ac ldr w8,[x0,#0x108] + 0x7cf1b8 cmp w8,#0x20
    uint8_t bField_10c; // @0x10c: 2.3.1 ctor 0x7d42bc strb wzr
    uint8_t pad_0x10d[3]; // merge gap-fill
    uint32_t dwField_110; // @0x110: 2.3.1 ctor 0x7d42c0 str wzr
    uint8_t UNKNOWN_0x114[12]; // 0x114..0x11f: ctor 0x7d42b0 and CacheRender 0x7d0bd8 leave untouched // 2.3.1: unverified
    uint16_t wField_120; // @0x120: 2.3.1 ctor 0x7d42c8 strh wzr
    uint8_t bField_122; // @0x122: 2.3.1 ctor 0x7d42cc strb wzr
    uint8_t UNKNOWN_0x123[65]; // 0x123..0x163: ctor and CacheRender leave untouched // 2.3.1: unverified
    uint32_t dwField_164; // @0x164: 2.3.1 ctor 0x7d42d0 str wzr
    uint8_t UNKNOWN_0x168[88]; // 0x168..0x1bf tail; CacheInitializeResources 0x7d3ba8-0x7d3bd8 allocates 0x1c0, no access here // 2.3.1: unverified
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret DrawCacheRender(GameRenderer*, Camera const&, TRenderCache*) const override; // 2.3.1 slot0 0x7d42e0 (vtable 0xfc3d58)
    // slot1 HasMaskOutline inherited from TDataCacheBase (0x7b5d24)
    virtual ~TDataCacheMiniMapRenderer(); // 2.3.1 slot2 D1/D2 0x7d42e4 / slot3 D0 0x7d42e8
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto AddQueuedCommand(TDataCacheMinimapComponentCommand*); // _ZN25TDataCacheMiniMapRenderer16AddQueuedCommandEP33TDataCacheMinimapComponentCommand @0x7cf1a0 (2.3.1)
    auto ProcessQueuedCommands(); // _ZN25TDataCacheMiniMapRenderer21ProcessQueuedCommandsEv @0x7d3c74 (2.3.1)
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct ImageNode : public SceneGraphNode {
    float pSize[2]; // 2.3.1 0x8501e4 stur d0(movi -1 pair),[x19,#0xb4]
    uint8_t UNKNOWN_0xbc[8]; // 2.3.1 0x850154 stur xzr,[x8,#-0x3c] (x8=this+0xfc) zeroes 0xc0-0xc7; 0xbc member boundary unproven // 2.3.1: unverified
    uint32_t UNKNOWN_0xc4; // 2.3.1 0x850154 covers 0xc4-0xc7; no independent width/semantics // 2.3.1: unverified
    float flAlphaMin; // 2.3.1 0x850158 stur q0,[x8,#-0x34] (x8=this+0xfc -> 0xc8), constant pool vector
    uint8_t pad_0xcc[4]; // same q0 store covers 0xcc
    float pVOffset[3]; // 2.3.1 0x850184 str d0,[x19,#0xd0]; 0x85018c str w8,[x19,#0xd8]
    uint32_t dwField_DC; // 2.3.1 0x8501c0 stur x8,[x19,#0xdc] (KleiMath::Vector2::Zero low half)
    float flField_E0; // same 8B store high half
    float pVEffectParams[2]; // 2.3.1 0x8501dc stp wzr,wzr,[x19,#0xe4]
    uint32_t dwColour_0xEC; // 2.3.1 0x8501e8 str w8,[x19,#0xec] (Colour::White)
    float pVField_F0[2]; // 2.3.1 0x8501ac str d0(1.0,1.0),[x19,#0xf0]
    float pVField_F8; // resized from float[3]; 2.3.1 0x8501cc str w9(0x3f800000),[x19,#0xf8] (one 1.0f)
    uint8_t pField_0xFC[8]; // 2.3.1 0x85014c str x11,[x8,#0xfc]! stores the global string data pointer (unaligned 8B, covers 0xfc-0x103)
    uint32_t dwField_0x104; // renamed from UNKNOWN_0x100; 2.3.1 0x850160 writes the associated 32-bit value at 0x104 // 2.3.1: unverified
    float pVField_108[2]; // 2.3.1 0x8501bc str d1,[x19,#0x108]
    float pVField_110[4]; // 2.3.1 0x8501c8 str q0(Vector4 Zero),[x19,#0x110]
    uint8_t UNKNOWN_0x120[16]; // 2.3.1 ctor has no 0x120 write // 2.3.1: unverified
    uint16_t wField_0x130; // 2.3.1 0x850164 strh wzr,[x8,#0x34] (x8=0xfc -> 0x130)
    uint8_t bField_0x132; // 2.3.1 0x8501d4 strb wzr,[x19,#0x132]
    uint8_t UNKNOWN_0x133; // 2.3.1: no 0x133 write // 2.3.1: unverified
    uint8_t qwField_0x134[8]; // 2.3.1 0x850168 str x11,[x8,#0x38] (x8=0xfc -> 0x134; global string data pointer, unaligned 8B)
    uint32_t dwField_0x13C; // 2.3.1 0x85016c str w9,[x8,#0x40] (x8=0xfc -> 0x13c); new(0x140) @Startup 0x00708744
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret RendersAlpha() const; // _ZNK9ImageNode12RendersAlphaEv @0x85b0e4
    virtual ~ImageNode(); // dtor D2 0x850484 / D0 0x850498
    virtual __ret GetPrototype() const; // _ZNK9ImageNode12GetPrototypeEv @0x85b0ec
    // [dropped: signature failed clang] virtual __ret DoCacheForRender(KleiMath::Matrix4<float> const&, std::__ndk1::vector<TDataCacheSceneNode*, std::__ndk1::allocator<TDataCacheSceneNode*> >&) const; // _ZNK9ImageNode16DoCacheForRenderERKN8KleiMath7Matrix4IfEERNSt6__ndk16vectorIPN14SceneGraphNode19TDataCacheSceneNodeENS5_9allocatorIS9_EEEE @0x85adf0
    virtual __ret DrawCacheRender(GameRenderer*, TDataCacheBase const*, Camera const&, TRenderCache*, bool) const; // _ZNK9ImageNode15DrawCacheRenderEP12GameRendererPKN14SceneGraphNode14TDataCacheBaseERK6CameraP12TRenderCacheb @0x85b078
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetTexture(cHashedString, cHashedString); // _ZN9ImageNode10SetTextureE13cHashedStringS0_ @0x85a4bc
    auto GetBlendMode(); // _ZN9ImageNode12GetBlendModeEv @0x85a71c
    // [dropped: signature failed clang] auto SetBlendMode(BlendMode_Type); // _ZN9ImageNode12SetBlendModeEN9BlendMode4TypeE @0x85a724
    auto SetAlphaRange(float, float); // _ZN9ImageNode13SetAlphaRangeEff @0x85a774
    auto GetTextureHandle(); // _ZN9ImageNode16GetTextureHandleEv @0x85a660
    auto SetTextureHandle(unsigned int); // _ZN9ImageNode16SetTextureHandleEj @0x85a668
    auto SetSize(KleiMath::Vector2<float> const&); // _ZN9ImageNode7SetSizeERKN8KleiMath7Vector2IfEE @0x85a710
    auto SetTint(Colour const&); // _ZN9ImageNode7SetTintERK6Colour @0x85a780
    auto SetEffect(char const*); // _ZN9ImageNode9SetEffectEPKc @0x85a78c
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct ParticleBufferRenderer : public SceneGraphNode {
    uint8_t UNKNOWN_0xb4[4]; // alignment padding to 8
    Renderer* pRenderer; // ctor 0x007e7f84 stp x21,x19,[x20,#0xb8] (param_1); retypeJ-D
    ParticleEmitter* pEmitter; // ctor 0x007e7f84 stp (param_2 ParticleEmitter*); retypeJ-B
    uint32_t dwField_0xc8; // ctor 0x007e7f98 str w8,[x20,#0xc8] where w8=[x21(GameRenderer)+0x988]
    uint8_t UNKNOWN_0xcc[4]; // tail padding
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret RendersAlpha() const; // _ZNK22ParticleBufferRenderer12RendersAlphaEv @0x7e9dd8
    virtual __ret ManualSortOrder() const; // _ZNK22ParticleBufferRenderer15ManualSortOrderEv @0x7e9de0
    virtual ~ParticleBufferRenderer(); // dtor D2 0x7e7fb8 / D0 next slot
    virtual __ret GetPrototype() const; // _ZNK22ParticleBufferRenderer12GetPrototypeEv @0x7e9dec
    // [dropped: signature failed clang] virtual __ret DoCacheForRender(KleiMath::Matrix4<float> const&, std::__ndk1::vector<TDataCacheSceneNode*, std::__ndk1::allocator<TDataCacheSceneNode*> >&) const; // _ZNK22ParticleBufferRenderer16DoCacheForRenderERKN8KleiMath7Matrix4IfEERNSt6__ndk16vectorIPN14SceneGraphNode19TDataCacheSceneNodeENS5_9allocatorIS9_EEEE @0x7e9a80
    virtual __ret DrawCacheRender(GameRenderer*, TDataCacheBase const*, Camera const&, TRenderCache*, bool) const; // _ZNK22ParticleBufferRenderer15DrawCacheRenderEP12GameRendererPKN14SceneGraphNode14TDataCacheBaseERK6CameraP12TRenderCacheb @0x7e9d7c
    // [dropped: signature failed clang] virtual __ret CalculateAABB(KleiMath::Matrix4<float> const&, KleiMath::Matrix4<float> const&) const; // _ZNK22ParticleBufferRenderer13CalculateAABBERKN8KleiMath7Matrix4IfEES4_ @0x7e7fe0
};

struct HWTexture : public BaseTexture { // inherited BaseTexture::pMipData@0x08 (0x9f20b8) and dwFlags@0x10 (0x9f21d0); own fields start after bSingleMip@0x39
    uint32_t dwGlTextureId; // 0x3c: glGenTextures writes low half (2.3.1 0x9f21b4 add x1,x0,#0x3c + 0x9f21c4 bl; 1.1.28 0x9efc68/0x9efc78)
    uint32_t dwWrapS; // 0x40 wrap S (2.3.1 0x9f22b4 str d0,[x19,#0x40] dup #0x812f; 1.1.28 0x9efd68)
    uint32_t dwWrapT; // 0x44 wrap T (2.3.1 0x9f22b4 high dword; 1.1.28 0x9efd68)
    uint32_t dwFilterMin; // 0x48 min filter (2.3.1 0x9f22b8 stp w8,w10,[x19,#0x48]; 1.1.28 0x9efd6c)
    uint32_t dwFilterMag; // renamed from dwField_0x4c: 0x4c mag filter (2.3.1 0x9f22b8 high dword, 0x9f22b8 stp; 0x9f20a0 str wzr)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~HWTexture(); // dtor D1/D2 0x9f1c34 / D0 0x9f1c90 (2.3.1 vtable 0xfcca00)
    virtual __ret Destroy(); // 2.3.1 slot 0x9f2110 (1.1.28 @0x9efbc4)
    virtual __ret DeserializeData(BinaryBufferReader*, bool); // 2.3.1 slot 0x9f23d0 (1.1.28 @0x9efe84)
    virtual __ret LockUpdateTexture(int, char*); // 2.3.1 slot 0x9f2cdc (1.1.28 @0x9f0790)
    virtual __ret InternalSerialize(StreamWriter&) const; // 2.3.1 slot 0x9f210c (1.1.28 @0x9efbc0)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Initialize(); // _ZN9HWTexture10InitializeEv @0x9ef7a8 (1.1.28)
    auto Destroy_Impl(unsigned int); // _ZN9HWTexture12Destroy_ImplEj @0x9efbf8 (1.1.28)
    // [dropped: signature failed clang] auto GetBlockSize(PixelFormat_Type); // _ZN9HWTexture12GetBlockSizeEN11PixelFormat4TypeE @0x9ef914 (1.1.28)
    // [dropped: signature failed clang] auto SizeInMemory(PixelFormat_Type, unsigned int, unsigned int); // _ZN9HWTexture12SizeInMemoryEN11PixelFormat4TypeEjj @0x9ef7c0 (1.1.28)
    auto CreateHardwareTexture(BinaryBufferReader*, unsigned int&, unsigned int&); // _ZN9HWTexture21CreateHardwareTextureEP18BinaryBufferReaderRjS2_ @0x9efc4c (1.1.28)
    auto CreateHardwareTexture_SecondaryMIP(BinaryBufferReader*, unsigned int&, unsigned int&); // _ZN9HWTexture34CreateHardwareTexture_SecondaryMIPEP18BinaryBufferReaderRjS2_ @0x9efd7c (1.1.28)
};

struct ShadowRenderer : public SceneGraphNode {
    uint32_t dwTextureHandle; // added @0xb4: 2.3.1 ctor 0x7f2df8 writes -1; SetTexture 0x7f2c18/0x7f2c2c reads and releases old handle (1.1.28 SetTexture 0x801620 wrote 0xb4)
    uint32_t dwVertDescHandle; // @0xb8: 2.3.1 0x7f2e64 stores vertex desc; dtor 0x7f2cf4 reads, 0x7f2cfc releases via VertexDescription manager (1.1.28 0x801808 wrote 0xb8) - shifted +0x04
    uint32_t dwEffectHandle; // @0xbc: 2.3.1 0x7f2e90 stores effect handle; dtor 0x7f2cdc reads, 0x7f2cec releases via EffectManager (1.1.28 0x801834 wrote 0xbc) - shifted +0x04; former pad_0xbc removed (gap now occupied)
    ShadowManagerComponent* pShadowManagerComponent; // @0xc0: 2.3.1 0x7f2df4 stp x21,x20,[x19,#0xc0] (param2); retypeJ-A
    Renderer* pRenderer; // @0xc8: 2.3.1 0x7f2df4 (param3); dtor 0x7f2cd8 ldr x9,[x0,#0xc8]; retypeJ-A
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret RendersAlpha() const; // 1.1.28 @0x801e74 (slot order unchanged in 2.3.1, 16 slots)
    virtual __ret ManualSortOrder() const; // 1.1.28 @0x801e7c
    virtual ~ShadowRenderer(); // 2.3.1 slot5 D2 0x7f2cc0 (vtable 0xfc4e58, 16 slots; slot order unchanged)
    virtual __ret GetPrototype() const; // 1.1.28 @0x801e84
    virtual __ret DoCacheForRender(KleiMath::Matrix4 const&, std::__ndk1::vector<TDataCacheSceneNode*, std::__ndk1::allocator<TDataCacheSceneNode*> >&) const override; // 2.3.1 slot8 0x7f3294 (1.1.28 @0x801c38)
    virtual __ret DrawCacheRender(GameRenderer*, TDataCacheBase const*, Camera const&, TRenderCache*, bool) const override; // 2.3.1 slot9 0x7f3424 (1.1.28 @0x801dc8)
    virtual __ret CalculateAABB(KleiMath::Matrix4 const&, KleiMath::Matrix4 const&) const override; // 2.3.1 slot13 0x7f2f18 (1.1.28 @0x8018bc)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetTexture(char const*); // _ZN14ShadowRenderer10SetTextureEPKc @0x801590 (1.1.28; 2.3.1 body 0x7f2c18)
    auto InitializePrototype(); // _ZN14ShadowRenderer19InitializePrototypeEv @0x800d74 (1.1.28)
};

struct TDataCacheMiniMapComponent : public TDataCacheBase {
    uint8_t UNKNOWN_0x08[72]; // 0x08..0x4f: ctor 0x7cbdfc and CacheForRender 0x7cbb48 show no body access // 2.3.1: unverified
    uint8_t abZero_50[24]; // 0x50..0x67: 2.3.1 ctor 0x7cbe1c clears 0x58, 0x7cbe18 clears 0x60/0x68; 0x50..0x57 no access; dtor 0x7cc000 reads 0x58, 0x7cc010 writes 0x60 // 2.3.1: unverified
    uint8_t pad_0x68[8]; // 0x68..0x6f: cleared by 2.3.1 ctor 0x7cbe18
    MiniMapComponent* pMiniMapComponent_70; // 0x70: 2.3.1 ctor 0x7cbe2c stp x1,xzr,[x0,#0x70] (param1 @0x70, 0x78 cleared); retypeJ-B
    void* pCommandList_78; // 0x78: 2.3.1 ctor 0x7cbe4c str x0,[x19,#0x78] (new(0x10)); 0x7cbe6c str w9,[x0] count, 0x7cbe7c str x0,[x8,#0x8] data
    TDataCacheMiniMapRenderer* pMiniMapRendererCache_80; // 0x80: MiniMapComponent::CacheForRender 0x7cbda8 calls MiniMapRenderer::CacheForRender, 0x7cbdac str x0,[x20,#0x80]; retypeJ-B
    bool bFlag_88; // 0x88: 2.3.1 ctor 0x7cbe28 writes 0; CacheForRender 0x7cbdbc writes 1 when host flag set
    uint8_t UNKNOWN_0x89[7]; // 0x89..0x8f tail pad (alloc 0x90 @0x7cbb88-0x7cbb9c); no field access // 2.3.1: unverified
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret DrawCacheRender(GameRenderer*, Camera const&, TRenderCache*) const; // 2.3.1 slot0 0x7cbff0 (vtable 0xfc3aa0)
    virtual __ret HasMaskOutline() const; // 2.3.1 slot1 inherited TDataCacheBase virtual 0x7b5d24 (inserted slot; dtor moved after it)
    virtual ~TDataCacheMiniMapComponent(); // 2.3.1 slot2 D1/D2 0x7cbff4 / slot3 D0 0x7cc01c
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct sBuildSymbolFrame {
    uint32_t dwFrameStart; // LoadFile init elem[0]=0; fill loop store at frame+0x00 (ReadUInt)
    uint32_t dwFrameCount; // fill loop store at frame+0x04 (baseline semantic prior; dword region 0x00..0x17 read in order)
    uint32_t dwVertexStart; // init qword [1]=0xffffffff -> dwords +8/+0xc = -1
    uint32_t dwVertexCount; // init -1; version<5 fill store at +0x08 region
    uint32_t dwVertexStart2; // init -1
    uint32_t dwVertexCount2; // init -1
    float flBBMinX; // init 0xc2480000c2480000 = -50.0f/-50.0f at +0x18/+0x1c; fill: *(float*)(frame+0x18)=fVar64-fVar63
    float flBBMinY; // init -50.0; fill: *(float*)(frame+0x1c)=fVar65-fVar61
    float flBBMaxX; // init 0x4248000042480000 = +50.0f at +0x20/+0x24; fill: (fVar67+fVar64)-fVar63 @+0x20
    float flBBMaxY; // init +50.0; fill: fVar61+fVar65 @+0x24
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct Texture : public HWTexture { // no own data: pMipChain/pMipData is BaseTexture::pMipData@0x08, bSingleMip@0x38 is BaseTexture, GL id/wrap/filter 0x3c..0x4f live in HWTexture; size 0x50 (0x9d54e8/0x9de9bc)
    // 2.3.1: 0x9f2258 loads the chain ptr (BaseTexture::pMipData@0x08) and 0x9f2270 walks stride 0x18; 0x9f265c writes BaseTexture::bSingleMip@0x38
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~Texture(); // dtor D0 0x75ba70 (2.3.1 vtable 0xfc0370); HWTexture D1 inherited 0x9f1c34
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct GameRenderer : public Renderer {
    uint8_t pMatrices[1280]; // 2.3.1 ctor 0x837ccc add x8,x19,#0x2b8; 20 x Matrix4 (64B each) copied over 0x2b8-0x7b7 (resized from 1152)
    uint8_t ptrArray[160]; // 2.3.1 ctor 0x837d18..0x837d98 writes 20 pointer slots 0x7b8-0x857; 0x838c20 indexes the table
    uint8_t UNKNOWN_0x858[80]; // 2.3.1 SetMatrix 0x838c24 stores a per-slot matrix version at [x8,#0x858] (1.1.28 0x843354 wrote 0x848); shifted +0x10
    uint32_t dwField_0x8a8; // 2.3.1 ctor 0x837cb4 str wzr,[x19,#0x8a8]
    uint8_t UNKNOWN_0x8ac[32]; // 2.3.1 SetMatrix 0x838be0/0x838bf4/0x838c04 indexes layer tables from 0x8ac; full 32B boundary unverified // 2.3.1: unverified
    uint32_t dwField_0x8cc; // 2.3.1 ctor 0x837cb8 str wzr,[x19,#0x8cc]
    uint8_t UNKNOWN_0x8d0[120]; // 2.3.1 ctor 0x837fec-0x838000 zeroes 0x8f0-0x947; 0x8d0-0x8ef and old field boundaries unverified // 2.3.1: unverified
    Timer timer; // 0x948..0x957: 2.3.1 ctor 0x837cac add x0,x19,#0x948 + 0x837cc4 bl Timer ctor (0xa7c514 via GOT 0x101b338; 0xa7c51c..0x7c524 passes this as timespec*)
    uint8_t UNKNOWN_0x958[32]; // 2.3.1 0x837d54 x10=this+0x958; 0x837d88 zeroes 0x968; 0x837fdc writes 0x958; 32B unverified // 2.3.1: unverified
    cApplication* pField_0x978; // 2.3.1 ctor 0x837ce4 str x20,[x19,#0x978] (ctor arg 2)
    uint32_t dwField_0x980; // 2.3.1 ctor 0x837cf8 str w10(1),[x19,#0x980]
    uint8_t UNKNOWN_0x984[24]; // 2.3.1 ctor 0x837fe4/0x838008 write two -1 qwords at 0x984-0x993; full 24B unverified // 2.3.1: unverified
    uint32_t dwField_0x99C; // 2.3.1 ctor 0x837ce8 str w11(-1),[x19,#0x99c]
    uint8_t pad_0x9a0[4]; // 2.3.1: no independent access; 0x837cec writes the next field at 0x9a4 // 2.3.1: unverified
    uint32_t dwField_0x9a4; // 2.3.1 ctor 0x837cec str w11(-1),[x19,#0x9a4]; new(0x9a8) @Startup 0x00708a28-0x00708a3c
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~GameRenderer(); // dtor D2 0x838034 / D0 0x838130
    virtual __ret ShowError(char const*, char const*) const; // _ZNK12GameRenderer9ShowErrorEPKcS1_ @0x843670
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto BeginFrame(); // _ZN12GameRenderer10BeginFrameEv @0x843384
    auto SetupMatrices(cGame*); // _ZN12GameRenderer13SetupMatricesEP5cGame @0x842f04
    auto PopActiveLayer(); // _ZN12GameRenderer14PopActiveLayerEv @0x842d30
    // [dropped: signature failed clang] auto PushActiveLayer(RenderLayer_Type); // _ZN12GameRenderer15PushActiveLayerEN11RenderLayer4TypeE @0x842b68
    auto ClearDebugRender(); // _ZN12GameRenderer16ClearDebugRenderEv @0x843558
    // [dropped: signature failed clang] auto GetDebugRenderer(RenderLayer_Type); // _ZN12GameRenderer16GetDebugRendererEN11RenderLayer4TypeE @0x843544
    auto GetGraphRenderer(); // _ZN12GameRenderer16GetGraphRendererEv @0x843550
    // [dropped: signature failed clang] auto RenderDebugLayer(RenderLayer_Type); // _ZN12GameRenderer16RenderDebugLayerEN11RenderLayer4TypeE @0x843398
    auto RenderGraphLayer(); // _ZN12GameRenderer16RenderGraphLayerEv @0x843468
    // [dropped: signature failed clang] auto CleanupDebugLayer(RenderLayer_Type, TDataCacheDebugRenderer const*); // _ZN12GameRenderer17CleanupDebugLayerEN11RenderLayer4TypeEPK23TDataCacheDebugRenderer @0x84379c
    auto GetElapsedSeconds(); // _ZN12GameRenderer17GetElapsedSecondsEv @0x842884
    auto ClearGraphRenderer(); // _ZN12GameRenderer18ClearGraphRendererEv @0x843644
    auto GetCorrectionFactors(cGame*, float&, float&, float&, float&); // _ZN12GameRenderer20GetCorrectionFactorsEP5cGameRfS2_S2_S2_ @0x842de4
    // [dropped: signature failed clang] auto RenderCacheDebugLayer(RenderLayer_Type, TDataCacheDebugRenderer const*); // _ZN12GameRenderer21RenderCacheDebugLayerEN11RenderLayer4TypeEPK23TDataCacheDebugRenderer @0x8436ac
    auto InitializeOnMainThread(unsigned int); // _ZN12GameRenderer22InitializeOnMainThreadEj @0x84288c
    auto ReleaseRenderResources(); // _ZN12GameRenderer22ReleaseRenderResourcesEv @0x84365c
    auto InitializeOffMainThread(); // _ZN12GameRenderer23InitializeOffMainThreadEv @0x842890
    auto EndFrame(); // _ZN12GameRenderer8EndFrameEv @0x843394
    // [dropped: signature failed clang] auto SetMatrix(RenderMatrix_Type, KleiMath::Matrix4<float> const&); // _ZN12GameRenderer9SetMatrixEN12RenderMatrix4TypeERKN8KleiMath7Matrix4IfEE @0x8432a8
};

// ---------------------------------------------------------------------------
// UI / Widgets / Screens
// ---------------------------------------------------------------------------
struct ControlMapper {
    IInputManager* pInputManager; // str x2,[x0] (param_3 IInputManager*); retypeJ-B
    uint16_t wIsMapping; // strh wzr (decompile *(undefined2*)(this+8)=0)
    uint8_t pad_0xa[2]; // merge gap-fill
    uint32_t nMaxDeviceId; // = Input::IInputManager::MaxDeviceId
    Control mControl; // str d8,[x0,#0x10] = 0x0000000500000066 => Control{dwId=0x66,dwType=5} at +0x10
    uint32_t nLastInputId; // = 0xffffffff (str w(-1),[this+0x28])
    uint8_t pad_0x2c[4]; // merge gap-fill
    ControlMapper* pSelf; // *(ControlMapper**)(this+0x30) = this; retypeJ-B: hint: *(ControlMapper**)(this+0x30) = this (back-pointer store at +0x30)
    void* pfnOnControlMapped; // *(code**)(this+0x38) = OnControlMapped
    uint8_t UNKNOWN_0x40[32]; // stp q0,q0,[x0,#0x30] + stur q0,[x0,#0x4c] zero 0x40..0x5b; baseline mapping-scratch/vector slots, semantics unknown
    cGame* pGame; // str x1,[x0,#0x60] (param_2 cGame*); retypeJ-B
};

// 2.3.1: cStreamInput (288 B); ctor @0x9a635c stores cNetworkManager* at +0x118,
// Main @0x9a65e0, ExecuteQueuedInput @0x9a6688, PushCommand @0x9a651c.
struct cStreamInput {
    uint8_t UNKNOWN_0x0[0x118];
    cNetworkManager* pNetworkManager; // ctor 0x9a635c: str x1(param),[x0,#0x118] (was inside base[288])
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Main(); // _ZN12cStreamInput4MainEv @0x9a65e0
    auto ExecuteQueuedInput(); // _ZN12cStreamInput18ExecuteQueuedInputEv @0x9a6688
    auto PushCommand(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&); // _ZN12cStreamInput11PushCommandERNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x9a651c
};

// 2.3.1: ctor @0x962124 calls cStreamInput ctor @0x9a635c and stores &std::cin @+0x120;
// vtable _ZTV13cConsoleInput @0x0ec99d8 (Main slot @+0x20 = cStreamInput::Main).
struct cConsoleInput {
    cStreamInput base; // 0x0..0x11f; 288 B
    NdkIstream* pStreamIn; // 0x120; 2.3.1 ctor @0x962124: str x9,[x19,#0x120] (&std::__ndk1::cin)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto PushCommand(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&); // _ZN13cConsoleInput11PushCommandERNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x962210
    auto DoExecuteQueuedCommand(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&); // _ZN13cConsoleInput22DoExecuteQueuedCommandERNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x962160
    auto DoGetLine(char*, int); // _ZN13cConsoleInput9DoGetLineEPci @0x962214
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct cUnpackModThread { // MISSING_ON_ANDROID: never instantiated in this build; flat C form kept
    uint8_t pThread[120];
    uint8_t pStrs[12];
    uint8_t pUgcResult[288];
    SteamWorkshop* pWorkshop; // retypeJ-D: name prior: pWorkshop == SteamWorkshop (forward-declared in types_android.h); UnpackModThread processes Steam 
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
struct FileOpResult : public SSResult {
    uint8_t UNKNOWN_0x60[256]; // 0x60..0x15f: 0x9d40a4-0x9d40c8 zero 8x stp q0,q0; Copy 8x q (0x9d4430..0x9d442c)
    uint32_t nField_0x160; // 0x160 0x9d40a0 str wzr,[x19,#0x160]; Copy 0x9d4404 ldr w8,[x20,#0x160] + 0x9d440c str w8,[x19,#0x160]
    uint8_t pad_0x164[4]; // 0x164..0x167 no access; 8B alignment for pUnknown_0x168
    char* pUnknown_0x168; // 0x168 0x9d409c str xzr,[x19,#0x168]; Copy 0x9d4428 ldr x8,[x20,#0x168] + 0x9d4434 str x8,[x19,#0x168]
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~FileOpResult(); // dtor D1 0x9d3f80 / D0 0x9d4354
    virtual __ret Copy() const override; // _ZNK13SystemService12FileOpResult4CopyEv @0x9d4358 (overrides SSResult slot 2)
};

struct FileOpRequest { // 2.3.1: sizeof fixed per adjudicate-size-G6 — ctor 0x9d3b14 writes derived fields from +0x8 (pM_callback) and vptr via stp x8,x10,[x0]; SSRequest only contributes the 8B vptr, so it is modeled as the implicit vptr instead of a 0x58 base; Copy() is the SSRequest-equivalent slot.
    void* pM_callback; // 0x009d19bc *(u64*)(this+8)=*param_5 — FastDelegate2 stored as single 8B
    uint8_t UNKNOWN_0x10[16]; // 0x009d19bc qword copies 0x10/0x18 from param_5[1..2] (delegate closure), zero semantics
    void* pContext; // 0x009d19bc *(u64*)(this+0x20)=param_6
    uint32_t nRequestType; // 0x009d19bc *(u32*)(this+0x28)=10
    GameService_PlayerId playerId; // 0x009d19bc qword copies 0x2c/0x34/0x3c/0x44 + dword 0x4c from param_3 (PlayerId 36B), 8-aligned
    cGame* pGame; // 0x009d19bc *(u64*)(this+0x50)=param_2 (cGame*); retypeJ-B
    char pFilename[256]; // 0x009d19bc strncpy(this+0x58,param_4,0xff); ctor zeroes 0x58..0x157
    uint32_t dwDataLen; // 0x009d1a98 *(u32*)(this+0x158)=param_5
    uint8_t pad_0x15c[4]; // merge gap-fill
    void* pData; // 0x009d1a98 *(u64*)(this+0x160)=param_6
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~FileOpRequest(); // dtor D2 0x9d1b74 / D0 next slot
    virtual __ret Copy() const; // _ZNK13SystemService13FileOpRequest4CopyEv @0x9d1dd4
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct GrowableBinaryBufferWriter : public StreamWriter {
    NdkVector* pVec; // 0x00a93c9c stp stores param_1 (vector<char>*) @+0x8; retypeJ-B: hint: 0x00a93c9c stp stores param_1 @+0x8; hpp_dynsig: GrowableBinaryBufferWriter::GrowableBinaryBufferWriter(
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~GrowableBinaryBufferWriter(); // dtor D2 0xa93ca4 / D0 next slot
    virtual __ret WriteBytes(unsigned int, void const*); // _ZN26GrowableBinaryBufferWriter10WriteBytesEjPKv @0xa94144
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
struct FileHandle {
    uint32_t nMOp; // 0xa7646c str d1,[x0] (0x4c8d28={5,0}, covers 0x0..0x7); Initialize 0xa76544 str w22,[x19]
    uint32_t nMStatus; // Initialize 0xa76524 stur d0,[x19,#0x4] (4); ZipFileSystem::Read 0xa8df74 str w10(3),[x19,#0x4]
    uint32_t nMNumRefs; // 0xa76454 str wzr,[x0,#0x8]; Initialize 0xa7654c str w8(1); AddRef 0xa76a88 ldr w9,[x0,#0x8]; DecRef 0xa76a10/0xa76a14
    char pM_path[256]; // Initialize 0xa76560 str q0,[x19,#0xc]! (16 q zeroes to 0x10b) + 0xa7659c strncpy(this+0xc,path,0xff)
    uint32_t pM_pathHash; // Initialize 0xa76598 str w8,[x19,#0x100] (x19=this+0xc -> 0x10c); 0xa76460 str wzr,[x0,#0x10c]
    uint32_t nMMode; // 0xa7645c str wzr,[x0,#0x110]; Initialize 0xa76548 str w21,[x19,#0x110]
    uint8_t pad_0x114[4]; // 2.3.1: unverified - 0x114..0x117 no independent field access evidence
    uint32_t nM_nSize; // OpenRead 0xa8de80 str w10,[x19,#0x118] (zip_stat size); 0xa767c0 str w22,[x19,#0x118]
    uint32_t nM_nBytesRead; // 2.3.1: shifted to 0x11c - OpenRead 0xa8de94 clears 0x11c; Read 0xa8df6c str w0,[x19,#0x11c] (zip_fread return)
    void* pM_pData; // dtor 0xa76954 ldr x0,[x19,#0x120] + 0xa76978 bl operator delete; Load 0xa8dcc8 str x0,[x19,#0x120]
    uint8_t UNKNOWN_0x128[16]; // 2.3.1: resized from 32B - Read 0xa8df64-0xa8df7c advances current offset / decrements remaining length (two 8B words)
    void* pMCallbackObject; // 2.3.1: added - OpenRead 0xa8de74 ldp x9,x8,[x19,#0x138] (object)
    uintptr_t mCallbackMethod; // 0x140 second word of 0xa8de74 ldp: raw value used two ways - virtual branch 0xa8dea8 treats it as a vtable byte offset, direct branch as the target address; selector bit from 0x148 (0xa8de9c ASR #1, 0xa8dea0 tbz #0)
    uint64_t pMDelegateAdjust; // 2.3.1: renamed from pMResultHandler - 0xa8de84 ldr x10,[x19,#0x148]; 0xa8de9c add x0,x9,x10,ASR #1; 0xa8dea0 tbz w10,#0 (this-adjust<<1 | virtual flag)
    uint8_t UNKNOWN_0x150[8]; // 2.3.1: unverified - 0xa76968 str xzr,[x19,#0x150] only proves an 8B clear at 0x150..0x157; member purpose/boundary open
    void* pZipFile; // 2.3.1: added - OpenRead 0xa8de78 str x22,[x19,#0x158] (zip_file*); Read 0xa8df4c; Close 0xa8e018-0xa8e024 zip_fclose
    uint8_t UNKNOWN_0x160[8]; // 2.3.1: unverified - 0xa76964 stp xzr,xzr,[x19,#0x158] also clears 0x160..0x167; no independent reader
    bool bHasData; // Load 0xa8dcd0 strb w8(1),[x19,#0x168]; dtor 0xa76970 ldrb gating delete; 0xa76984/0xa769d0 strb wzr
    uint8_t pad_0x169[3]; // merge gap-fill (align semaphore to 0x16c)
    uint8_t semaphore[16]; // ctor 0xa76470 add x0,x0,#0x16c + 0xa76484 Semaphore ctor; dtor 0xa769cc + 0xa769e0 ~Semaphore (16B bionic sem_t)
    uint8_t pad_0x17c[4]; // tail pad to pool stride 0x180
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct GameService_PlayerInfo {
    GameService_PlayerId playerId; // stp q0,q0,[x0] + str wzr,[x0,#0x20] = same init pattern as PlayerId ctor @0x009d00bc-c0
    char pM_strName[64]; // stur q0 0x24/0x34/0x44/0x54 + strh @0x64 zero 64B name buffer @0x009d00cc-d8
    uint16_t wField_0x64; // strh wzr,[x0,#0x64] @0x009d00b4
    uint8_t UNKNOWN_0x66[2]; // pad
    uint32_t dwField_0x68; // str wzr,[x0,#0x68] @0x009d00b8
    uint8_t UNKNOWN_0x6c[3]; // stur wzr,[x0,#0x6b] packed dword tail 0x6b-0x6e
    uint8_t bField_0x6f; // strb w8(0xff),[x0,#0x6f] @0x009d00c4 (= -1 sentinel)
};

struct BinaryBufferWriter : public StreamWriter {
    Buffer* pBuffer; // 0x00a93710 stp stores param_2 @+0x8; retypeJ-D
    uint32_t dwOffset; // 0x00a93708 str wzr,[x0,#0x10]
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~BinaryBufferWriter(); // dtor D2 0xa93718 / D0 next slot
    virtual __ret WriteBytes(unsigned int, void const*); // _ZN18BinaryBufferWriter10WriteBytesEjPKv @0xa93c34
};

// ---------------------------------------------------------------------------
// Net / RakNet
// ---------------------------------------------------------------------------
struct HttpClient2 {
    uint32_t dwPort; // ctor 0x009a8fd0: and w8,w1,#0xffff; str w8,[x0] — ctor param ushort stored as dword @0
    uint8_t UNKNOWN_0x04[4]; // alignment pad
    CurlRequestManager* pCurlRequestManager; // ctor: str x19,[x20,#0x8] — new(0x10) CurlRequestManager (vptr+ClientThread inlined) stored @8; retypeJ-D
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto MakeRequest(HttpRequest2 const&); // _ZN11HttpClient211MakeRequestERK12HttpRequest2 @0x9a9090
    auto CancelRequest(unsigned int); // _ZN11HttpClient213CancelRequestEj @0x9a9238
    auto ExecuteURLCallbacks(float); // _ZN11HttpClient219ExecuteURLCallbacksEf @0x9a9248
    auto SendCallHistoryReport(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, unsigned int); // _ZN11HttpClient221SendCallHistoryReportENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEj @0x9a9270
    auto Reset(); // _ZN11HttpClient25ResetEv @0x9a9260
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct BinaryBufferReader : public StreamReader {
    uint32_t nOffset; // 0x00a93304 str wzr,[x0,#0x8]
    uint8_t UNKNOWN_0xC[4]; // pad to 8-align pBuffer
    void* pBuffer; // retypeJ-revoke: J2-verify ctor 0xa932a0 pBuffer=Buffer::GetData() raw data ptr
    uint32_t dwBufferLength; // 0x00a9330c str w1,[x0,#0x18] (C2 param_1)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~BinaryBufferReader(); // dtor D2 0xa9331c / D0 next slot
    virtual __ret ReadBytes(unsigned int, void*); // _ZN18BinaryBufferReader9ReadBytesEjPv @0xa936a8
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SkipBytes(unsigned int); // _ZN18BinaryBufferReader9SkipBytesEj @0xa936f0
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
struct FileSystem {
    void* pVtable; // 0x00a75fb0 str x8(vtable),[x0]
    uint32_t dwMountNameHash; // 0x00a75f9c str wzr,[x0,#0x8]; Mount 0x00a760fc: cHashedString::Set then *(u32*)(this+8)=hash — NOT a string
    uint8_t UNKNOWN_0xC[256]; // Mount 0x00a76203 strncpy(this+0xc,name,0xff) — 256B path buffer at 0xc..0x10b (baseline strMountName[8]+szMountPath[256] region is one path buffer)
    uint8_t bMounted; // 0x00a75fa0 strb wzr,[x0,#0x10c]; Mount sets this[0x10c]=1
    uint8_t UNKNOWN_0x10D[3]; // padding to 8-align derived member at 0x110
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct CABody {
    void* pParam_0x00; // ctor 0x00b0d80c str x1,[x0] (points-tree param, iterated 0x00b0d818+)
    float flBounds_minx; // ctor 0x00b0d850 str s3,[x19,#0x8] (fminnm over points)
    float flBounds_miny; // ctor 0x00b0d854 str s0,[x19,#0xc]
    float flBounds_maxx; // ctor 0x00b0d864 str s2,[x19,#0x10] (fmaxnm)
    float flBounds_maxy; // ctor 0x00b0d868 str s1,[x19,#0x14]
    uint8_t UNKNOWN_0x18[24]; // ctor 0x00b0d810/0x00b0d814 q0 zeros @0x18/0x28
    TileGrid* pTileGrid1; // ctor 0x00b0d8a4 str x22(new(0x20)+TileGrid ctor 0x00e9a0e0),[x19,#0x30]; retypeJ-B
    TileGrid* pTileGrid2; // ctor 0x00b0d8c0 str x22(new(0x20)+TileGrid ctor),[x19,#0x38]; retypeJ-B
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto CopyToGrid(TileGrid*, TileGrid*); // _ZN6CABody10CopyToGridEP8TileGridS1_ @0xb0e2f8
    auto SetupCellActiveSites(); // _ZN6CABody20SetupCellActiveSitesEv @0xb0d978
    auto Run(unsigned int); // _ZN6CABody3RunEj @0xb0e0dc
    // [dropped: signature failed clang] auto Seed(SeedType, unsigned int); // _ZN6CABody4SeedENS_8SeedTypeEj @0xb0dcd4
};

struct GameServiceImpl : public IGameService {
    uint32_t nNumSimultaneousPlayers; // str w1,[x19,#0x8] ctor param (unsigned) @0x009d0acc; assert n>=2 @0x009d0ad8
    uint32_t nActivePlayerCount; // str wzr,[x19,#0xc] @0x009d0b24
    GameService_PlayerInfo playerInfo; // sub-ctor bl 0x00ea8670 on this+0x10 @0x009d0ad4, re-init @0x009d0b28, then 0x60B bulk copy stp/str q0 0x10-0x7f @0x009d0b2c-54; PlayerInfo = 0x70 -> 0x10+0x70 = 0x80
    // --- virtuals (vtable slot order; Phase H) ---
    // [dropped: signature failed clang] virtual __ret Register(GameService::RegisterRequest const&); // _ZN11GameService15GameServiceImpl8RegisterERKNS_15RegisterRequestE @0x9d0cf8
    // [dropped: signature failed clang] virtual __ret Unregister(GameService::UnregisterRequest const&); // _ZN11GameService15GameServiceImpl10UnregisterERKNS_17UnregisterRequestE @0x9d0e44
    // [dropped: signature failed clang] virtual __ret RecordAchievement(GameService::RecordAchievementRequest const&); // _ZN11GameService15GameServiceImpl17RecordAchievementERKNS_24RecordAchievementRequestE @0x9d0f4c
    virtual __ret IsParentalControlEnabled(unsigned int) const; // _ZNK11GameService15GameServiceImpl24IsParentalControlEnabledEj @0x9d1118
    virtual __ret SetParentalControlsForPlayer(unsigned int, unsigned int); // _ZN11GameService15GameServiceImpl28SetParentalControlsForPlayerEjj @0x9d1120
    virtual __ret IsEnabled() const; // _ZNK11GameService15GameServiceImpl9IsEnabledEv @0x9d1124
    virtual __ret IsSignedIn(unsigned int) const; // _ZNK11GameService15GameServiceImpl10IsSignedInEj @0x9d112c
    // [dropped: signature failed clang] virtual __ret IsSignedIn(GameService::PlayerId const&) const; // _ZNK11GameService15GameServiceImpl10IsSignedInERKNS_8PlayerIdE @0x9d113c
    virtual __ret GetPlayerInfo(unsigned int) const; // _ZNK11GameService15GameServiceImpl13GetPlayerInfoEj @0x9d11d8
    // [dropped: signature failed clang] virtual __ret GetPlayerInfo(GameService::PlayerId const&) const; // _ZNK11GameService15GameServiceImpl13GetPlayerInfoERKNS_8PlayerIdE @0x9d11e8
    virtual __ret RefreshUserColours(); // _ZN11GameService15GameServiceImpl18RefreshUserColoursEv @0x9d1248
    virtual ~GameServiceImpl(); // dtor D2 0x9d0bfc / D0 next slot
};

struct GrowableEndianSwappedBinaryBufferWriter {
    GrowableBinaryBufferWriter base; // 0x00a94268 writes (this->base).pVtable=derived table 00edb6a0, base.pVec=param_1
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto WriteBytes(unsigned int, void const*); // _ZN39GrowableEndianSwappedBinaryBufferWriter10WriteBytesEjPKv @0xa94750
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
struct ZipFileSystem {
    FileSystem base; // base stores 0x00a84408..0x00a8441c
    zip* pZipArchive; // 0x00a84408 ctor *(u8*)(this+0x110)=0; dtor 0x00a84448: if (*(long*)(this+0x110)!=0) zip_close(this+0x110) — pointer not SSO string head; retypeK-C
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct EndianSwappedBinaryBufferReader {
    BinaryBufferReader base; // 0x00a948e0 writes (this->base).nOffset/pBuffer/dwBufferLength then base.pVtable=EndianSwapped-specific 00edb728
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct AstarParams {
    BoostAdjacencyList* pGraph; // 0x00; ctor 0xb2b73c stores param adjacency_list* @0xb2b76c; retypeK-A
    uint8_t UNKNOWN_0x08[8]; // 0x08; 2.3.1: unverified - no ctor/dtor access
    uint8_t UNKNOWN_0x10[8]; // 0x10; 2.3.1: unverified - no ctor/dtor access
    double* ppDistMatrix; // 0x18; ctor 0xb2b794 str x0,[x20,#0x18]! (new(rows)); dtor 0xb2c0f4; retypeK-B
    uint32_t dwNumVerts; // 0x20; ctor 0xb2b770/0xb2b784 (lsr of +0x18/+0x20 pair); dtor 0xb2c0c0
    uint32_t UNKNOWN_0x24; // 0x24; 2.3.1: unverified - alignment tail; total 0x28 inferred, no new anchor
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto FindTargetNodes(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN11AstarParams15FindTargetNodesENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES6_ @0xb18334
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
struct Buffer { // polymorphic (vtable _ZTV6Buffer @0xfd6490); explicit pVtable dropped - implicit vptr
    uint32_t nMSize; // 2.3.1: renamed from nField_0x04 (0x04 was a mislabel) - ctor 0xaa6764 str w1,[x0,#0x8]; Size 0xaa68a4 ldr w0,[x0,#0x8]
    uint8_t pad_0x0c[4]; // 2.3.1: 4B alignment gap before 8B pData @0x10 (no access)
    void* pData; // 2.3.1: moved to 0x10 - ctor 0xaa677c str x0,[x19,#0x10] (alloc ptr); Data 0xaa68ac ldr x0,[x0,#0x10]; dtor 0xaa6850 + 0xaa6860 operator delete[]
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~Buffer(); // dtor D1 0xaa6844 / D0 0xaa6868
    virtual __ret Size() const; // _ZNK6Buffer4SizeEv @0xaa68a4
    virtual __ret Data() const; // _ZNK6Buffer4DataEv @0xaa68ac
};

// ---------------------------------------------------------------------------
// Net / RakNet
// ---------------------------------------------------------------------------
struct DirectoryDeltaTransfer : public PluginInterface2 { // 2.3.1: base PluginInterface2 is 0x18 bytes (ctor 0xf9fd80); own fields start at +0x18; vtable 0xfd37a8 (RTTI 0xfd3848)
    uint8_t UNKNOWN_0x18[0x230]; // 2.3.1: 0x18-0x247 opaque; ctor 0xa105ec touches +0x18 (1B) and +0x218/+0x220/+0x240 (8B); cNetworkManager allocates 0x248 at 0x93c430-0x93c43c then calls the ctor -> sizeof confirmed 0x248 (internal semantics unverified) // 2.3.1: unverified
    // --- virtuals (vtable slot order; Phase H; 18 slots on 0xfd37a8) ---
    virtual ~DirectoryDeltaTransfer(); // 2.3.1: D1 0xa10678 / D0 0xa106c0
    virtual __ret OnReceive(Packet*); // slot 5; _ZN6RakNet22DirectoryDeltaTransfer9OnReceiveEPNS_6PacketE @0xa10fb0
};

struct FileListTransfer : public PluginInterface2 {
    void* pField_0x18; // ctor 0x00a12c4c: str xzr,[x21,#0x18]!
    void* pField_0x20; // ctor 0x00a12c48: str xzr,[x19,#0x20]
    uint8_t pad_0x28[6]; // merge gap-fill
    uint8_t bField_0x2e; // ctor 0x00a12c58: strb wzr,[x19,#0x2e]
    uint8_t pad_0x2f[1]; // merge gap-fill
    uint16_t wField_0x30; // ctor 0x00a12c74: strh wzr,[x19,#0x30]
    uint8_t UNKNOWN_0x32[6]; // 0x38 起 16B 清零(q0 @0x00a12c50)前缘
    uint8_t UNKNOWN_0x38[32]; // ctor 0x00a12c50 stp q0,q0 @0x38(32B 零)+ 0x00a12c5c stur q0 @0x48
    uint8_t member_0x58[40]; // ctor 0x00a12c64: add x0,x19,#0x58; bl 0x00ea9980(成员 ctor)
    uint8_t workerThread[456]; // ctor 0x00a12c6c-70: add x0,x19,#0x80; bl 0x00eaa210;WorkerThread<FileListTransfer::ThreadData> 符号 0x00a184d4;尾至 0x250 由 new 定界
    uint8_t pad_0x248[8]; // tail pad to anchor size
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~FileListTransfer(); // dtor D2 0xa12f68 / D0 next slot
    virtual __ret Update(); // _ZN6RakNet16FileListTransfer6UpdateEv @0xa1706c
    // [dropped: signature failed clang] virtual __ret OnReceive(RakNet::Packet*); // _ZN6RakNet16FileListTransfer9OnReceiveEPNS_6PacketE @0xa156ec
    virtual __ret OnRakPeerShutdown(); // _ZN6RakNet16FileListTransfer17OnRakPeerShutdownEv @0xa163ec
    // [dropped: signature failed clang] virtual __ret OnClosedConnection(SystemAddress const&, RakNetGUID, RakNet::PI2_LostConnectionReason); // _ZN6RakNet16FileListTransfer18OnClosedConnectionERKNS_13SystemAddressENS_10RakNetGUIDENS_24PI2_LostConnectionReasonE @0xa1645c
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct IInputManager {
    uint8_t threadBase[160]; // Input::Thread base: 2.3.1 SDLInputManager ctor 0x8f5cf0 bl 0xf8b550 (Thread ctor); 0x8f5d04 str x8,[x19] installs the base vptr
    uint32_t dwField_0xa0; // 2.3.1 ctor 0x8f5d08 str wzr,[x19,#0xa0]
    uint32_t dwField_0xa4; // 2.3.1 ctor 0x8f5d0c str w9(-1),[x19,#0xa4]
    void* pField_0xa8; // 2.3.1 ctor 0x8f5d18 str xzr,[x19,#0xa8]
    void* pField_0xb0; // 2.3.1 ctor 0x8f5d14 stp xzr,xzr,[x19,#0xb0] low half
    void* pField_0xb8; // same stp high half
    uint8_t qwField_0xc0[8]; // 2.3.1 ctor 0x8f5d1c strb wzr,[x19,#0xc0] verifies only the first byte; 0xc1-0xc7 unproven // 2.3.1: unverified
};

// ---------------------------------------------------------------------------
// Net / RakNet
// ---------------------------------------------------------------------------
struct IncrementalReadInterface { // polymorphic (vtable _ZTVN6RakNet24IncrementalReadInterfaceE @0xed93f0); explicit pVtable dropped — implicit vptr
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~IncrementalReadInterface(); // dtor D2 0xa195f4 / D0 next slot
    // [dropped: signature failed clang] virtual __ret GetFilePart(char const*, unsigned int, unsigned int, void*, FileListNodeContext, cNetworkManager*); // _ZN6RakNet24IncrementalReadInterface11GetFilePartEPKcjjPv19FileListNodeContextP15cNetworkManager @0xa19500
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
struct MemoryBlock {
    uint32_t nGuard; // 0x00a73690 str w8(0x12344321),[x0]
    uint8_t pad_0x4[4]; // merge gap-fill
    MemoryBlock* pM_prev; // 0x00a73680 stp xzr,xzr,[x0,#0x8]; retypeJ-A: MemoryBlock::Prepend/Append(MemoryBlock*) @0x9736a4/0x9736c0 signature; ctor 0x00a73680 stp pair @+0x8
    MemoryBlock* pM_next; // 0x00a73680 stp pair @+0x8; retypeJ-A: MemoryBlock::Append(MemoryBlock*) @0x9736c0 / Prepend @0x9736a4 link m_next/m_prev of intrusive free list; cto
    void* pM_pMemory; // 0x00a73688 stp x1(param_1),xzr,[x0,#0x18]
    MemoryBlock* pM_pParent; // 0x00a73688 second xzr @+0x20 (parent, cleared); retypeJ-D: name prior pM_pParent; MemoryBlock::Split(unsigned int) @0x973700 creates child blocks tracking parent
    uint32_t nM_nLine; // 0x00a7368c str wzr,[x0,#0x28]
    uint16_t nM_flags; // 0x00a73694-0x00a7369c: w8=param_2&0xf | param_3<<28..4, stur(bfm+1 shifted) packed flags @0x2c
    uint8_t pad_0x2e[6]; // tail pad to anchor size
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto RemoveFromList(); // _ZN11MemoryBlock14RemoveFromListEv @0xa736dc
    auto Split(unsigned int); // _ZN11MemoryBlock5SplitEj @0xa73700
    auto Append(MemoryBlock*); // _ZN11MemoryBlock6AppendEPS_ @0xa736c0
    auto Prepend(MemoryBlock*); // _ZN11MemoryBlock7PrependEPS_ @0xa736a4
    auto Coalesce(); // _ZN11MemoryBlock8CoalesceEv @0xa737bc
};

// ---------------------------------------------------------------------------
// Net / RakNet
// ---------------------------------------------------------------------------
struct NetworkIDManager { // polymorphic (vtable _ZTVN6RakNet16NetworkIDManagerE @0xed95a0); explicit pVtable dropped — implicit vptr
    uint8_t pHashTable[8192]; // ctor memset(this+8, 0, 0x2000) @0x00a1d4a0(b 0x00e92b50 memset 尾调,x0=this+8,w2=0x2000)
    uint64_t qwField_0x2008; // ctor 0x00a1d490: str x11(=-2),[x8,#0x2018] 前 0x00a1d... str xzr,[x8,x12=0x2008](q0) — 见反编译:*(this+0x2008)=-2
    uint64_t qwField_0x2010; // ctor 反编译:*(this+0x2010)=0
    uint64_t qwField_0x2018; // ctor 0x00a1d490: str x11(#-2),[x8,#0x2018]
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~NetworkIDManager(); // dtor D2 0xa1d4b4 / D0 next slot
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct PathfinderParams { // polymorphic (vtable _ZTV16PathfinderParams @0xeca1c8); explicit pVtable dropped — implicit vptr
    uint8_t UNKNOWN_0x08[8]; // no access observed in SetCaps/CalcHeuristic/dtor
    uint32_t dwCaps0; // SetCaps @0x007ec160: str w9,[x0,#0x10] (PathCaps lo)
    uint16_t wCaps4; // SetCaps @0x007ec160: strh w8,[x0,#0x14] (PathCaps hi)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~PathfinderParams(); // dtor D2 0x7ec9a4 / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetCaps(PathCaps const&); // _ZN16PathfinderParams7SetCapsERK8PathCaps @0x7ec160
};

// ---------------------------------------------------------------------------
// Net / RakNet
// ---------------------------------------------------------------------------
struct RPC4 : public PluginInterface2 {
    void* pHashA; // ctor 0x00a1f214: str xzr,[x20,#0x18]!
    uint32_t dwHashASize; // ctor 0x00a1f20c: str wzr,[x19,#0x20]
    uint8_t pad_0x24[4]; // merge gap-fill
    void* pHashB; // ctor 0x00a1f220: str xzr,[x21,#0x28]!
    uint32_t dwHashBSize; // ctor 0x00a1f210: str wzr,[x19,#0x30]
    uint8_t pad_0x34[4]; // merge gap-fill
    void* pHashC; // ctor 0x00a1f224: str xzr,[x22,#0x38]!
    uint32_t dwHashCSize; // ctor 0x00a1f21c: str wzr,[x19,#0x40]
    uint8_t pad_0x44[4]; // merge gap-fill
    void* pField_0x48; // ctor 0x00a1f22c: str xzr,[x24,#0x48]!
    void* pField_0x50; // ctor 0x00a1f230: str xzr,[x19,#0x50]
    uint8_t slotMap[288]; // ctor 0x00a1f204/0x00a1f234: add x0,x19,#0x58; bl 0x00e9b4d0(成员 ctor);邻接证据:下一字段 store @0x178 → 0x58+0x120=0x178;该类独立 new(0x120) 见 cNetworkRPCManager/VoiceManager ctor
    uint8_t bFlag_0x178; // ctor 0x00a1f238: strb wzr,[x19,#0x178]
    uint8_t pad_0x179[3]; // merge gap-fill
    uint32_t dwFlag_0x17c; // ctor 0x00a1f23c: str wzr,[x19,#0x17c]
    uint8_t bFlag_0x180; // ctor 0x00a1f240: strb wzr,[x19,#0x180]
    uint8_t pad_0x181[7]; // merge gap-fill
    void* pManager; // cNetworkRPCManager ctor 0x0096e5cc: str x8,[x20,#0x188](x8=[this+0x28] 管理器指针)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~RPC4(); // dtor D2 0xa1f480 / D0 next slot
    virtual __ret OnAttach(); // _ZN6RakNet4RPC48OnAttachEv @0xa21ef8
    // [dropped: signature failed clang] virtual __ret OnReceive(RakNet::Packet*); // _ZN6RakNet4RPC49OnReceiveEPNS_6PacketE @0xa21fa0
};

struct RakPeerInterface { // polymorphic (vtable _ZTVN6RakNet7RakPeerE @0xed9f98); explicit pVtable dropped — implicit vptr
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~RakPeerInterface(); // vtable located (Phase H); slots resolve to unrepresented base impls
    // secondary vtable group v0g1 @0xeda308 (offset-to-top -8, 5 slots — thunks; inherited)
    auto Get64BitUniqueRandomNumber(); // _ZN6RakNet16RakPeerInterface26Get64BitUniqueRandomNumberEv @0x936818
};

// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct ReadyEvent {
    void* pVtable;
    int32_t nChannel;
};

struct ServerListingData {
    uint8_t strName[24]; // Clear @0x00956f20: SSO long-flag test @0 + clear
    uint8_t strAddress[24]; // Clear @0x00956f20: SSO clear @0x18
    uint8_t strGameMode[24]; // Clear @0x00956f20: SSO clear @0x30
    uint8_t listPlayers[24]; // Clear @0x00956f20: __list_imp<cPlayerListingData>::clear @0x48
    uint8_t strLuaResult[24]; // Clear @0x00956f20: SSO clear @0x60
    uint32_t dwField_0x78; // Clear @0x00956f20: str 0x10000 @0x78
    uint8_t pad_0x7c[4]; // pad
    cNetworkManager* pNetworkManager; // GetShardManager @0x009576d8: ldr x,[this+0x80] deref chain; retypeJ-D
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct SnapshotManager {
    uint32_t dwField_0x0; // 2.3.1 ctor does not initialize it; GetCurrentSnapshot 0x9a2e30 ldr w0,[x0] reads it
    uint32_t nMaxSnapshots; // 2.3.1 ctor 0x9a2e28 str w8(6),[x0,#0x4]
    cNetworkManager* pNetworkManager; // renamed from pGame; 2.3.1 ctor 0x9a2e24 str x1,[x0,#0x8]; 0x93c3fc passes cNetworkManager::this in x1
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ResetSnapshot(); // _ZN15SnapshotManager13ResetSnapshotEv @0x9a1dcc
    auto SetMaxSnapshots(unsigned int); // _ZN15SnapshotManager15SetMaxSnapshotsEj @0x9a1dbc
    auto IncrementSnapshot(); // _ZN15SnapshotManager17IncrementSnapshotEv @0x9a1dd8
    auto SetCurrentSnapshot(unsigned int); // _ZN15SnapshotManager18SetCurrentSnapshotEj @0x9a1db4
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct SteamWorkshop {
    void* pVtable;
};

// ---------------------------------------------------------------------------
// Net / RakNet
// ---------------------------------------------------------------------------
struct TCPInterface { // 2.3.1: polymorphic, vtable 0xfd4d98 (RTTI 0xfd4de0); explicit pVtable dropped - implicit vptr
    uint8_t UNKNOWN_0x8[1048]; // 2.3.1: ctor 0xa60ba8 touches +0x08/+0x10/+0x50/+0x58 (w 0x4000)/+0x78, span >0x100; new(0x420) allocation size not directly re-verified // 2.3.1: unverified
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~TCPInterface(); // 2.3.1: D1 0xa61110 / D0 0xa61818
    virtual __ret Send(char const*, unsigned int, SystemAddress const&, bool); // 2.3.1: slot 2; 1.1.28 _ZN6RakNet12TCPInterface4SendEPKcjRKNS_13SystemAddressEb @0xa61638
    virtual __ret SendList(char const**, unsigned int const*, int, SystemAddress const&, bool); // 2.3.1: slot 3; 1.1.28 _ZN6RakNet12TCPInterface8SendListEPPKcPKjiRKNS_13SystemAddressEb @0xa616a0
    virtual __ret ReceiveHasPackets(); // 2.3.1: slot 4; 1.1.28 _ZN6RakNet12TCPInterface17ReceiveHasPacketsEv @0xa61ad0
    virtual __ret Receive(); // 2.3.1: slot 5; 1.1.28 _ZN6RakNet12TCPInterface7ReceiveEv @0xa61b44
    virtual void PushBackPacket(Packet*, bool); // 2.3.1: slot 6; _ZN6RakNet12TCPInterface14PushBackPacketEPNS_6PacketEb @0xa641bc
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct TileGrid {
    uint32_t dwBlocksX; // renamed from UNKNOWN_0x00; 2.3.1 ctor 0x820a64 stores ceil(width/16) at 0x00
    uint32_t dwBlocksY; // ceil(height/16) at 0x04
    uint32_t dwBlockSizeX; // constant 16 stored at 0x08
    uint32_t dwBlockSizeY; // constant 16 stored at 0x0c
    int32_t nWidth; // renamed from dwField_0x10; 2.3.1 0x820a9c stp w1,w2,[x0,#0x10] low half (ResizeAndClear width)
    int32_t nHeight; // renamed from UNKNOWN_0x14; same stp high half
    uint16_t* pData; // 2.3.1 0x820acc ldr x20,[x19,#0x18]; 0x820b2c str x20,[x19,#0x18]; dtor 0x820b50 ldr x0,[x0,#0x18]; CABody 0xb20e38 new(0x20)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetFromString(char const*); // _ZN8TileGrid13SetFromStringEPKc @0x82f158
    auto ResizeAndClear(int, int); // _ZN8TileGrid14ResizeAndClearEii @0x82f068
};

struct cTransformProvider {
    // --- virtuals (vtable slot order; Phase H; 11 slots: dtor pair + 9 providers) ---
    virtual ~cTransformProvider(); // slots 0-1; secondary group 0xfc5ee0 offset-to-top -32, address-point slots 2-10 are thunks 0x809be4..0x809c28 (2.3.1)
    virtual __ret GetLocalTransform() const; // slot 2 (main table slot 21)
    virtual __ret GetLocalTransformInverse() const; // slot 3 (main table slot 22)
    virtual __ret GetWorldTransform() const; // slot 4 (main table slot 23)
    virtual __ret GetWorldTransformInverse() const; // slot 5 (main table slot 24)
    virtual __ret GetMaxScale() const; // slot 6 (main table slot 25)
    virtual __ret GetLocalPosition() const; // slot 7 (main table slot 26)
    virtual __ret GetWorldPosition() const; // slot 8 (main table slot 27)
    virtual __ret IsInHud() const; // slot 9 (main table slot 28)
    virtual __ret IsInWorld() const; // slot 10 (main table slot 29)
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct cEntityComponent { // polymorphic (vtable GC'd; VTT/typeinfo evidence Phase H); explicit pVtable dropped — implicit vptr
    uint8_t bAwakeFlag;
    uint8_t p_pad09[7];
    uint8_t pUnknown10[8];
    cEntity* pEntity; // retypeJ-D: name prior: pEntity == ported type cEntity; cEntityManager::DoAddComponent(cEntity*, cEntityComponent*) + cEnt
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cEntityComponent(); // dtor D2 0x86767c / D0 next slot
    virtual __ret PostConstruction(); // _ZN16cEntityComponent16PostConstructionEv @0x779bb4
    virtual __ret WallUpdate(float); // _ZN16cEntityComponent10WallUpdateEf @0x779bb8
    virtual __ret Update(float); // _ZN16cEntityComponent6UpdateEf @0x779bbc
    virtual __ret StaticUpdate(float); // _ZN16cEntityComponent12StaticUpdateEf @0x779bc0
    virtual __ret PostUpdate(); // _ZN16cEntityComponent10PostUpdateEv @0x779bc4
    virtual __ret UpdateDebug(float); // _ZN16cEntityComponent11UpdateDebugEf @0x779bc8
    virtual __ret GetComponentID() const = 0; // slot 8 pure (native __cxa_pure_virtual @0x100000); cUITransformComponent 0x809b80, VFXEffect 0x81a144 (2.3.1)
    virtual __ret OnPrefabConstructorComplete(); // _ZN16cEntityComponent27OnPrefabConstructorCompleteEv @0x779bd0
    virtual __ret OnInitializationComplete(); // _ZN16cEntityComponent24OnInitializationCompleteEv @0x779bd4
    virtual __ret GetComponentName() const = 0; // slot 11 pure (native __cxa_pure_virtual @0x100000); cUITransformComponent 0x809b8c, VFXEffect 0x81a150 (2.3.1)
    virtual __ret BuildDebugString(cStringBuilder&) const; // _ZNK16cEntityComponent16BuildDebugStringER14cStringBuilder @0x779be4
    virtual __ret DebugRender(DebugRenderer*, DebugRenderer*) const; // _ZNK16cEntityComponent11DebugRenderEP13DebugRendererS1_ @0x779be8
    virtual __ret OnSleep(); // _ZN16cEntityComponent7OnSleepEv @0x779bec
    virtual __ret OnWake(); // _ZN16cEntityComponent6OnWakeEv @0x779bf0
    virtual __ret OnNewEntityParent(cEntity*); // _ZN16cEntityComponent17OnNewEntityParentEP7cEntity @0x779bf4
    virtual __ret OnEntityFollowPlatform(cEntity*); // _ZN16cEntityComponent22OnEntityFollowPlatformEP7cEntity @0x779bf8
    virtual __ret GetSerializable(); // _ZN16cEntityComponent15GetSerializableEv @0x79eb48
    virtual __ret OnSetEntity(); // _ZN16cEntityComponent11OnSetEntityEv @0x779c00
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto DebugStr(cStringBuilder&, char const*, char const*); // _ZN16cEntityComponent8DebugStrER14cStringBuilderPKcS3_ @0x867698
};

struct OceanRenderer {
    void* pVtableGameEventListener; // ctor 0x00828654: PTR__OceanRenderer_00ecc038 @0 (cEventListener<cGameEvent> primary)
    NdkTreeHead treeGameEventListeners; // ctor 0x00828654: *(this+8)=this+0x10 __tree self-ref; 0x08-0x1f
    void* pVtableSystemEventListener; // ctor 0x00828654: PTR__OceanRenderer_00ecc068 @0x20 (cEventListener<SystemEvent> secondary)
    NdkTreeHead treeSystemEventListeners; // ctor: *(this+0x28)=this+0x30 __tree self-ref; 0x28-0x3f
    MapComponent* pMapComponent; // ctor 0x00828654: str x1(param_2 MapComponent*),[x0,#0x40]
    GameRenderer* pGameRenderer; // ctor 0x00828654: str x0(param_1 GameRenderer*),[x0,#0x48]
    void* pOceanTextures; // dtor 0x008287cc: delete [0x50]; container of 5 OceanTexture* @+0x00..0x20
    void* pUnknown_0x58; // dtor 0x008287cc: delete [0x58]
    uint8_t UNKNOWN_0x60[128]; // ctor: 0x60-0xdf untouched (InitializeTexture/RebuildTexture region)
    uint8_t UNKNOWN_0xe0[208]; // ctor 0x00828654: zeroed qwords 0xe0..0x1d0
    void* pOceanTextureBlender; // dtor 0x008287cc: vdtor+delete [0x1b0] (OceanTextureBlender* — type not in vocab, Phase K)
    void* pOceanPlaneRenderer; // dtor 0x008287cc: vdtor+delete [0x1b8] (OceanPlaneRenderer* — type not in vocab, Phase K)
    void* pUnknown_0x1c0; // dtor 0x008287cc: delete[] [0x1c0]
    void* pUnknown_0x1c8; // dtor 0x008287cc: delete[] [0x1c8]
    void* pUnknown_0x1d0; // dtor 0x008287cc: delete[] [0x1d0]; size bound 0x1d8 = ctor max store+8 (no new anchor)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    // [dropped: signature failed clang] auto GetTexture(MapLayerRenderData_Color); // _ZN13OceanRenderer10GetTextureEN18MapLayerRenderData5ColorE @0x82963c
    auto HandleEvent(cGameEvent const&); // _ZN13OceanRenderer11HandleEventERK10cGameEvent @0x82b20c
    auto HandleEvent(SystemEvent const&); // _ZN13OceanRenderer11HandleEventERK11SystemEvent @0x82b238
    auto RenderMiniMap(); // _ZN13OceanRenderer13RenderMiniMapEv @0x8292c8
    auto OnWindowResize(); // _ZN13OceanRenderer14OnWindowResizeEv @0x82b0c8
    auto RebuildTexture(int, int, int, unsigned short, unsigned short); // _ZN13OceanRenderer14RebuildTextureEiiitt @0x82a510
    auto RenderOceanTile(); // _ZN13OceanRenderer15RenderOceanTileEv @0x82925c
    auto GetBlendedTexture(); // _ZN13OceanRenderer17GetBlendedTextureEv @0x82b080
    auto InitializeTexture(TileGrid const*); // _ZN13OceanRenderer17InitializeTextureEPK8TileGrid @0x82964c
    auto PopShaderConstant(bool); // _ZN13OceanRenderer17PopShaderConstantEb @0x8291e0
    auto GetCombinedTexture(); // _ZN13OceanRenderer18GetCombinedTextureEv @0x82b08c
    auto PushShaderConstant(bool); // _ZN13OceanRenderer18PushShaderConstantEb @0x82905c
    auto RebuildFullTexture(TileGrid const*); // _ZN13OceanRenderer18RebuildFullTextureEPK8TileGrid @0x829fa8
    auto SetNoiseParameters(int, float, float, float, float); // _ZN13OceanRenderer18SetNoiseParametersEiffff @0x828f88
    auto RenderBlendedTexture(); // _ZN13OceanRenderer20RenderBlendedTextureEv @0x82acc0
    auto SetOceanTextureBlendAmount(float); // _ZN13OceanRenderer26SetOceanTextureBlendAmountEf @0x82b098
    auto Update(float); // _ZN13OceanRenderer6UpdateEf @0x82aac4
};

// ---------------------------------------------------------------------------
// Net / RakNet
// ---------------------------------------------------------------------------
struct HttpRequester {
    void* pVtable; // abstract root interface: _ZTI13HttpRequester @0xecfc90 __class_type_info (16B, no base); Basic/Multi/Retry ctors set vptr@0 with no parent ctor call
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct BaseHttpRequester { // 2.3.1 vtable 0xfca258, 15 slots; flat data layout with explicit pVtable@0x00 (same slot order as 1.1.28)
    struct VTable { // explicit 15-slot table (slot targets in the 2.3.1 table 0xfca258)
        void* pD1_D2; // slot 0 0x9c31a0
        void* pD0; // slot 1 0x9c322c
        void* pFromHttpRequest2; // slot 2 0x9c3230
        void* pSetPostData; // slot 3 0x9c33d0
        void* pSetTimeouts; // slot 4 0x9c33d8
        void* pSetTimeoutType; // slot 5 0x9c33e0
        void* pSetContentTypeUrlEncoded; // slot 6 0x9c33e8
        void* pSetStaticResolve; // slot 7 0x9c33f4
        void* pSetUseDNSCache; // slot 8 0x9c33fc
        void* pSetSupportsRetry; // slot 9 0x9c3404
        void* pPure10; // slot 10 __cxa_pure_virtual 0x11c9110
        void* pPure11; // slot 11 __cxa_pure_virtual 0x11c9110
        void* pPure12; // slot 12 __cxa_pure_virtual 0x11c9110
        void* pGetURLPrefix; // slot 13 0x9c358c
        void* pGetTimeouts; // slot 14 0x9c350c
    };
    void* pVtable; // @0x00: address point of VTable; 2.3.1 ctor 0x9c2fec str x8,[x0]
    uint16_t wType; // @0x08: 2.3.1 0x9c2fd0 strh w1,[x0,#0x8]
    uint8_t pad_0x0a[6]; // @0x0a: no stores
    void* pAsyncCallbackListHead; // @0x10: renamed from pAsyncCallbackRecipientVtable - AsyncCallbackRecipient non-virtual base's 8B list head (RTTI 0xfca2e0 base@0x10); ctor 0x9c2fd8 clears; dtor 0x9c31f0-0x9c3208 uses it as head and walks each node's own vptr/next
    uint16_t wPort; // @0x18: 2.3.1 ctor 0x9c2fd4 strh 0xffff; FromHttpRequest2 0x9c3294 strh [x24,#0x18]!
    uint8_t pad_0x1a[6]; // @0x1a: no stores
    cStdString strHttpRequest2_0x20; // @0x20: HttpRequest2 leading string (2.3.1 0x9c3298/0x9c32a0 assign; 1.1.28 0x9c199c/0x9c19b0)
    cStdString strStaticResolve_0x38; // @0x38: (2.3.1 0x9c33f4 assign; 1.1.28 0x9c1aec) - same offset both versions
    NdkVector vecRequestStrings; // added @0x50: 2.3.1 0x9c32bc/0x9c32c0 vector<string>::assign on this+0x50 (1.1.28 SetPostData used 0x50)
    cStdString strPostData; // @0x68: 2.3.1 0x9c33d0 assign (1.1.28 @0x50) - shifted +0x18
    uint8_t UNKNOWN_0x80[16]; // @0x80 16B block: 2.3.1 0x9c32e4 writes first 16B (1.1.28 0x9c19dc wrote 0x68); member semantics unknown // 2.3.1: unverified
    uint64_t qwTimeoutA; // @0x90: 2.3.1 0x9c33d8 writes (1.1.28 0x9c1ad0 wrote 0x78) - shifted +0x18; renamed from vecRequests begin slot
    uint64_t qwTimeoutB; // @0x98: 2.3.1 0x9c33d8 writes (1.1.28 0x9c1ad0 wrote 0x80) - shifted +0x18
    uint8_t UNKNOWN_0xa0[8]; // @0xa0..0xa7 residual of the removed old vecRequests tail (old position 0x88..0x8f) // 2.3.1: unverified
    uint8_t bContentType; // @0xa8: ContentType byte (2.3.1 0x9c33ec; 1.1.28 0x9c1ae4 wrote 0x90) - shifted +0x18; renamed from wField_0x90
    uint8_t bUseDNSCache; // @0xa9: DNSCache byte (2.3.1 0x9c33fc; 1.1.28 0x9c1af4 wrote 0x91) - shifted +0x18
    uint8_t pad_0xaa[6]; // @0xaa..0xaf: two flag bytes then 6B with no per-byte access // 2.3.1: pad unverified
    cStdString strField_0xb0; // @0xb0: libc++ string (2.3.1 0x9c32d4/0x9c32ec assign; 1.1.28 0x9c19d0/0x9c19e8 @0x98) - shifted +0x18; retyped from NdkVector vecField_0x98
    bool bSupportsRetry; // @0xc8: SetSupportsRetry (2.3.1 0x9c3404; 1.1.28 0x9c1afc wrote 0xb0) - shifted +0x18
    uint8_t pad_0xc9[7]; // @0xc9..0xcf: retry block copied as 8B from 0xc8 (2.3.1 0x9c330c) // 2.3.1: pad unverified
    uint8_t strUrlPrefix[24]; // @0xd0: 24B libc++ string; SetUrlPrefix 0x9c340c / GetURLPrefix 0x9c358c on this+0xd0 (1.1.28 setter/getter 0x9c1b04/0x9c1c84 took 0xb8) - shifted +0x18
    uint32_t dwTimeoutType; // @0xe8: 2.3.1 0x9c33e0, ctor 0x9c300c default 2 (1.1.28 0x9c1ad8 wrote 0xd0) - shifted +0x18; renamed from dwField_0xd0
    uint8_t pad_0xec[4]; // @0xec..0xef: no direct access between timeout type and tree // 2.3.1: pad unverified
    NdkTreeHead treeTimeouts; // @0xf0: __tree self-ref (2.3.1 0x9c301c/0x9c3020, dtor 0x9c31b4-0x9c31c8 destroys this+0xf0, AddTimeoutType 0x9c3440 roots 0xf8; 1.1.28 @0xd8) - shifted +0x18; renamed from treeField_0xd8
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetPostData(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN17BaseHttpRequester11SetPostDataENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x9c1ac8 (1.1.28; 2.3.1 store 0x9c33d0)
    auto SetTimeouts(long, long); // _ZN17BaseHttpRequester11SetTimeoutsEll @0x9c1ad0 (1.1.28; 2.3.1 store 0x9c33d8)
    auto SetUrlPrefix(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN17BaseHttpRequester12SetUrlPrefixERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x9c340c (2.3.1; 1.1.28 @0x9c1b04)
    // [dropped: signature failed clang] auto AddTimeoutType(TimeoutType, long, long); // _ZN17BaseHttpRequester14AddTimeoutTypeEN13HttpRequester11TimeoutTypeEll @0x9c3440 (2.3.1; 1.1.28 @0x9c1b0c)
    // [dropped: signature failed clang] auto SetTimeoutType(TimeoutType); // _ZN17BaseHttpRequester14SetTimeoutTypeEN13HttpRequester11TimeoutTypeE @0x9c1ad8 (1.1.28; 2.3.1 store 0x9c33e0)
    auto SetUseDNSCache(bool); // _ZN17BaseHttpRequester14SetUseDNSCacheEb @0x9c1af4 (1.1.28; 2.3.1 store 0x9c33fc)
    auto FromHttpRequest2(HttpRequest2 const&); // _ZN17BaseHttpRequester16FromHttpRequest2ERK12HttpRequest2 @0x9c3230 (2.3.1, vtable slot2; 1.1.28 @0x9c194c)
    auto SetStaticResolve(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN17BaseHttpRequester16SetStaticResolveERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x9c1aec (1.1.28; 2.3.1 assign 0x9c33f4)
    auto SetSupportsRetry(bool); // _ZN17BaseHttpRequester16SetSupportsRetryEb @0x9c3404 (2.3.1; 1.1.28 @0x9c1afc)
    auto SetContentTypeUrlEncoded(); // _ZN17BaseHttpRequester24SetContentTypeUrlEncodedEv @0x9c1ae0 (1.1.28; 2.3.1 store 0x9c33ec)
    auto Reset(); // _ZN17BaseHttpRequester5ResetEv @0x9c3034 (2.3.1; 1.1.28 @0x9c174c)
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct BasicHttpRequester {
    BaseHttpRequester base; // 2.3.1 ctor 0x9c35d8 `bl 0xf9fab0` (BaseHttpRequester ctor thunk) on this; base's last store reaches 0x107, so base is 0x108 (hpp 0xf0)
    bool bField_0x108; // 2.3.1 ctor 0x9c35f4 strb wzr,[x19,#0x108] (1.1.28 wrote 0xf0); shifted +0x18
    uint8_t pad_0x109[3]; // 2.3.1: bytes 0x109-0x10b between two located fields; no independent access // 2.3.1: unverified
    uint32_t dwField_0x10C; // 2.3.1 ctor 0x9c35f8 str wzr,[x19,#0x10c] (1.1.28 wrote 0xf4); shifted +0x18
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto GetURLCallbackProxy(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN18BasicHttpRequester19GetURLCallbackProxyERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x9c2094
    auto Active(); // _ZN18BasicHttpRequester6ActiveEv @0x9c2128
    auto Cancel(); // _ZN18BasicHttpRequester6CancelEv @0x9c1de8
    auto Execute(); // _ZN18BasicHttpRequester7ExecuteEv @0x9c1ec4
};

struct MultiHttpRequester {
    void* pVtable; // MultiHttpRequester(ushort, HttpRequester*(*)(ushort)) 0x009c6420: str PTR__MultiHttpRequester_00ecff80,[x0]
    uint16_t wType; // ctor 0x009c6420: strh w1(param_1),[x0,#0x8]
    uint8_t pad_0x0a[6];
    void* pfnCreateRequester; // ctor: str x2(param_2 HttpRequester*(*)(ushort)),[x0,#0x10]
    uint16_t wType2; // ctor: strh w1,[x0,#0x18]
    uint8_t pad_0x1a[6];
    void* pRequestArray; // ctor 0x009c6474: operator_new(0xb8) inner request array stored @0x20
    NdkVector vecRequests; // ctor: str xzr @0x28/@0x30/@0x38; size 0x40 = new(0x40) anchor
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetPostData(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN18MultiHttpRequester11SetPostDataENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x9c67e8
    auto SetTimeouts(long, long); // _ZN18MultiHttpRequester11SetTimeoutsEll @0x9c6878
    auto FromHttpRequest2(HttpRequest2 const&); // _ZN18MultiHttpRequester12MultiRequest16FromHttpRequest2ERK12HttpRequest2 @0x9c6668
    auto GetURLCallbackProxy(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN18MultiHttpRequester12MultiRequest19GetURLCallbackProxyERKNSt6__ndk112basic_stringIcNS1_11char_traitsIcEENS1_9allocatorIcEEEEbiPv @0x9c6dc4
    auto FinishRequest(MultiRequest*); // _ZN18MultiHttpRequester13FinishRequestEPNS_12MultiRequestE @0x9c6a90
    // [dropped: signature failed clang] auto SetTimeoutType(TimeoutType); // _ZN18MultiHttpRequester14SetTimeoutTypeEN13HttpRequester11TimeoutTypeE @0x9c688c
    auto SetUseDNSCache(bool); // _ZN18MultiHttpRequester14SetUseDNSCacheEb @0x9c68c8
    // [dropped: signature failed clang] auto FromHttpRequest2(HttpRequest2 const&); // _ZN18MultiHttpRequester16FromHttpRequest2ERK12HttpRequest2 @0x9c6660
    auto SetStaticResolve(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN18MultiHttpRequester16SetStaticResolveERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x9c68b4
    auto SetSupportsRetry(bool); // _ZN18MultiHttpRequester16SetSupportsRetryEb @0x9c68dc
    auto SetContentTypeUrlEncoded(); // _ZN18MultiHttpRequester24SetContentTypeUrlEncodedEv @0x9c68a0
    auto Active(); // _ZN18MultiHttpRequester6ActiveEv @0x9c6a80
    auto Cancel(); // _ZN18MultiHttpRequester6CancelEv @0x9c6a7c
    auto Execute(); // _ZN18MultiHttpRequester7ExecuteEv @0x9c68f0
};

struct RetryHttpRequester {
    BaseHttpRequester base; // 2.3.1 ctor 0x9c8918 `bl 0xf9fab0` (Base ctor thunk) on this; base's last store reaches 0x107, so base is 0x108 (hpp 0xf0)
    HttpRequester* pInner; // 2.3.1 ctor 0x9c8944 str x21,[x22,#0x108] (arg x2); (1.1.28 wrote 0xf0); shifted +0x18
    int32_t nRetries; // 2.3.1 ctor 0x9c8948 str w20,[x22,#0x110] (arg w3); shifted +0x18
    uint32_t dwField_0x114; // 2.3.1 ctor 0x9c894c str wzr,[x22,#0x114]; shifted +0x18
    bool bField_0x118; // 2.3.1 ctor 0x9c8954 strb w19,[x22,#0x118] (arg w4); shifted +0x18
    uint8_t pad_0x119[7]; // 0x119-0x11f to the new(0x120) end; no independent access // 2.3.1: unverified
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ExecuteNext(); // _ZN18RetryHttpRequester11ExecuteNextEv @0x9c7098
    auto GetURLCallbackProxy(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN18RetryHttpRequester19GetURLCallbackProxyERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x9c71d4
    auto Active(); // _ZN18RetryHttpRequester6ActiveEv @0x9c72d4
    auto Cancel(); // _ZN18RetryHttpRequester6CancelEv @0x9c6fc0
    auto Execute(); // _ZN18RetryHttpRequester7ExecuteEv @0x9c708c
};

struct cSpatialHash_cEntity {
    NdkVector vecBuckets; // RemoveItem 0x0086a304: begin=*(this+0), end=*(this+8); sBucketHolder elements stride 0x20 {x,y,vector<cEntity*>}
    NdkTreeHead treeEntities; // RemoveItem: begin@0x18, root@0x20, count@0x28; ctor 0x00867918-24: begin=this+0x20 self-ref
    float flCellSize; // ctor 0x00867920: str w24(0x41800000=16.0f),[x0,#0x30]
    uint8_t pad_0x34[4]; // size 0x38 = new(0x38) anchor (cEntityManager ctor 0x00867900)
};

struct NdkListNode_GiftItemStruct {
    void* pPrev; // 2.3.1 0x907fec reads old tail at sentinel+0, 0x907ff8 stp x8,x21,[x0] stores {old tail,sentinel}, 0x908004 stores new tail at sentinel+0; renamed: hpp pNext is actually prev (1.1.28 0x90d2ac-0x90d2cc walks the same order)
    void* pNext; // 2.3.1 0x907f98 takes first node from sentinel+8, 0x907fb4 ldr x8,[x8,#0x8] walks next, 0x908000 stores new tail into old tail's next; renamed: hpp pPrev is actually next
    cHashedString item; // 2.3.1 0x907fe0 ldr w19,[x19] loads 4B hash, 0x907ff4 str w19,[x0,#0x10]
    uint8_t pad_0x14[4]; // 2.3.1 4B item @0x10 to 8B id @0x18 gap; node size 0x20 from 0x907fdc mov w0,#0x20
    uint64_t qwId; // 2.3.1 0x907f9c ldr x20,[x20] loads id, 0x907fe8 str x20,[x0,#0x18]
};

struct NdkTreeNode_GiftMap {
    void* pLeft; // 2.3.1 __tree_node_base __left_@0; 0x909acc stp xzr,xzr,[x19] clears both child pointers, 0x70e720 ldr x11,[x8] reads left child
    void* pRight; // 2.3.1 __right_@8; same clear at 0x909acc, 0x70e73c ldr x11,[x8,#0x8] reads right child
    void* pParent; // 2.3.1 __parent_@0x10; 0x909ad8 str x9,[x19,#0x10], 0x70e710 ldr x9,[x1,#0x10]
    bool bIsBlack; // 2.3.1 __is_black_@0x18; 0x70e6dc-0x70e6e4 compare-root and strb w8,[x1,#0x18], 0x909b00 calls __tree_balance_after_insert
    uint8_t pad_0x19[7]; // 2.3.1 1B color @0x18 to 24B key string @0x20
    cStdString strKey; // 2.3.1 map key @node+0x20; 0x909abc add x0,x0,#0x20 + 0x909ac0 copy ctor, 0x909ba0 tests SSO flag
    void* pValueListPrev; // 2.3.1 value list sentinel = node+0x38 (0x909ac4/0x909ad4); 0x907fec reads this slot as old tail, 0x908004 stores new tail; renamed: hpp pValueListNext is actually prev
    void* pValueListNext; // 2.3.1 sentinel next @node+0x40; 0x909ad0 stp x8,xzr,[x19,#0x40] writes sentinel, 0x907f98 takes first node at sentinel+8; renamed: hpp pValueListPrev is actually next
    uint64_t qwValueListSize; // 2.3.1 count @node+0x48; 0x907ff0/0x908008 read/write count at sentinel+0x10, 0x908bd0 reads node+0x48; node size 0x50 from 0x909aac
};

struct lua_State {
    uint8_t opaque[8]; // ABI-SHELL external: Lua public API opaque state; SimThread ctor 0x0089579c luaL_newstate result stored @0xa0
};

struct zip {
    uint8_t opaque[8]; // ABI-SHELL external: libzip opaque archive handle; ZipFileSystem dtor zip_close(this+0x110) @0x00a84448
};

struct FILE {
    uint8_t opaque[8]; // ABI-SHELL external: bionic stdio opaque FILE; SetLogFile 0x00a692dc fopen/fclose
};

struct NdkIstream {
    void* pVtable; // ABI-SHELL external: libc++ basic_istream<char> (std::cin); cConsoleInput ctor stores &cin (GOT 0xf19018) @0x120
};

struct BoostAdjacencyList {
    uint8_t opaque[8]; // ABI-SHELL external: boost::adjacency_list opaque; AstarParams ctor param (hpp_dynsig)
};

struct btDbvtBroadphase {
    void* pVtable; // ABI-SHELL external Bullet btBroadphaseInterface (polymorphic, vptr start)
    uint8_t opaque[120]; // ABI-SHELL; total 0x80 = new(0x80) anchor cBPWorld ctor
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto printStats(); // _ZN16btDbvtBroadphase10printStatsEv @0xab494c
    auto createProxy(btVector3 const&, btVector3 const&, int, void*, short, short, btDispatcher*, void*); // _ZN16btDbvtBroadphase11createProxyERK9btVector3S2_iPvssP12btDispatcherS3_ @0xab3010
    auto destroyProxy(btBroadphaseProxy*, btDispatcher*); // _ZN16btDbvtBroadphase12destroyProxyEP17btBroadphaseProxyP12btDispatcher @0xab3450
    auto setAabbForceUpdate(btBroadphaseProxy*, btVector3 const&, btVector3 const&, btDispatcher*); // _ZN16btDbvtBroadphase18setAabbForceUpdateEP17btBroadphaseProxyRK9btVector3S4_P12btDispatcher @0xab4054
    auto performDeferredRemoval(btDispatcher*); // _ZN16btDbvtBroadphase22performDeferredRemovalEP12btDispatcher @0xab4584
    auto getOverlappingPairCache(); // _ZN16btDbvtBroadphase23getOverlappingPairCacheEv @0xab4838
    auto calculateOverlappingPairs(btDispatcher*); // _ZN16btDbvtBroadphase25calculateOverlappingPairsEP12btDispatcher @0xab41cc
    auto collide(btDispatcher*); // _ZN16btDbvtBroadphase7collideEP12btDispatcher @0xab41f8
    auto rayTest(btVector3 const&, btVector3 const&, btBroadphaseRayCallback&, btVector3 const&, btVector3 const&); // _ZN16btDbvtBroadphase7rayTestERK9btVector3S2_R23btBroadphaseRayCallbackS2_S2_ @0xab3504
    auto setAabb(btBroadphaseProxy*, btVector3 const&, btVector3 const&, btDispatcher*); // _ZN16btDbvtBroadphase7setAabbEP17btBroadphaseProxyRK9btVector3S4_P12btDispatcher @0xab3a14
    auto aabbTest(btVector3 const&, btVector3 const&, btBroadphaseAabbCallback&); // _ZN16btDbvtBroadphase8aabbTestERK9btVector3S2_R24btBroadphaseAabbCallback @0xab3990
    auto optimize(); // _ZN16btDbvtBroadphase8optimizeEv @0xab4808
    auto benchmark(btBroadphaseInterface*); // _ZN16btDbvtBroadphase9benchmarkEP21btBroadphaseInterface @0xab4950
    auto resetPool(btDispatcher*); // _ZN16btDbvtBroadphase9resetPoolEP12btDispatcher @0xab48d4
};

struct btDefaultCollisionConfiguration {
    void* pVtable; // ABI-SHELL external Bullet btCollisionConfiguration
    uint8_t opaque[280]; // ABI-SHELL; total 0x120 = new(0x120) anchor
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto getSimplexSolver(); // _ZN31btDefaultCollisionConfiguration16getSimplexSolverEv @0xabb70c
    auto getCollisionAlgorithmPool(); // _ZN31btDefaultCollisionConfiguration25getCollisionAlgorithmPoolEv @0xabb704
    auto getPersistentManifoldPool(); // _ZN31btDefaultCollisionConfiguration25getPersistentManifoldPoolEv @0xabb6fc
    auto getCollisionAlgorithmCreateFunc(int, int); // _ZN31btDefaultCollisionConfiguration31getCollisionAlgorithmCreateFuncEii @0xabb5a4
    auto setPlaneConvexMultipointIterations(int, int); // _ZN31btDefaultCollisionConfiguration34setPlaneConvexMultipointIterationsEii @0xabb6ec
    auto setConvexConvexMultipointIterations(int, int); // _ZN31btDefaultCollisionConfiguration35setConvexConvexMultipointIterationsEii @0xabb6e0
};

struct btCollisionDispatcher {
    void* pVtable; // ABI-SHELL external Bullet btDispatcher
    uint8_t unmodeled[0x28f8]; // thirdparty Bullet; body unmodeled, sizeof 0x2900 per alloc/ctor (cBPWorld ctor 0x8577f0 mov w0,#0x2900 + new; dispatcher ctor 0xacd0fc max store #0x28f8)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto clearManifold(btPersistentManifold*); // _ZN21btCollisionDispatcher13clearManifoldEP20btPersistentManifold @0xaba0cc
    auto findAlgorithm(btCollisionObjectWrapper const*, btCollisionObjectWrapper const*, btPersistentManifold*); // _ZN21btCollisionDispatcher13findAlgorithmEPK24btCollisionObjectWrapperS2_P20btPersistentManifold @0xaba1f0
    auto needsResponse(btCollisionObject const*, btCollisionObject const*); // _ZN21btCollisionDispatcher13needsResponseEPK17btCollisionObjectS2_ @0xaba278
    auto getNewManifold(btCollisionObject const*, btCollisionObject const*); // _ZN21btCollisionDispatcher14getNewManifoldEPK17btCollisionObjectS2_ @0xab9ebc
    auto needsCollision(btCollisionObject const*, btCollisionObject const*); // _ZN21btCollisionDispatcher14needsCollisionEPK17btCollisionObjectS2_ @0xaba2ac
    auto releaseManifold(btPersistentManifold*); // _ZN21btCollisionDispatcher15releaseManifoldEP20btPersistentManifold @0xaba128
    auto defaultNearCallback(btBroadphasePair&, btCollisionDispatcher&, btDispatcherInfo const&); // _ZN21btCollisionDispatcher19defaultNearCallbackER16btBroadphasePairRS_RK16btDispatcherInfo @0xab9c64
    auto freeCollisionAlgorithm(void*); // _ZN21btCollisionDispatcher22freeCollisionAlgorithmEPv @0xaba398
    auto getInternalManifoldPool(); // _ZN21btCollisionDispatcher23getInternalManifoldPoolEv @0xaba40c
    auto dispatchAllCollisionPairs(btOverlappingPairCache*, btDispatcherInfo const&, btDispatcher*); // _ZN21btCollisionDispatcher25dispatchAllCollisionPairsEP22btOverlappingPairCacheRK16btDispatcherInfoP12btDispatcher @0xaba2f8
    auto allocateCollisionAlgorithm(int); // _ZN21btCollisionDispatcher26allocateCollisionAlgorithmEi @0xaba368
    auto getInternalManifoldPointer(); // _ZN21btCollisionDispatcher26getInternalManifoldPointerEv @0xaba3f8
    auto getManifoldByIndexInternal(int); // _ZN21btCollisionDispatcher26getManifoldByIndexInternalEi @0xaba3ec
    auto registerCollisionCreateFunc(int, int, btCollisionAlgorithmCreateFunc*); // _ZN21btCollisionDispatcher27registerCollisionCreateFuncEiiP30btCollisionAlgorithmCreateFunc @0xab9df0
};

struct btSequentialImpulseConstraintSolver {
    void* pVtable; // ABI-SHELL external Bullet btConstraintSolver
    uint8_t opaque[10488]; // ABI-SHELL; total 0x2900 = new(0x2900) anchor
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto btRandInt2(int); // _ZN35btSequentialImpulseConstraintSolver10btRandInt2Ei @0xae7d9c
    auto solveGroup(btCollisionObject**, int, btPersistentManifold**, int, btTypedConstraint**, int, btContactSolverInfo const&, btIDebugDraw*, btDispatcher*); // _ZN35btSequentialImpulseConstraintSolver10solveGroupEPP17btCollisionObjectiPP20btPersistentManifoldiPP17btTypedConstraintiRK19btContactSolverInfoP12btIDebugDrawP12btDispatcher @0xaecc68
    auto convertContact(btPersistentManifold*, btContactSolverInfo const&); // _ZN35btSequentialImpulseConstraintSolver14convertContactEP20btPersistentManifoldRK19btContactSolverInfo @0xae95f4
    auto initSolverBody(btSolverBody*, btCollisionObject*, float); // _ZN35btSequentialImpulseConstraintSolver14initSolverBodyEP12btSolverBodyP17btCollisionObjectf @0xae7e04
    auto convertContacts(btPersistentManifold**, int, btContactSolverInfo const&); // _ZN35btSequentialImpulseConstraintSolver15convertContactsEPP20btPersistentManifoldiRK19btContactSolverInfo @0xaea904
    auto restitutionCurve(float, float); // _ZN35btSequentialImpulseConstraintSolver16restitutionCurveEff @0xae7f74
    auto getOrInitSolverBody(btCollisionObject&, float); // _ZN35btSequentialImpulseConstraintSolver19getOrInitSolverBodyER17btCollisionObjectf @0xae8958
    auto solveSingleIteration(int, btCollisionObject**, int, btPersistentManifold**, int, btTypedConstraint**, int, btContactSolverInfo const&, btIDebugDraw*); // _ZN35btSequentialImpulseConstraintSolver20solveSingleIterationEiPP17btCollisionObjectiPP20btPersistentManifoldiPP17btTypedConstraintiRK19btContactSolverInfoP12btIDebugDraw @0xaeba48
    auto addFrictionConstraint(btVector3 const&, int, int, int, btManifoldPoint&, btVector3 const&, btVector3 const&, btCollisionObject*, btCollisionObject*, float, float, float); // _ZN35btSequentialImpulseConstraintSolver21addFrictionConstraintERK9btVector3iiiR15btManifoldPointS2_S2_P17btCollisionObjectS6_fff @0xae83a4
    auto setupContactConstraint(btSolverConstraint&, int, int, btManifoldPoint&, btContactSolverInfo const&, float&, btVector3 const&, btVector3 const&); // _ZN35btSequentialImpulseConstraintSolver22setupContactConstraintER18btSolverConstraintiiR15btManifoldPointRK19btContactSolverInfoRfRK9btVector3SA_ @0xae8c80
    auto setupFrictionConstraint(btSolverConstraint&, btVector3 const&, int, int, btManifoldPoint&, btVector3 const&, btVector3 const&, btCollisionObject*, btCollisionObject*, float, float, float); // _ZN35btSequentialImpulseConstraintSolver23setupFrictionConstraintER18btSolverConstraintRK9btVector3iiR15btManifoldPointS4_S4_P17btCollisionObjectS8_fff @0xae8020
    auto applyAnisotropicFriction(btCollisionObject*, btVector3&, int); // _ZN35btSequentialImpulseConstraintSolver24applyAnisotropicFrictionEP17btCollisionObjectR9btVector3i @0xae7f80
    auto resolveSplitPenetrationSIMD(btSolverBody&, btSolverBody&, btSolverConstraint const&); // _ZN35btSequentialImpulseConstraintSolver27resolveSplitPenetrationSIMDER12btSolverBodyS1_RK18btSolverConstraint @0xae7d74
    auto addRollingFrictionConstraint(btVector3 const&, int, int, int, btManifoldPoint&, btVector3 const&, btVector3 const&, btCollisionObject*, btCollisionObject*, float, float, float); // _ZN35btSequentialImpulseConstraintSolver28addRollingFrictionConstraintERK9btVector3iiiR15btManifoldPointS2_S2_P17btCollisionObjectS6_fff @0xae87e4
    auto setFrictionConstraintImpulse(btSolverConstraint&, int, int, btManifoldPoint&, btContactSolverInfo const&); // _ZN35btSequentialImpulseConstraintSolver28setFrictionConstraintImpulseER18btSolverConstraintiiR15btManifoldPointRK19btContactSolverInfo @0xae932c
    auto solveGroupCacheFriendlySetup(btCollisionObject**, int, btPersistentManifold**, int, btTypedConstraint**, int, btContactSolverInfo const&, btIDebugDraw*); // _ZN35btSequentialImpulseConstraintSolver28solveGroupCacheFriendlySetupEPP17btCollisionObjectiPP20btPersistentManifoldiPP17btTypedConstraintiRK19btContactSolverInfoP12btIDebugDraw @0xaea954
    auto solveGroupCacheFriendlyFinish(btCollisionObject**, int, btContactSolverInfo const&); // _ZN35btSequentialImpulseConstraintSolver29solveGroupCacheFriendlyFinishEPP17btCollisionObjectiRK19btContactSolverInfo @0xaec6a0
    auto setupRollingFrictionConstraint(btSolverConstraint&, btVector3 const&, int, int, btManifoldPoint&, btVector3 const&, btVector3 const&, btCollisionObject*, btCollisionObject*, float, float, float); // _ZN35btSequentialImpulseConstraintSolver30setupRollingFrictionConstraintER18btSolverConstraintRK9btVector3iiR15btManifoldPointS4_S4_P17btCollisionObjectS8_fff @0xae8538
    auto resolveSingleConstraintRowGeneric(btSolverBody&, btSolverBody&, btSolverConstraint const&); // _ZN35btSequentialImpulseConstraintSolver33resolveSingleConstraintRowGenericER12btSolverBodyS1_RK18btSolverConstraint @0xae7844
    auto solveGroupCacheFriendlyIterations(btCollisionObject**, int, btPersistentManifold**, int, btTypedConstraint**, int, btContactSolverInfo const&, btIDebugDraw*); // _ZN35btSequentialImpulseConstraintSolver33solveGroupCacheFriendlyIterationsEPP17btCollisionObjectiPP20btPersistentManifoldiPP17btTypedConstraintiRK19btContactSolverInfoP12btIDebugDraw @0xaec5ac
    auto resolveSingleConstraintRowLowerLimit(btSolverBody&, btSolverBody&, btSolverConstraint const&); // _ZN35btSequentialImpulseConstraintSolver36resolveSingleConstraintRowLowerLimitER12btSolverBodyS1_RK18btSolverConstraint @0xae7a08
    auto resolveSingleConstraintRowGenericSIMD(btSolverBody&, btSolverBody&, btSolverConstraint const&); // _ZN35btSequentialImpulseConstraintSolver37resolveSingleConstraintRowGenericSIMDER12btSolverBodyS1_RK18btSolverConstraint @0xae7840
    auto resolveSingleConstraintRowLowerLimitSIMD(btSolverBody&, btSolverBody&, btSolverConstraint const&); // _ZN35btSequentialImpulseConstraintSolver40resolveSingleConstraintRowLowerLimitSIMDER12btSolverBodyS1_RK18btSolverConstraint @0xae7a04
    auto resolveSplitPenetrationImpulseCacheFriendly(btSolverBody&, btSolverBody&, btSolverConstraint const&); // _ZN35btSequentialImpulseConstraintSolver43resolveSplitPenetrationImpulseCacheFriendlyER12btSolverBodyS1_RK18btSolverConstraint @0xae7bb0
    auto solveGroupCacheFriendlySplitImpulseIterations(btCollisionObject**, int, btPersistentManifold**, int, btTypedConstraint**, int, btContactSolverInfo const&, btIDebugDraw*); // _ZN35btSequentialImpulseConstraintSolver45solveGroupCacheFriendlySplitImpulseIterationsEPP17btCollisionObjectiPP20btPersistentManifoldiPP17btTypedConstraintiRK19btContactSolverInfoP12btIDebugDraw @0xaec450
    auto reset(); // _ZN35btSequentialImpulseConstraintSolver5resetEv @0xaecd2c
    auto btRand2(); // _ZN35btSequentialImpulseConstraintSolver7btRand2Ev @0xae7d78
};

struct btDynamicsWorld {
    void* pVtable; // ABI-SHELL external Bullet dynamics world (btDiscreteDynamicsWorld per _ZTI)
    uint8_t opaque[304]; // ABI-SHELL; total 0x138 = new(0x138) anchor
};

struct btCollisionShape {
    void* pVtable; // ABI-SHELL external Bullet shape base (polymorphic); ground shape new(0x1c8) is a subclass size, base size not claimed
};

struct btRigidBody {
    void* pVtable; // ABI-SHELL external Bullet rigid body; new(0x60/0xd0) ambiguous, size not claimed
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto setDamping(float, float); // _ZN11btRigidBody10setDampingEff @0xafcdfc
    auto setGravity(btVector3 const&); // _ZN11btRigidBody10setGravityERK9btVector3 @0xafd108
    auto applyDamping(float); // _ZN11btRigidBody12applyDampingEf @0xafd14c
    auto applyGravity(); // _ZN11btRigidBody12applyGravityEv @0xafd340
    auto applyImpulse(btVector3 const&, btVector3 const&); // _ZN11btRigidBody12applyImpulseERK9btVector3S2_ @0xae4acc
    auto setMassProps(float, btVector3 const&); // _ZN11btRigidBody12setMassPropsEfRK9btVector3 @0xafce20
    auto setupRigidBody(btRigidBodyConstructionInfo const&); // _ZN11btRigidBody14setupRigidBodyERKNS_27btRigidBodyConstructionInfoE @0xafc9e4
    auto addConstraintRef(btTypedConstraint*); // _ZN11btRigidBody16addConstraintRefEP17btTypedConstraint @0xafd82c
    auto proceedToTransform(btTransform const&); // _ZN11btRigidBody18proceedToTransformERK11btTransform @0xafd37c
    auto saveKinematicState(float); // _ZN11btRigidBody18saveKinematicStateEf @0xafcfc8
    auto integrateVelocities(float); // _ZN11btRigidBody19integrateVelocitiesEf @0xafd658
    auto removeConstraintRef(btTypedConstraint*); // _ZN11btRigidBody19removeConstraintRefEP17btTypedConstraint @0xafd954
    auto updateInertiaTensor(); // _ZN11btRigidBody19updateInertiaTensorEv @0xafcec8
    auto setCenterOfMassTransform(btTransform const&); // _ZN11btRigidBody24setCenterOfMassTransformERK11btTransform @0xafd380
    auto predictIntegratedTransform(float, btTransform&); // _ZN11btRigidBody26predictIntegratedTransformEfR11btTransform @0xafcfb0
};

struct cSpatialHash_cLightEmitterComponent {
    NdkVector vecBuckets; // phaseM: cSpatialHash<cLightEmitterComponent> bucket vector (OnEntityMovedInternal 0x0086f944 MoveItem)
    NdkTreeHead treeEntities; // phaseM: dtor 0x00867c24 __tree<__value_type<cLightEmitterComponent*,sHashCoord>> destroy
    float flCellSize; // phaseM: cEntityManager ctor 0x00867900 region: *(float*)(obj+0x30)=0x41800000 (16.0f)
    uint8_t pad_0x34[4];
};

struct SimLuaProxy {
    void* pField_0x00; // ctor 0x008a0464 stp xzr,x1,[x0] zero @0x00; dtor 0x008a0630 ldr x0,[x19] list head walk (linked list of pending callbacks)
    cSimulation* pSimulation; // ctor 0x008a0464 stp xzr,x1,[x0] param cSimulation* @0x08 (cSimulation variant); ctor lua_State variant 0x0089f8c8 stp xzr,xzr,[x0] zero; dtor 0x008a055c ldr x1,[x19,#8]; GetNumberOfEntities 0x008a06a4 ldr x8,[x0,#8] -> cSimulation->pEntityManager
    int32_t nField_0x10; // ctor 0x008a0478 mov w8,#-2 ; str w8,[x0,#0x10] (-2)
    uint8_t bField_0x14; // ctor 0x008a0494 strb wzr,[x0,#0x14]
    uint8_t pad_0x15[3];
    uint64_t qwField_0x18; // ctor 0x008a047c mvni v0.2s,#1 ; str d0,[x19,#0x18] (-1)
    NdkTreeHead tree_0x20; // ctor 0x008a049c str xzr,[x9,#0x28]! ; str x9,[x20,#0x20]! self-ref beginNode=this+0x28 root=this+0x28 count@0x30 zero via str xzr,[x19,#0x30]; dtor 0x008a0618 add x0,x19,#0x20 ldr x1,[x19,#0x28] bl destroy
    uint8_t UNKNOWN_0x38[16]; // ctor 0x008a0498 add x0,x0,#0x38 ; bl #0xea19e0 PLT (opaque 16B object, size 0x38-0x47)
    NdkVector vec_0x48; // ctor 0x008a04b8 str q0,[x23,#0x48]! ; stp q0,q0,[x23,#0x10] zero 0x48-0x5f; dtor 0x008a05c8 ldr x20,[x19,#0x48] begin ldr x8,[x19,#0x50] end free loop; vector 24B
    NdkVector vec_0x60; // dtor 0x008a0578 ldr x20,[x19,#0x60] begin ldr x8,[x19,#0x68] end; ctor zero via stp q0,q0 at 0x58/0x68; size 0x78 = new(0x78) Lunar::new_T 0x008b0e80 mov w0,#0x78 anchor
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ClearInput(lua_State*); // _ZN11SimLuaProxy10ClearInputEP9lua_State @0x8acad8
    auto DebugPause(lua_State*); // _ZN11SimLuaProxy10DebugPauseEP9lua_State @0x8a16f0
    auto DecodeData(unsigned int, char const*, unsigned int&, bool&); // _ZN11SimLuaProxy10DecodeDataEjPKcRjRb @0x8a6cac
    auto EncodeData(char const*, bool); // _ZN11SimLuaProxy10EncodeDataEPKcb @0x8a6d5c
    auto ForceAbort(lua_State*); // _ZN11SimLuaProxy10ForceAbortEP9lua_State @0x8a9edc
    auto GetSetting(lua_State*); // _ZN11SimLuaProxy10GetSettingEP9lua_State @0x8aa280
    auto IsBorrowed(lua_State*); // _ZN11SimLuaProxy10IsBorrowedEP9lua_State @0x8a4734
    auto IsLoggedOn(lua_State*); // _ZN11SimLuaProxy10IsLoggedOnEP9lua_State @0x8a4774
    auto LockModDir(lua_State*); // _ZN11SimLuaProxy10LockModDirEP9lua_State @0x8ad0f4
    auto RandomSeed(lua_State*); // _ZN11SimLuaProxy10RandomSeedEP9lua_State @0x8affe0
    auto ResetError(lua_State*); // _ZN11SimLuaProxy10ResetErrorEP9lua_State @0x8ae19c
    auto SetSetting(lua_State*); // _ZN11SimLuaProxy10SetSettingEP9lua_State @0x8aa37c
    auto UnloadFont(lua_State*); // _ZN11SimLuaProxy10UnloadFontEP9lua_State @0x8a9b28
    auto ClearAllDSP(lua_State*); // _ZN11SimLuaProxy11ClearAllDSPEP9lua_State @0x8a89a4
    auto DumpMemInfo(lua_State*); // _ZN11SimLuaProxy11DumpMemInfoEP9lua_State @0x8adbdc
    auto ExportSaves(lua_State*); // _ZN11SimLuaProxy11ExportSavesEP9lua_State @0x8b0adc
    auto GetIsSaving(lua_State*); // _ZN11SimLuaProxy11GetIsSavingEP9lua_State @0x8af1e0
    auto GetPosition(lua_State*); // _ZN11SimLuaProxy11GetPositionEP9lua_State @0x8a197c
    auto GetRealTime(lua_State*); // _ZN11SimLuaProxy11GetRealTimeEP9lua_State @0x8a0928
    auto GetTickTime(lua_State*); // _ZN11SimLuaProxy11GetTickTimeEP9lua_State @0x8a16c8
    auto LoadPrefabs(lua_State*); // _ZN11SimLuaProxy11LoadPrefabsEP9lua_State @0x8a1220
    auto PreloadFile(lua_State*); // _ZN11SimLuaProxy11PreloadFileEP9lua_State @0x8a75d0
    auto ProfilerPop(lua_State*); // _ZN11SimLuaProxy11ProfilerPopEP9lua_State @0x8a06e0
    auto QueryServer(lua_State*); // _ZN11SimLuaProxy11QueryServerEP9lua_State @0x8a2fb4
    auto ReleaseFMOD(lua_State*); // _ZN11SimLuaProxy11ReleaseFMODEP9lua_State @0x8a75d8
    auto ReportCrash(lua_State*); // _ZN11SimLuaProxy11ReportCrashEP9lua_State @0x8a4af8
    auto SetCameraUp(lua_State*); // _ZN11SimLuaProxy11SetCameraUpEP9lua_State @0x8a6a4c
    auto SetCPUBoost(lua_State*); // _ZN11SimLuaProxy11SetCPUBoostEP9lua_State @0x8acef0
    auto SetDrawRect(lua_State*); // _ZN11SimLuaProxy11SetDrawRectEP9lua_State @0x8ae928
    auto SetGCPaused(lua_State*); // _ZN11SimLuaProxy11SetGCPausedEP9lua_State @0x8aff04
    auto SetListener(lua_State*); // _ZN11SimLuaProxy11SetListenerEP9lua_State @0x8a6894
    auto SpawnPrefab(lua_State*); // _ZN11SimLuaProxy11SpawnPrefabEP9lua_State @0x8a56dc
    auto CleanAllMods(lua_State*); // _ZN11SimLuaProxy12CleanAllModsEP9lua_State @0x8adb18
    auto CreateEntity(lua_State*); // _ZN11SimLuaProxy12CreateEntityEP9lua_State @0x8a1550
    auto FindEntities(lua_State*); // _ZN11SimLuaProxy12FindEntitiesEP9lua_State @0x8a209c
    auto GetBuildDate(lua_State*); // _ZN11SimLuaProxy12GetBuildDateEP9lua_State @0x8a0ae0
    auto GetGameIndex(lua_State*); // _ZN11SimLuaProxy12GetGameIndexEP9lua_State @0x8aeb0c
    auto GetSaveFiles(lua_State*); // _ZN11SimLuaProxy12GetSaveFilesEP9lua_State @0x8aa7bc
    auto GetScreenPos(lua_State*); // _ZN11SimLuaProxy12GetScreenPosEP9lua_State @0x8a9040
    auto GetTimeScale(lua_State*); // _ZN11SimLuaProxy12GetTimeScaleEP9lua_State @0x8a0ab8
    auto GetUsersName(lua_State*); // _ZN11SimLuaProxy12GetUsersNameEP9lua_State @0x8a4478
    auto HasMOTDImage(lua_State*); // _ZN11SimLuaProxy12HasMOTDImageEP9lua_State @0x8a2ac4
    auto IsDLCEnabled(lua_State*); // _ZN11SimLuaProxy12IsDLCEnabledEP9lua_State @0x8ad4b8
    auto LoadUserFile(lua_State*); // _ZN11SimLuaProxy12LoadUserFileEP9lua_State @0x8aca48
    auto ProfilerPush(lua_State*); // _ZN11SimLuaProxy12ProfilerPushEP9lua_State @0x8a06d0
    auto ReportAction(lua_State*); // _ZN11SimLuaProxy12ReportActionEP9lua_State @0x8a336c
    auto ReskinEntity(lua_State*); // _ZN11SimLuaProxy12ReskinEntityEP9lua_State @0x8a5fc8
    auto SendGameStat(lua_State*); // _ZN11SimLuaProxy12SendGameStatEP9lua_State @0x8a9f80
    auto SetCameraDir(lua_State*); // _ZN11SimLuaProxy12SetCameraDirEP9lua_State @0x8a67e8
    auto SetCameraFOV(lua_State*); // _ZN11SimLuaProxy12SetCameraFOVEP9lua_State @0x8a6af8
    auto SetCameraPos(lua_State*); // _ZN11SimLuaProxy12SetCameraPosEP9lua_State @0x8a673c
    auto SetTimeScale(lua_State*); // _ZN11SimLuaProxy12SetTimeScaleEP9lua_State @0x8a0a7c
    auto ShowViewport(lua_State*); // _ZN11SimLuaProxy12ShowViewportEP9lua_State @0x8ada84
    auto UnlockModDir(lua_State*); // _ZN11SimLuaProxy12UnlockModDirEP9lua_State @0x8ad0fc
    auto ValidateHeap(lua_State*); // _ZN11SimLuaProxy12ValidateHeapEP9lua_State @0x8a9d60
    auto AtlasContains(lua_State*); // _ZN11SimLuaProxy13AtlasContainsEP9lua_State @0x8ae714
    auto CountEntities(lua_State*); // _ZN11SimLuaProxy13CountEntitiesEP9lua_State @0x8a23b8
    auto DuplicateSlot(lua_State*); // _ZN11SimLuaProxy13DuplicateSlotEP9lua_State @0x8ab67c
    auto FileBugReport(lua_State*); // _ZN11SimLuaProxy13FileBugReportEP9lua_State @0x8a3cd0
    auto GetMonkeyMode(lua_State*); // _ZN11SimLuaProxy13GetMonkeyModeEP9lua_State @0x8af258
    auto GetSaveString(lua_State*); // _ZN11SimLuaProxy13GetSaveStringEP9lua_State @0x8b03f8
    auto GetScreenSize(lua_State*); // _ZN11SimLuaProxy13GetScreenSizeEP9lua_State @0x8a8b3c
    auto GetStaticTick(lua_State*); // _ZN11SimLuaProxy13GetStaticTickEP9lua_State @0x8a1678
    auto GetSteamAppID(lua_State*); // _ZN11SimLuaProxy13GetSteamAppIDEP9lua_State @0x8a46f4
    auto GetWindowSize(lua_State*); // _ZN11SimLuaProxy13GetWindowSizeEP9lua_State @0x8a6b3c
    auto IsDebugPaused(lua_State*); // _ZN11SimLuaProxy13IsDebugPausedEP9lua_State @0x8a1aac
    auto IsEpicLogging(lua_State*); // _ZN11SimLuaProxy13IsEpicLoggingEP9lua_State @0x8a4804
    auto IsNetbookMode(lua_State*); // _ZN11SimLuaProxy13IsNetbookModeEP9lua_State @0x8acff8
    auto LoadKlumpFile(lua_State*); // _ZN11SimLuaProxy13LoadKlumpFileEP9lua_State @0x8ae4ac
    auto LoadMOTDImage(lua_State*); // _ZN11SimLuaProxy13LoadMOTDImageEP9lua_State @0x8a2e90
    auto LogBulkMetric(lua_State*); // _ZN11SimLuaProxy13LogBulkMetricEP9lua_State @0x8a26ac
    auto MemTrackerPop(lua_State*); // _ZN11SimLuaProxy13MemTrackerPopEP9lua_State @0x8acff0
    auto SendJSMessage(lua_State*); // _ZN11SimLuaProxy13SendJSMessageEP9lua_State @0x8a4c00
    auto SendUITrigger(lua_State*); // _ZN11SimLuaProxy13SendUITriggerEP9lua_State @0x8a4d18
    auto SetDLCEnabled(lua_State*); // _ZN11SimLuaProxy13SetDLCEnabledEP9lua_State @0x8ad550
    auto SetInGameplay(lua_State*); // _ZN11SimLuaProxy13SetInGameplayEP9lua_State @0x8aff4c
    auto SetMOTDTarget(lua_State*); // _ZN11SimLuaProxy13SetMOTDTargetEP9lua_State @0x8a2894
    auto StopAllSounds(lua_State*); // _ZN11SimLuaProxy13StopAllSoundsEP9lua_State @0x8a2830
    auto SuppressInput(lua_State*); // _ZN11SimLuaProxy13SuppressInputEP9lua_State @0x8af0c4
    auto TryLockModDir(lua_State*); // _ZN11SimLuaProxy13TryLockModDirEP9lua_State @0x8ad0ec
    auto TurnOffReverb(lua_State*); // _ZN11SimLuaProxy13TurnOffReverbEP9lua_State @0x8a8ae4
    auto UnloadPrefabs(lua_State*); // _ZN11SimLuaProxy13UnloadPrefabsEP9lua_State @0x8a12dc
    auto DecodeKleiData(lua_State*); // _ZN11SimLuaProxy14DecodeKleiDataEP9lua_State @0x8a6eac
    auto GetNumLaunches(lua_State*); // _ZN11SimLuaProxy14GetNumLaunchesEP9lua_State @0x8a4428
    auto GetSoundVolume(lua_State*); // _ZN11SimLuaProxy14GetSoundVolumeEP9lua_State @0x8a8600
    auto GetTopSafeArea(lua_State*); // _ZN11SimLuaProxy14GetTopSafeAreaEP9lua_State @0x8b0b5c
    auto HasWindowFocus(lua_State*); // _ZN11SimLuaProxy14HasWindowFocusEP9lua_State @0x8a4a08
    auto InitSaveString(lua_State*); // _ZN11SimLuaProxy14InitSaveStringEP9lua_State @0x8b03c0
    auto IsDLCInstalled(lua_State*); // _ZN11SimLuaProxy14IsDLCInstalledEP9lua_State @0x8ad504
    auto IsEpicLoggedOn(lua_State*); // _ZN11SimLuaProxy14IsEpicLoggedOnEP9lua_State @0x8a47d4
    auto KickOffClients(lua_State*); // _ZN11SimLuaProxy14KickOffClientsEP9lua_State @0x8ae910
    auto MemTrackerPush(lua_State*); // _ZN11SimLuaProxy14MemTrackerPushEP9lua_State @0x8acfe8
    auto OpenSaveFolder(lua_State*); // _ZN11SimLuaProxy14OpenSaveFolderEP9lua_State @0x8ae33c
    auto RegisterPrefab(lua_State*); // _ZN11SimLuaProxy14RegisterPrefabEP9lua_State @0x8a0b10
    auto RenderOneFrame(lua_State*); // _ZN11SimLuaProxy14RenderOneFrameEP9lua_State @0x8a92cc
    auto SetHoloTexture(lua_State*); // _ZN11SimLuaProxy14SetHoloTextureEP9lua_State @0x8aca94
    auto SetNetbookMode(lua_State*); // _ZN11SimLuaProxy14SetNetbookModeEP9lua_State @0x8ad098
    auto SetSoundVolume(lua_State*); // _ZN11SimLuaProxy14SetSoundVolumeEP9lua_State @0x8a84e0
    auto SubscribeToMod(lua_State*); // _ZN11SimLuaProxy14SubscribeToModEP9lua_State @0x8adb10
    auto ToggleAutoSave(lua_State*); // _ZN11SimLuaProxy14ToggleAutoSaveEP9lua_State @0x8a8288
    auto CanUseDebugMenu(lua_State*); // _ZN11SimLuaProxy15CanUseDebugMenuEP9lua_State @0x8b012c
    auto DumpMemoryStats(lua_State*); // _ZN11SimLuaProxy15DumpMemoryStatsEP9lua_State @0x8ad238
    auto GetDeviceBase64(lua_State*); // _ZN11SimLuaProxy15GetDeviceBase64EP9lua_State @0x8a45f0
    auto GetLeftSafeArea(lua_State*); // _ZN11SimLuaProxy15GetLeftSafeAreaEP9lua_State @0x8b0bec
    auto GetLightAtPoint(lua_State*); // _ZN11SimLuaProxy15GetLightAtPointEP9lua_State @0x8ae834
    auto GetLocalSetting(lua_State*); // _ZN11SimLuaProxy15GetLocalSettingEP9lua_State @0x8aa184
    auto GetMOTDQueryURL(lua_State*); // _ZN11SimLuaProxy15GetMOTDQueryURLEP9lua_State @0x8a2a14
    auto GetStartingTime(lua_State*); // _ZN11SimLuaProxy15GetStartingTimeEP9lua_State @0x8a0978
    auto GetStatsPostfix(lua_State*); // _ZN11SimLuaProxy15GetStatsPostfixEP9lua_State @0x8a418c
    auto GetViewportSize(lua_State*); // _ZN11SimLuaProxy15GetViewportSizeEP9lua_State @0x8a8ba0
    auto HasValidLogFile(lua_State*); // _ZN11SimLuaProxy15HasValidLogFileEP9lua_State @0x8a8394
    auto LoadKlumpString(lua_State*); // _ZN11SimLuaProxy15LoadKlumpStringEP9lua_State @0x8ae5e0
    auto ProfilerLoadPop(lua_State*); // _ZN11SimLuaProxy15ProfilerLoadPopEP9lua_State @0x8a06e8
    auto RemapSoundEvent(lua_State*); // _ZN11SimLuaProxy15RemapSoundEventEP9lua_State @0x8a88b8
    auto RequestPlayerID(lua_State*); // _ZN11SimLuaProxy15RequestPlayerIDEP9lua_State @0x8a3c24
    auto SendLoginReport(lua_State*); // _ZN11SimLuaProxy15SendLoginReportEP9lua_State @0x8afefc
    auto SetReverbPreset(lua_State*); // _ZN11SimLuaProxy15SetReverbPresetEP9lua_State @0x8a8a70
    auto TogglePerfGraph(lua_State*); // _ZN11SimLuaProxy15TogglePerfGraphEP9lua_State @0x8ad030
    auto AddFileBugReport(lua_State*); // _ZN11SimLuaProxy16AddFileBugReportEP9lua_State @0x8a3de4
    auto AppendSaveString(lua_State*); // _ZN11SimLuaProxy16AppendSaveStringEP9lua_State @0x8b03a4
    auto CaptureInputFrom(lua_State*); // _ZN11SimLuaProxy16CaptureInputFromEP9lua_State @0x8af104
    auto DeleteCloudSaves(lua_State*); // _ZN11SimLuaProxy16DeleteCloudSavesEP9lua_State @0x8b0a14
    auto GenerateBase64ID(lua_State*); // _ZN11SimLuaProxy16GenerateBase64IDEP9lua_State @0x8a4494
    auto GenerateNewWorld(lua_State*); // _ZN11SimLuaProxy16GenerateNewWorldEP9lua_State @0x8a95bc
    auto GetAmbientColour(lua_State*); // _ZN11SimLuaProxy16GetAmbientColourEP9lua_State @0x8a55c8
    auto GetAnalogControl(lua_State*); // _ZN11SimLuaProxy16GetAnalogControlEP9lua_State @0x8a18ac
    auto GetClipboardData(lua_State*); // _ZN11SimLuaProxy16GetClipboardDataEP9lua_State @0x8adbb8
    auto GetHostMetricsID(lua_State*); // _ZN11SimLuaProxy16GetHostMetricsIDEP9lua_State @0x8a4020
    auto GetIsSplitScreen(lua_State*); // _ZN11SimLuaProxy16GetIsSplitScreenEP9lua_State @0x8af1b8
    auto GetRightSafeArea(lua_State*); // _ZN11SimLuaProxy16GetRightSafeAreaEP9lua_State @0x8b0b8c
    auto GetSteamIDNumber(lua_State*); // _ZN11SimLuaProxy16GetSteamIDNumberEP9lua_State @0x8a4458
    auto HideSplashScreen(lua_State*); // _ZN11SimLuaProxy16HideSplashScreenEP9lua_State @0x8afcd8
    auto LoadPrefabsAsync(lua_State*); // _ZN11SimLuaProxy16LoadPrefabsAsyncEP9lua_State @0x8a10a0
    auto PrintTextureInfo(lua_State*); // _ZN11SimLuaProxy16PrintTextureInfoEP9lua_State @0x8acf64
    auto ProfilerLoadPush(lua_State*); // _ZN11SimLuaProxy16ProfilerLoadPushEP9lua_State @0x8a06d8
    auto ProjectScreenPos(lua_State*); // _ZN11SimLuaProxy16ProjectScreenPosEP9lua_State @0x8a938c
    auto RegisterFindTags(lua_State*); // _ZN11SimLuaProxy16RegisterFindTagsEP9lua_State @0x8a1cec
    auto SendProfileStats(lua_State*); // _ZN11SimLuaProxy16SendProfileStatsEP9lua_State @0x8a4238
    auto SetAmbientColour(lua_State*); // _ZN11SimLuaProxy16SetAmbientColourEP9lua_State @0x8a5514
    auto SetAutoSaveState(lua_State*); // _ZN11SimLuaProxy16SetAutoSaveStateEP9lua_State @0x8aff44
    auto SetHostMetricsID(lua_State*); // _ZN11SimLuaProxy16SetHostMetricsIDEP9lua_State @0x8a3eac
    auto SetLowPassFilter(lua_State*); // _ZN11SimLuaProxy16SetLowPassFilterEP9lua_State @0x8a8798
    auto StopGameInstance(lua_State*); // _ZN11SimLuaProxy16StopGameInstanceEP9lua_State @0x8af86c
    auto ToggleDebugPause(lua_State*); // _ZN11SimLuaProxy16ToggleDebugPauseEP9lua_State @0x8a1a80
    auto UnloadAllPrefabs(lua_State*); // _ZN11SimLuaProxy16UnloadAllPrefabsEP9lua_State @0x8a12bc
    auto UpdateDeviceCaps(lua_State*); // _ZN11SimLuaProxy16UpdateDeviceCapsEP9lua_State @0x8ad5b0
    auto WorldPointInPoly(lua_State*); // _ZN11SimLuaProxy16WorldPointInPolyEP9lua_State @0x8acb74
    auto AdjustFontAdvance(lua_State*); // _ZN11SimLuaProxy17AdjustFontAdvanceEP9lua_State @0x8a9cb4
    auto DebugStringScreen(lua_State*); // _ZN11SimLuaProxy17DebugStringScreenEP9lua_State @0x8a9134
    auto DownloadMOTDImage(lua_State*); // _ZN11SimLuaProxy17DownloadMOTDImageEP9lua_State @0x8a2c10
    auto GetBottomSafeArea(lua_State*); // _ZN11SimLuaProxy17GetBottomSafeAreaEP9lua_State @0x8b0bbc
    auto GetDigitalControl(lua_State*); // _ZN11SimLuaProxy17GetDigitalControlEP9lua_State @0x8a1914
    auto PurgeLuaFileCache(lua_State*); // _ZN11SimLuaProxy17PurgeLuaFileCacheEP9lua_State @0x8af9a8
    auto SendHardwareStats(lua_State*); // _ZN11SimLuaProxy17SendHardwareStatsEP9lua_State @0x8a4450
    auto SetDebugFocusGame(lua_State*); // _ZN11SimLuaProxy17SetDebugFocusGameEP9lua_State @0x8af150
    auto SetErosionTexture(lua_State*); // _ZN11SimLuaProxy17SetErosionTextureEP9lua_State @0x8aca50
    auto SetHighPassFilter(lua_State*); // _ZN11SimLuaProxy17SetHighPassFilterEP9lua_State @0x8a8828
    auto SetMemoryTracking(lua_State*); // _ZN11SimLuaProxy17SetMemoryTrackingEP9lua_State @0x8ad12c
    auto SetMetricsEnabled(lua_State*); // _ZN11SimLuaProxy17SetMetricsEnabledEP9lua_State @0x8ac9d8
    auto SetVoiceChatValid(lua_State*); // _ZN11SimLuaProxy17SetVoiceChatValidEP9lua_State @0x8ac898
    auto ShowAchievementUI(lua_State*); // _ZN11SimLuaProxy17ShowAchievementUIEP9lua_State @0x8a48f0
    auto StartGameInstance(lua_State*); // _ZN11SimLuaProxy17StartGameInstanceEP9lua_State @0x8af738
    auto StashPlayInstance(lua_State*); // _ZN11SimLuaProxy17StashPlayInstanceEP9lua_State @0x8adb7c
    auto ToggleDebugCamera(lua_State*); // _ZN11SimLuaProxy17ToggleDebugCameraEP9lua_State @0x8a1714
    auto UnregisterPrefabs(lua_State*); // _ZN11SimLuaProxy17UnregisterPrefabsEP9lua_State @0x8a1378
    auto UpdateWorkshopMod(lua_State*); // _ZN11SimLuaProxy17UpdateWorkshopModEP9lua_State @0x8ad114
    auto VerifyModVersions(lua_State*); // _ZN11SimLuaProxy17VerifyModVersionsEP9lua_State @0x8ad6ac
    auto ViewportHasPlayer(lua_State*); // _ZN11SimLuaProxy17ViewportHasPlayerEP9lua_State @0x8afc38
    auto DownloadMOTDImages(lua_State*); // _ZN11SimLuaProxy18DownloadMOTDImagesEP9lua_State @0x8a2fac
    auto FinalizeSaveString(lua_State*); // _ZN11SimLuaProxy18FinalizeSaveStringEP9lua_State @0x8b0414
    auto GetUserPresetFiles(lua_State*); // _ZN11SimLuaProxy18GetUserPresetFilesEP9lua_State @0x8ac1d8
    auto GetVoiceChatValues(lua_State*); // _ZN11SimLuaProxy18GetVoiceChatValuesEP9lua_State @0x8ac630
    auto GetWorkshopVersion(lua_State*); // _ZN11SimLuaProxy18GetWorkshopVersionEP9lua_State @0x8ad104
    auto HasPlayerSkeletons(lua_State*); // _ZN11SimLuaProxy18HasPlayerSkeletonsEP9lua_State @0x8ae1b8
    auto IsBugReportRunning(lua_State*); // _ZN11SimLuaProxy18IsBugReportRunningEP9lua_State @0x8a3e4c
    auto IsSteamChinaClient(lua_State*); // _ZN11SimLuaProxy18IsSteamChinaClientEP9lua_State @0x8a4754
    auto LoadedToMainScreen(lua_State*); // _ZN11SimLuaProxy18LoadedToMainScreenEP9lua_State @0x8afcec
    auto OnAssetPathResolve(lua_State*); // _ZN11SimLuaProxy18OnAssetPathResolveEP9lua_State @0x8ad254
    auto OnDeleteSaveResult(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN11SimLuaProxy18OnDeleteSaveResultEbPKcS1_jjPv @0x8a6bb4
    auto OnWorldGenComplete(char const*, unsigned int); // _ZN11SimLuaProxy18OnWorldGenCompleteEPKcj @0x8a9474
    auto SetupFontFallbacks(lua_State*); // _ZN11SimLuaProxy18SetupFontFallbacksEP9lua_State @0x8a9ba8
    auto ShouldInitDebugger(lua_State*); // _ZN11SimLuaProxy18ShouldInitDebuggerEP9lua_State @0x8ad30c
    auto StartWorkshopQuery(lua_State*); // _ZN11SimLuaProxy18StartWorkshopQueryEP9lua_State @0x8ad0e4
    auto ToggleDataProfiler(lua_State*); // _ZN11SimLuaProxy18ToggleDataProfilerEP9lua_State @0x8a9eb8
    auto ToggleDebugTexture(lua_State*); // _ZN11SimLuaProxy18ToggleDebugTextureEP9lua_State @0x8aa17c
    auto UpdateDebugTexture(lua_State*); // _ZN11SimLuaProxy18UpdateDebugTextureEP9lua_State @0x8aa174
    auto ValidateLineNumber(lua_State*); // _ZN11SimLuaProxy18ValidateLineNumberEP9lua_State @0x8ae1d8
    auto ZipAndEncodeString(lua_State*); // _ZN11SimLuaProxy18ZipAndEncodeStringEP9lua_State @0x8a7004
    auto ClearDynamicContent(lua_State*); // _ZN11SimLuaProxy19ClearDynamicContentEP9lua_State @0x8afd94
    auto DeferredMusicUpdate(lua_State*); // _ZN11SimLuaProxy19DeferredMusicUpdateEP9lua_State @0x8afac8
    auto DidBugReportSucceed(lua_State*); // _ZN11SimLuaProxy19DidBugReportSucceedEP9lua_State @0x8a3e7c
    auto GetLastAccountError(lua_State*); // _ZN11SimLuaProxy19GetLastAccountErrorEP9lua_State @0x8a49c0
    auto GetMouseButtonState(lua_State*); // _ZN11SimLuaProxy19GetMouseButtonStateEP9lua_State @0x8a181c
    auto GetNumberOfEntities(lua_State*); // _ZN11SimLuaProxy19GetNumberOfEntitiesEP9lua_State @0x8a069c
    auto GetPersistentString(lua_State*); // _ZN11SimLuaProxy19GetPersistentStringEP9lua_State @0x8a7880
    auto ModVersionOutOfDate(bool, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN11SimLuaProxy19ModVersionOutOfDateEbRKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x8ad9ac
    auto OpenDocumentsFolder(lua_State*); // _ZN11SimLuaProxy19OpenDocumentsFolderEP9lua_State @0x8ae1e0
    auto SetFastAnimsEnabled(lua_State*); // _ZN11SimLuaProxy19SetFastAnimsEnabledEP9lua_State @0x8b0604
    auto SetOverlayAsOverlay(lua_State*); // _ZN11SimLuaProxy19SetOverlayAsOverlayEP9lua_State @0x8af92c
    auto SetPersistentString(lua_State*); // _ZN11SimLuaProxy19SetPersistentStringEP9lua_State @0x8a7ebc
    auto ToggleFrameProfiler(lua_State*); // _ZN11SimLuaProxy19ToggleFrameProfilerEP9lua_State @0x8a9eb0
    auto UpdateRenderExtents(lua_State*); // _ZN11SimLuaProxy19UpdateRenderExtentsEP9lua_State @0x8b0430
    auto UserChooseDirectory(lua_State*); // _ZN11SimLuaProxy19UserChooseDirectoryEP9lua_State @0x8aca40
    auto AbortFileExistsAsync(lua_State*); // _ZN11SimLuaProxy20AbortFileExistsAsyncEP9lua_State @0x8ad2fc
    auto ApplyLocalWordFilter(lua_State*); // _ZN11SimLuaProxy20ApplyLocalWordFilterEP9lua_State @0x8adea0
    auto DebugPushJsonMessage(lua_State*); // _ZN11SimLuaProxy20DebugPushJsonMessageEP9lua_State @0x8a83d0
    auto DecodeAndUnzipString(lua_State*); // _ZN11SimLuaProxy20DecodeAndUnzipStringEP9lua_State @0x8a70b8
    auto EnableDynamicContent(lua_State*); // _ZN11SimLuaProxy20EnableDynamicContentEP9lua_State @0x8afd4c
    auto GenerateBase64Number(lua_State*); // _ZN11SimLuaProxy20GenerateBase64NumberEP9lua_State @0x8a4548
    auto GetModDirectoryNames(lua_State*); // _ZN11SimLuaProxy20GetModDirectoryNamesEP9lua_State @0x8aa630
    auto HandleAllSnowSymbols(lua_State*); // _ZN11SimLuaProxy20HandleAllSnowSymbolsEP9lua_State @0x8a5428
    auto OnLoadStringComplete(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN11SimLuaProxy20OnLoadStringCompleteEbPKcS1_jjPv @0x8a71e8
    auto OnSaveStringComplete(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN11SimLuaProxy20OnSaveStringCompleteEbPKcS1_jjPv @0x8a716c
    auto PauseFileExistsAsync(lua_State*); // _ZN11SimLuaProxy20PauseFileExistsAsyncEP9lua_State @0x8ad304
    auto QueryTopModsComplete(bool, char const*); // _ZN11SimLuaProxy20QueryTopModsCompleteEbPKc @0x8adc1c
    auto QueueDownloadTempMod(lua_State*); // _ZN11SimLuaProxy20QueueDownloadTempModEP9lua_State @0x8ad698
    auto SendScePlusHeartbeat(lua_State*); // _ZN11SimLuaProxy20SendScePlusHeartbeatEP9lua_State @0x8a4a28
    auto SetDebugCameraTarget(lua_State*); // _ZN11SimLuaProxy20SetDebugCameraTargetEP9lua_State @0x8a8f98
    auto SetGameLoadingStatus(lua_State*); // _ZN11SimLuaProxy20SetGameLoadingStatusEP9lua_State @0x8af3ac
    auto ShouldPlayIntroMovie(lua_State*); // _ZN11SimLuaProxy20ShouldPlayIntroMovieEP9lua_State @0x8ad3bc
    auto ShouldWarnModsLoaded(lua_State*); // _ZN11SimLuaProxy20ShouldWarnModsLoadedEP9lua_State @0x8acf28
    auto StartFileExistsAsync(lua_State*); // _ZN11SimLuaProxy20StartFileExistsAsyncEP9lua_State @0x8ad2f4
    auto UnregisterAllPrefabs(lua_State*); // _ZN11SimLuaProxy20UnregisterAllPrefabsEP9lua_State @0x8a1414
    auto CancelAsyncPrefabLoad(lua_State*); // _ZN11SimLuaProxy21CancelAsyncPrefabLoadEP9lua_State @0x8a1188
    auto ClearBugReportBuffers(lua_State*); // _ZN11SimLuaProxy21ClearBugReportBuffersEP9lua_State @0x8a3e34
    auto DisableDynamicContent(lua_State*); // _ZN11SimLuaProxy21DisableDynamicContentEP9lua_State @0x8afd7c
    auto ErasePersistentString(lua_State*); // _ZN11SimLuaProxy21ErasePersistentStringEP9lua_State @0x8a73ac
    auto GetDebugRenderEnabled(lua_State*); // _ZN11SimLuaProxy21GetDebugRenderEnabledEP9lua_State @0x8a0798
    auto GetIsPlayerRegistered(lua_State*); // _ZN11SimLuaProxy21GetIsPlayerRegisteredEP9lua_State @0x8af288
    auto HaveMultipleViewports(lua_State*); // _ZN11SimLuaProxy21HaveMultipleViewportsEP9lua_State @0x8af33c
    auto ProcessQueuedCommands(lua_State*); // _ZN11SimLuaProxy21ProcessQueuedCommandsEP9lua_State @0x8aee6c
    auto SendCommandToInstance(lua_State*); // _ZN11SimLuaProxy21SendCommandToInstanceEP9lua_State @0x8aebb4
    auto SetDebugRenderEnabled(lua_State*); // _ZN11SimLuaProxy21SetDebugRenderEnabledEP9lua_State @0x8a07c4
    auto SetInstanceParameters(lua_State*); // _ZN11SimLuaProxy21SetInstanceParametersEP9lua_State @0x8a1ae0
    auto StartDownloadTempMods(lua_State*); // _ZN11SimLuaProxy21StartDownloadTempModsEP9lua_State @0x8ad6a0
    auto VerifyFileExistsAsync(lua_State*); // _ZN11SimLuaProxy21VerifyFileExistsAsyncEP9lua_State @0x8ad2e4
    auto ClearFileSystemAliases(lua_State*); // _ZN11SimLuaProxy22ClearFileSystemAliasesEP9lua_State @0x8ad2cc
    auto FindFirstEntityWithTag(lua_State*); // _ZN11SimLuaProxy22FindFirstEntityWithTagEP9lua_State @0x8a5298
    auto GetEntityAtScreenPoint(lua_State*); // _ZN11SimLuaProxy22GetEntityAtScreenPointEP9lua_State @0x8a8e50
    auto GetGroundViewDirection(lua_State*); // _ZN11SimLuaProxy22GetGroundViewDirectionEP9lua_State @0x8a0728
    auto GetIsPlayer2Registered(lua_State*); // _ZN11SimLuaProxy22GetIsPlayer2RegisteredEP9lua_State @0x8af31c
    auto GetStashedPlayInstance(lua_State*); // _ZN11SimLuaProxy22GetStashedPlayInstanceEP9lua_State @0x8adb4c
    auto GetSteamBetaBranchName(lua_State*); // _ZN11SimLuaProxy22GetSteamBetaBranchNameEP9lua_State @0x8a4710
    auto HasEnoughFreeDiskSpace(lua_State*); // _ZN11SimLuaProxy22HasEnoughFreeDiskSpaceEP9lua_State @0x8a82f0
    auto initialize_simluaproxy(std::__ndk1::vector<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::allocator<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > > >*, std::__ndk1::vector<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::allocator<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > > >*); // _ZN11SimLuaProxy22initialize_simluaproxyEPNSt6__ndk16vectorINS0_12basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEENS5_IS7_EEEESA_ @0x89f980
    auto PrintLoadedTextureInfo(lua_State*); // _ZN11SimLuaProxy22PrintLoadedTextureInfoEP9lua_State @0x8acfc0
    auto SetDebugCameraRotation(lua_State*); // _ZN11SimLuaProxy22SetDebugCameraRotationEP9lua_State @0x8a8f58
    auto SetVisualAmbientColour(lua_State*); // _ZN11SimLuaProxy22SetVisualAmbientColourEP9lua_State @0x8a5628
    auto CopyLegacySessionToSlot(lua_State*); // _ZN11SimLuaProxy23CopyLegacySessionToSlotEP9lua_State @0x8abe28
    auto FindEntities_Registered(lua_State*); // _ZN11SimLuaProxy23FindEntities_RegisteredEP9lua_State @0x8a1ea4
    auto GetApplicationWallClock(lua_State*); // _ZN11SimLuaProxy23GetApplicationWallClockEP9lua_State @0x8aeb84
    auto GetFileModificationTime(lua_State*); // _ZN11SimLuaProxy23GetFileModificationTimeEP9lua_State @0x8ad168
    auto GetSplitScreenSessionId(lua_State*); // _ZN11SimLuaProxy23GetSplitScreenSessionIdEP9lua_State @0x8af670
    auto GetUserHasLicenseForApp(lua_State*); // _ZN11SimLuaProxy23GetUserHasLicenseForAppEP9lua_State @0x8a46b0
    auto GetViewportSizeAndSplit(lua_State*); // _ZN11SimLuaProxy23GetViewportSizeAndSplitEP9lua_State @0x8a8c00
    auto SetSplitScreenSessionId(lua_State*); // _ZN11SimLuaProxy23SetSplitScreenSessionIdEP9lua_State @0x8af560
    auto AddBatchVerifyFileExists(lua_State*); // _ZN11SimLuaProxy24AddBatchVerifyFileExistsEP9lua_State @0x8ad2ec
    auto GetClientModsDownloading(lua_State*); // _ZN11SimLuaProxy24GetClientModsDownloadingEP9lua_State @0x8ad11c
    auto GetDataCollectionSetting(lua_State*); // _ZN11SimLuaProxy24GetDataCollectionSettingEP9lua_State @0x8aa508
    auto GetEntitiesAtScreenPoint(lua_State*); // _ZN11SimLuaProxy24GetEntitiesAtScreenPointEP9lua_State @0x8a8c78
    auto GetIsAnyPlayerInGameplay(lua_State*); // _ZN11SimLuaProxy24GetIsAnyPlayerInGameplayEP9lua_State @0x8affb8
    auto GetServerModsDownloading(lua_State*); // _ZN11SimLuaProxy24GetServerModsDownloadingEP9lua_State @0x8ad124
    auto IsDataCollectionDisabled(lua_State*); // _ZN11SimLuaProxy24IsDataCollectionDisabledEP9lua_State @0x8aa5a0
    auto IsDynamicContentDisabled(lua_State*); // _ZN11SimLuaProxy24IsDynamicContentDisabledEP9lua_State @0x8afd1c
    auto SetActiveAreaCenterpoint(lua_State*); // _ZN11SimLuaProxy24SetActiveAreaCenterpointEP9lua_State @0x8acb08
    auto SetDataCollectionSetting(lua_State*); // _ZN11SimLuaProxy24SetDataCollectionSettingEP9lua_State @0x8aa544
    auto SetGameInstanceAsOverlay(lua_State*); // _ZN11SimLuaProxy24SetGameInstanceAsOverlayEP9lua_State @0x8af95c
    auto GetApplicationSoundVolume(lua_State*); // _ZN11SimLuaProxy25GetApplicationSoundVolumeEP9lua_State @0x8a86cc
    auto GetDetailedRevisionString(lua_State*); // _ZN11SimLuaProxy25GetDetailedRevisionStringEP9lua_State @0x8b022c
    auto HideAnimOnEntitiesWithTag(lua_State*); // _ZN11SimLuaProxy25HideAnimOnEntitiesWithTagEP9lua_State @0x8a5468
    auto RemoveLastCommaSaveString(lua_State*); // _ZN11SimLuaProxy25RemoveLastCommaSaveStringEP9lua_State @0x8b03dc
    auto SetApplicationSoundVolume(lua_State*); // _ZN11SimLuaProxy25SetApplicationSoundVolumeEP9lua_State @0x8a8570
    auto ShowAnimOnEntitiesWithTag(lua_State*); // _ZN11SimLuaProxy25ShowAnimOnEntitiesWithTagEP9lua_State @0x8a537c
    auto AddTextureToStreamingGroup(lua_State*); // _ZN11SimLuaProxy26AddTextureToStreamingGroupEP9lua_State @0x8b047c
    auto EnsureShardIndexPathExists(lua_State*); // _ZN11SimLuaProxy26EnsureShardIndexPathExistsEP9lua_State @0x8abb74
    auto GetAsyncPrefabLoadProgress(lua_State*); // _ZN11SimLuaProxy26GetAsyncPrefabLoadProgressEP9lua_State @0x8a11d0
    auto GetDynamicContentChecksums(lua_State*); // _ZN11SimLuaProxy26GetDynamicContentChecksumsEP9lua_State @0x8afd9c
    auto GetRequestedCategoryVolume(lua_State*); // _ZN11SimLuaProxy26GetRequestedCategoryVolumeEP9lua_State @0x8afb48
    auto OnDownloadTempModsComplete(bool, char const*, bool); // _ZN11SimLuaProxy26OnDownloadTempModsCompleteEbPKcb @0x8ad6a8
    auto SetDefaultServerNameSuffix(lua_State*); // _ZN11SimLuaProxy26SetDefaultServerNameSuffixEP9lua_State @0x8af9c0
    auto SetMemInfoTrackingInterval(lua_State*); // _ZN11SimLuaProxy26SetMemInfoTrackingIntervalEP9lua_State @0x8adbf8
    auto SetRenderPassDefaultEffect(lua_State*); // _ZN11SimLuaProxy26SetRenderPassDefaultEffectEP9lua_State @0x8aa044
    auto SetViewportSplitPercentage(lua_State*); // _ZN11SimLuaProxy26SetViewportSplitPercentageEP9lua_State @0x8adaf0
    auto CheckPersistentStringExists(lua_State*); // _ZN11SimLuaProxy27CheckPersistentStringExistsEP9lua_State @0x8a773c
    auto WasAsyncPrefabLoadCancelled(lua_State*); // _ZN11SimLuaProxy27WasAsyncPrefabLoadCancelledEP9lua_State @0x8a11a8
    auto GetDebugPhysicsRenderEnabled(lua_State*); // _ZN11SimLuaProxy28GetDebugPhysicsRenderEnabledEP9lua_State @0x8a0824
    auto GetWorkshopVersionCompatible(lua_State*); // _ZN11SimLuaProxy28GetWorkshopVersionCompatibleEP9lua_State @0x8ad10c
    auto QueryWorkshopModNameComplete(bool, unsigned long, char const*); // _ZN11SimLuaProxy28QueryWorkshopModNameCompleteEbmPKc @0x8adca4
    auto SetDebugPhysicsRenderEnabled(lua_State*); // _ZN11SimLuaProxy28SetDebugPhysicsRenderEnabledEP9lua_State @0x8a084c
    auto CanReadConfigurationDirectory(lua_State*); // _ZN11SimLuaProxy29CanReadConfigurationDirectoryEP9lua_State @0x8a82c0
    auto CheckPersistentStorageIsReady(lua_State*); // _ZN11SimLuaProxy29CheckPersistentStorageIsReadyEP9lua_State @0x8a770c
    auto CanWriteConfigurationDirectory(lua_State*); // _ZN11SimLuaProxy30CanWriteConfigurationDirectoryEP9lua_State @0x8a8290
    auto OpenBrowserForKleiAccountLogin(lua_State*); // _ZN11SimLuaProxy30OpenBrowserForKleiAccountLoginEP9lua_State @0x8b08cc
    auto OpenBrowserForKleiAccountMerge(lua_State*); // _ZN11SimLuaProxy30OpenBrowserForKleiAccountMergeEP9lua_State @0x8b0a0c
    auto GetPersistentStringInClusterSlot(lua_State*); // _ZN11SimLuaProxy32GetPersistentStringInClusterSlotEP9lua_State @0x8a7d78
    auto SetPersistentStringInClusterSlot(lua_State*); // _ZN11SimLuaProxy32SetPersistentStringInClusterSlotEP9lua_State @0x8a79c4
    auto WriteDynamicContentStagingMarker(lua_State*); // _ZN11SimLuaProxy32WriteDynamicContentStagingMarkerEP9lua_State @0x8afedc
    auto OnCheckPersistentStringExistsResult(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN11SimLuaProxy35OnCheckPersistentStringExistsResultEbPKcS1_jjPv @0x8a6c30
    auto IsAsyncLoadAllBackendAssetsInProgress(lua_State*); // _ZN11SimLuaProxy37IsAsyncLoadAllBackendAssetsInProgressEP9lua_State @0x8a1070
    auto Hook(lua_State*); // _ZN11SimLuaProxy4HookEP9lua_State @0x8a06f0
    auto Quit(lua_State*); // _ZN11SimLuaProxy4QuitEP9lua_State @0x8a9ec0
    auto Step(lua_State*); // _ZN11SimLuaProxy4StepEP9lua_State @0x8a265c
    auto Crash(lua_State*); // _ZN11SimLuaProxy5CrashEP9lua_State @0x8adb20
    auto Reset(lua_State*); // _ZN11SimLuaProxy5ResetEP9lua_State @0x8a1c10
    auto Sleep(lua_State*); // _ZN11SimLuaProxy5SleepEP9lua_State @0x8a1044
    auto GetFPS(lua_State*); // _ZN11SimLuaProxy6GetFPSEP9lua_State @0x8ad06c
    auto Random(lua_State*); // _ZN11SimLuaProxy6RandomEP9lua_State @0x8b000c
    auto SignIn(lua_State*); // _ZN11SimLuaProxy6SignInEP9lua_State @0x8a4834
    auto GetStep(lua_State*); // _ZN11SimLuaProxy7GetStepEP9lua_State @0x8a16a0
    auto GetTick(lua_State*); // _ZN11SimLuaProxy7GetTickEP9lua_State @0x8a1650
    auto OpenFAQ(lua_State*); // _ZN11SimLuaProxy7OpenFAQEP9lua_State @0x8a4ae0
    auto OpenURL(lua_State*); // _ZN11SimLuaProxy7OpenURLEP9lua_State @0x8a4a30
    auto OpenURL(char const*); // _ZN11SimLuaProxy7OpenURLEPKc @0x8a4a94
    auto Profile(lua_State*); // _ZN11SimLuaProxy7ProfileEP9lua_State @0x8a9e74
    auto TimeMsg(lua_State*); // _ZN11SimLuaProxy7TimeMsgEP9lua_State @0x8a147c
    auto ClearDSP(lua_State*); // _ZN11SimLuaProxy8ClearDSPEP9lua_State @0x8a89fc
    auto CopySlot(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, bool); // _ZN11SimLuaProxy8CopySlotENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES6_b @0x8aad2c
    auto GoLaunch(lua_State*); // _ZN11SimLuaProxy8GoLaunchEP9lua_State @0x8a08bc
    auto LoadFont(lua_State*); // _ZN11SimLuaProxy8LoadFontEP9lua_State @0x8a99bc
    auto LuaPrint(lua_State*); // _ZN11SimLuaProxy8LuaPrintEP9lua_State @0x8a1434
    auto MemAvail(lua_State*); // _ZN11SimLuaProxy8MemAvailEP9lua_State @0x8afca8
    auto Register(lua_State*, cSimulation*); // _ZN11SimLuaProxy8RegisterEP9lua_StateP11cSimulation @0x8a4e9c
    auto ForceSave(lua_State*); // _ZN11SimLuaProxy9ForceSaveEP9lua_State @0x8a8280
    auto GetGameID(lua_State*); // _ZN11SimLuaProxy9GetGameIDEP9lua_State @0x8a46d0
    auto IsBooting(lua_State*); // _ZN11SimLuaProxy9IsBootingEP9lua_State @0x8afcb0
    auto IsKeyDown(lua_State*); // _ZN11SimLuaProxy9IsKeyDownEP9lua_State @0x8a1a04
    auto IsLogging(lua_State*); // _ZN11SimLuaProxy9IsLoggingEP9lua_State @0x8a47a4
    auto IsPlaying(lua_State*); // _ZN11SimLuaProxy9IsPlayingEP9lua_State @0x8a2628
    auto SetUIRoot(lua_State*); // _ZN11SimLuaProxy9SetUIRootEP9lua_State @0x8a09ec
    auto StartFMOD(lua_State*); // _ZN11SimLuaProxy9StartFMODEP9lua_State @0x8a7650
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct cEntityManager {
    uint32_t nLocalGuidCounter; // 0x08; CreateEntity 0x85ed0c ldr w2 / 0x85ed14 str w8 (+1)
    uint32_t nLocalGuidCounter2; // 0x0c; CreateEntity 0x85ece0/0x85ece8 read-write of the other local GUID counter (was pad_0x0c)
    cSimulation* pSimulation; // 0x10; ctor 0x85dfa8 stores cSimulation* param; CreateEntity 0x85ecd8 passes it to cEntity::Setup (was pServerGuidCounter)
    uint8_t pSimulation_vec[24]; // 0x18; begin/end/cap 0x18/0x20/0x28; dtor 0x85e718/0x85e720 reads begin, resets end (next vector +0x30)
    uint8_t vecWallUpdateTypes[24]; // 0x30; PushWallUpdateType 0x861dc0/0x861dc4 writes +0x30/+0x38/+0x40; 2.3.1 added
    uint8_t vecUpdateTypes3[24]; // 0x48; PushUpdateType 0x861824/0x861828 writes +0x48/+0x50/+0x58
    uint8_t vecStaticUpdateTypes[24]; // 0x60; PushStaticUpdateType 0x861a00/0x861a04 writes +0x60/+0x68/+0x70; 2.3.1 added
    uint8_t vecUpdateTypes6[24]; // 0x78; PushPostUpdateType 0x861bdc/0x861be0 writes +0x78/+0x80/+0x88
    uint8_t vecDebugUpdateTypes[24]; // 0x90; PushDebugUpdateType 0x8622cc/0x8622d0 writes +0x90/+0x98/+0xa0; 2.3.1 added
    uint8_t vecUpdateTypes9[24]; // 0xa8; Recycle 0x85e83c reads +0xa8/+0xb0, cap +0xb8
    uint8_t vecAtC0[24]; // 0xc0; dtor 0x85e6a8/0x85e6b0 reads begin, resets end, next begin +0xd8; 2.3.1 added
    uint8_t vecUpdateTypes12[24]; // 0xd8; CreateEntity 0x85ecf4 reads end/cap +0xe0/+0xe8, begin +0xd8 @0x85ed2c
    uint8_t UNKNOWN_0xf0[8]; // 0xf0; 2.3.1: unverified - low 4B anchored by 0x85e130 str wzr
    uint8_t vecAtF8[24]; // 0xf8; dtor 0x85e688/0x85e690 reads begin, resets end, next begin +0x110; 2.3.1 added
    uint8_t vecAt110[24]; // 0x110; Recycle 0x85e8e0 reads begin/end; dtor 0x85e678/0x85e680 clears; vptr next +0x128; 2.3.1 added
    void* pPoolVtable; // 0x128; dtor 0x85e648 str x9,[x19,#0x128] (Pool vtable)
    uint8_t pEntityPool[48]; // 0x130; dtor 0x85e664 add x0,x19,#0x130 + bl 0xf8b690 (CriticalSection)
    uint8_t poolListNodes[16]; // 0x160; dtor 0x85e63c ldp x20,x8,[x19,#0x160]
    uint8_t poolListNodes2[16]; // 0x170; 2.3.1: unverified - ctor 0x85e034 writes zero @0x170 and Pool vptr @0x178
    uint8_t poolChunkList[16]; // 0x180; ctor 0x85e09c writes pair; +0x180 chunk chain head, +0x188 free-element head (CreateEntity 0x85eca0/0x85ecc0); was poolFreeList
    uint8_t qwPoolCounters[8]; // 0x190; CreateEntity 0x85ec74 ldr w9,[x0,#0x190]
    uint32_t dwPoolAllocCount; // 0x198; CreateEntity 0x85ec7c ldr w10,[x0,#0x198]
    uint32_t dwRecycleCount; // 0x19c; Recycle 0x85e868 reads, 0x85e888 +1 writes back (was dwPoolPeak)
    uint32_t dwCreateCountAt1A0; // 0x1a0; CreateEntity 0x85eca8 reads, 0x85ecb8 +1, 0x85ecc4 writes back; 2.3.1 added
    uint32_t dwField_0x1a4; // 0x1a4; CreateEntity 0x85eccc str w8 (max update)
    void* pSpatialHash; // 0x1a8; 2.3.1: unverified - no direct write
    cSpatialHash_cEntity* pTransformFactory; // 0x1b0; dtor 0x85e438 ldr x20,[x0,#0x1b0]; retypeK-B
    cSpatialHash_cLightEmitterComponent* pFollowerFactory; // 0x1b8; dtor 0x85e4ac ldr x20,[x19,#0x1b8]; retypeM-A
    uint32_t dwUiRootGuid; // 0x1c0; SetUIRoot 0x8669fc reads entity+8 GUID, 0x866a00 writes +0x1c0 (was 0x1a0)
    uint8_t bIsBeingDestroyed; // 0x1c4; ctor 0x85e0d0 / dtor 0x85e43c are byte stores (strb)
    uint8_t UNKNOWN_0x1c5[3]; // 0x1c5; tail of the former 4B flag // 2.3.1: unverified
    uint64_t qwField_0x1c8; // 0x1c8; ctor 0x85e0d8 str x8
    uint32_t dwField_0x1d0; // 0x1d0; ctor 0x85e0e0 str w9
    uint8_t pad_0x1d4[4]; // 0x1d4; 2.3.1: unverified - no direct write
    NdkTreeHead treeEntityPositions; // 0x1d8; dtor 0x85e5c4 add x0,x19,#0x1d8, 0x85e5c8 ldr x1,[x19,#0x1e0], bl 0xf97560 (__tree)
    uint8_t vecDestroyedPositions[24]; // 0x1f0; begin/end/cap 0x1f0/0x1f8/0x200; dtor 0x85e5b4/0x85e5bc; ctor 0x85e0e4 (resized 0x10->0x18)
    uint16_t wFlags; // 0x208; ctor 0x85e0f0 strh w8
    uint8_t pad_0x20a[6]; // 0x20a; 2.3.1: unverified - no direct write
    // --- virtuals (vtable slot order; Phase H; 2 slots) ---
    virtual ~cEntityManager(); // D1 0x85e418 / D0 0x85eb80; vtable 0xfc7738
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto PostUpdate(); // _ZN14cEntityManager10PostUpdateEv @0x86a9e0
    auto WallUpdate(float); // _ZN14cEntityManager10WallUpdateEf @0x86a564
    auto DeselectAll(); // _ZN14cEntityManager11DeselectAllEv @0x8687d8
    auto UpdateDebug(float); // _ZN14cEntityManager11UpdateDebugEf @0x86d850
    auto CreateEntity(bool); // _ZN14cEntityManager12CreateEntityEb @0x868468
    auto Query_Static(KleiMath::Vector3<float> const&, float, unsigned short, std::__ndk1::vector<cEntity const*, std::__ndk1::allocator<cEntity const*> >&); // _ZN14cEntityManager12Query_StaticERKN8KleiMath7Vector3IfEEftRNSt6__ndk16vectorIPK7cEntityNS5_9allocatorIS9_EEEE @0x86e2ac
    auto QueryPhysics(KleiMath::Vector3<float> const&, float, float, std::__ndk1::vector<cPhysicsComponent*, std::__ndk1::allocator<cPhysicsComponent*> >&); // _ZN14cEntityManager12QueryPhysicsERKN8KleiMath7Vector3IfEEffRNSt6__ndk16vectorIP17cPhysicsComponentNS5_9allocatorIS8_EEEE @0x86f474
    auto StaticUpdate(float); // _ZN14cEntityManager12StaticUpdateEf @0x86bc60
    auto CheckSleepers(); // _ZN14cEntityManager13CheckSleepersEv @0x86a6c0
    auto DestroyEntity(cEntity*); // _ZN14cEntityManager13DestroyEntityEP7cEntity @0x86867c
    auto OnEntityMoved(cEntity*, KleiMath::Vector3<float> const&, KleiMath::Vector3<float> const&); // _ZN14cEntityManager13OnEntityMovedEP7cEntityRKN8KleiMath7Vector3IfEES6_ @0x86ff28
    auto Query_Dynamic(KleiMath::Vector3<float> const&, float, TagSet const*, TagSet const*, TagSet const*, std::__ndk1::vector<cEntity const*, std::__ndk1::allocator<cEntity const*> >&); // _ZN14cEntityManager13Query_DynamicERKN8KleiMath7Vector3IfEEfPK6TagSetS7_S7_RNSt6__ndk16vectorIPK7cEntityNS8_9allocatorISC_EEEE @0x86dd4c
    auto DoAddComponent(cEntity*, cEntityComponent*); // _ZN14cEntityManager14DoAddComponentEP7cEntityP16cEntityComponent @0x86d5e0
    auto PushUpdateType(unsigned int, bool); // _ZN14cEntityManager14PushUpdateTypeEjb @0x86ae20
    auto GetLightAtPoint(KleiMath::Vector3<float> const&, float&, float const&); // _ZN14cEntityManager15GetLightAtPointERKN8KleiMath7Vector3IfEERfRKf @0x86ebbc
    auto AddAwakeComponent(cEntityComponent*); // _ZN14cEntityManager17AddAwakeComponentEP16cEntityComponent @0x869e78
    auto CleanupQueryCache(unsigned char); // _ZN14cEntityManager17CleanupQueryCacheEh @0x86a48c
    auto GetNetworkManager(); // _ZN14cEntityManager17GetNetworkManagerEv @0x8692c4
    auto SetEntitySleeping(cEntity*, bool); // _ZN14cEntityManager17SetEntitySleepingEP7cEntityb @0x870110
    auto GetEntityComponent(cEntity*, unsigned int); // _ZN14cEntityManager18GetEntityComponentEP7cEntityj @0x86d7a0
    auto GetLightDirAtPoint(KleiMath::Vector3<float> const&, KleiMath::Vector3<float>&); // _ZN14cEntityManager18GetLightDirAtPointERKN8KleiMath7Vector3IfEERS2_ @0x86efe0
    auto PushPostUpdateType(unsigned int, bool); // _ZN14cEntityManager18PushPostUpdateTypeEjb @0x86b1d8
    auto PushWallUpdateType(unsigned int, bool, void (*)(float, cEntityManager*)); // _ZN14cEntityManager18PushWallUpdateTypeEjbPFvfPS_E @0x86b3b4
    auto PushDebugUpdateType(unsigned int, bool); // _ZN14cEntityManager19PushDebugUpdateTypeEjb @0x86b8c8
    auto HandleAllSnowSymbols(bool); // _ZN14cEntityManager20HandleAllSnowSymbolsEb @0x870424
    auto PostUpdateComponents(std::__ndk1::vector<cEntity*, std::__ndk1::allocator<cEntity*> > const*); // _ZN14cEntityManager20PostUpdateComponentsEPKNSt6__ndk16vectorIP7cEntityNS0_9allocatorIS3_EEEE @0x86aba8
    auto PushStaticUpdateType(unsigned int, bool); // _ZN14cEntityManager20PushStaticUpdateTypeEjb @0x86affc
    auto RegisterQuery_Static(TagSet const*, TagSet const*, TagSet const*); // _ZN14cEntityManager20RegisterQuery_StaticEPK6TagSetS2_S2_ @0x86e618
    auto RemoveAwakeComponent(cEntityComponent*); // _ZN14cEntityManager20RemoveAwakeComponentEP16cEntityComponent @0x86a244
    auto UpdateMaxLightRadius(); // _ZN14cEntityManager20UpdateMaxLightRadiusEv @0x86f784
    auto OnEntityMovedInternal(cEntity*, KleiMath::Vector3<float> const&); // _ZN14cEntityManager21OnEntityMovedInternalEP7cEntityRKN8KleiMath7Vector3IfEE @0x86f944
    auto PostPhysicsWallUpdate(float); // _ZN14cEntityManager21PostPhysicsWallUpdateEf @0x86a9a0
    auto PostSimStepIncremented(); // _ZN14cEntityManager22PostSimStepIncrementedEv @0x86ad60
    auto OnEntityPlatformChanged(cEntity*); // _ZN14cEntityManager23OnEntityPlatformChangedEP7cEntity @0x870064
    auto HideAnimOnEntitiesWithTag(cHashedString, cHashedString); // _ZN14cEntityManager25HideAnimOnEntitiesWithTagE13cHashedStringS0_ @0x8708c0
    auto ShowAnimOnEntitiesWithTag(cHashedString, cHashedString); // _ZN14cEntityManager25ShowAnimOnEntitiesWithTagE13cHashedStringS0_ @0x8707b4
    auto UpdateEntityManagementLists(std::__ndk1::vector<cEntity*, std::__ndk1::allocator<cEntity*> >&); // _ZN14cEntityManager27UpdateEntityManagementListsERNSt6__ndk16vectorIP7cEntityNS0_9allocatorIS3_EEEE @0x8688f4
    auto OnEntityWorldPositionChanged(cEntity*); // _ZN14cEntityManager28OnEntityWorldPositionChangedEP7cEntity @0x86bf58
    auto OnEntityRemovedFromServerNonSleepable(cEntity*); // _ZN14cEntityManager37OnEntityRemovedFromServerNonSleepableEP7cEntity @0x86f8a0
    auto OnEntityRemovedFromServerNonSleepableInternal(cEntity*, sNetworkSleepCheckPred&); // _ZN14cEntityManager45OnEntityRemovedFromServerNonSleepableInternalEP7cEntityR22sNetworkSleepCheckPred @0x86f840
    auto Query(KleiMath::Vector3<float> const&, float, TagSet const*, TagSet const*, TagSet const*, std::__ndk1::vector<cEntity const*, std::__ndk1::allocator<cEntity const*> >&); // _ZN14cEntityManager5QueryERKN8KleiMath7Vector3IfEEfPK6TagSetS7_S7_RNSt6__ndk16vectorIPK7cEntityNS8_9allocatorISC_EEEE @0x86d854
    auto Reset(); // _ZN14cEntityManager5ResetEv @0x868400
    auto Update(float); // _ZN14cEntityManager6UpdateEf @0x86baa4
    auto Recycle(); // _ZN14cEntityManager7RecycleEv @0x86802c
    auto SetUIRoot(cEntity*); // _ZN14cEntityManager9SetUIRootEP7cEntity @0x870104
};

struct cEntity { // polymorphic (vtable _ZTV7cEntity @0xecd270); explicit pVtable dropped — implicit vptr
    uint32_t dwGuid; // Setup 0x008620ac; Retire 0x00862b68 child guid ldr +8
    uint8_t pad_0x0c[4];
    cStdString strName; // phaseN: EntityLuaProxy::GetName 0x0087b49c reads SSO string @0x10 (short chars @0x11, long data ptr @0x20); dtor 0x0086214c frees ptr @0x20
    cStdString strPrefabName; // phaseN: SetPrefabName 0x00862024 basic_string::assign @0x28 (long data ptr @0x38); dtor 0x0086214c frees ptr @0x38
    cHashedString prefabNameHash; // phaseN: SetPrefabName 0x00862024 stores cHashedString::Set(param) dwHash @0x40 (4B)
    uint8_t pad_0x44[4]; // phaseN: ctor 0x00861e60 leaves 0x44-0x47 untouched (pad)
    NdkVector vecChildren; // phaseN: AddChild 0x008640d0/RemoveChild 0x008625a0: begin@0x48 end@0x50 cap@0x58; SetParent 0x00863c50 removes this from parent+0x48
    cEntity* pParent; // phaseN: SetParent 0x00863c50 str param,[x0,#0x60]; dtor clears children+0x60; MoveToFront 0x008643f8 derefs as parent
    NdkVector vecPlatformFollowers; // phaseN: AddPlatformFollower 0x0086428c/RemovePlatformFollower 0x0086262c: begin@0x68 end@0x70 cap@0x78
    cEntity* pPlatform; // phaseN: SetPlatform 0x00863fac str param,[x0,#0x80]; dtor clears followers+0x80; SetPlatform removes this from old platform list
    NdkVector vecFollowers; // phaseN: AddFollower 0x00862dc4/RemoveFollower 0x00862ed8: begin@0x88 end@0x90 cap@0x98; Retire/dtor FollowerComponent::UpdateLeader loop
    cSimulation* pSimulation; // Setup str [x20,#0xa0]; retypeJ-A: cEntity::Setup(cSimulation*,uint) @0x8620ac stores param @0xa0 (Phase C doc); signature direct
    NdkVector pVecComponents; // AddComponent 0x0086d5ec
    SceneGraphNode* pWorldNode; // CreateWorldNode 0x00862f18 new(0xb8)+store@0xc0; retypeJ-A: cEntity::CreateWorldNode @0x862f18 decompiled: operator_new(0xb8)+SceneGraphNode ctor+store @0xc0
    SceneGraphNode* pUINode; // phaseN: CreateUINode 0x008630f0 new(0xb8) SceneGraphNode stored @0xc8; SetVisible/ApplyVisible/SetSleeping/MoveToFront route to it
    uint16_t wStateFlags; // ctor strh 1
    uint8_t pad_0xd2[2];
    uint32_t dwGameStep; // Setup str [x20,#0xd4]
    uint16_t wQueryPredIds[8]; // phaseN: SetQueryPred 0x00864e14/FindQueryPred 0x00864d4c: 8x uint16 pred-id slots @0xd8-0xe7; ctor -1 pair = 4x0xffff each; RefreshQueryCache 0x00864ee8 resets to 0xffff
    uint8_t aQueryPredState[16]; // phaseN: SetQueryPred/FindQueryPred: 8x{bEnabled@even,byEth@odd} @0xe8-0xf7; RefreshQueryCache age-checks odd bytes
    uint8_t pTagSet[72]; // TagSet ctor 0x00e9b1a0
    uint8_t bTagsDirty; // phaseN: SerializeTags 0x008653b4 gate flag @0x140 (delta vs cache); OnPostSerialize 0x0086664c/SetPristine 0x0086686c clear after cache sync
    uint8_t pad_0x141[7];
    NdkVector* pTagHashList; // phaseN: OnPostSerialize 0x0086664c new(0x18) vector<uint> cached tag-hash list @0x148 (SerializeTags delta base); dtor 0x0086214c frees
    NdkTreeHead pLuaNetVarsTree; // ctor self-ref 0x150
    uint32_t dwField_0x168; // ctor 0x200
    uint8_t bFlag_0x16c; // GenerateVB 0x00800fcc
    uint8_t pad_0x16d[1];
    uint16_t wFlags_0x16e; // ctor 0x101
    uint8_t pad_0x170[2];
    uint16_t wFlags_0x172; // ctor 0x100
    uint8_t bFlag_0x174;
    uint8_t pad_0x175[3];
    cNetworkComponent* pCompNetwork; // AddComponent +0x178; retypeJ-A: AddComponent @0x86d5ec switch: id 0x64d5c3ee -> slot 0x178; cNetworkComponent::ComponentID()==0x64d5c3ee (@0x7
    cTransformComponent* pCompTransform; // AddComponent +0x180; retypeJ-A: AddComponent @0x86d5ec switch: id 0x36e2166c -> slot 0x180; cTransformComponent::ComponentID()==0x36e2166c (@0
    cAnimStateComponent* pCompAnimState; // AddComponent +0x188; retypeJ-A: AddComponent @0x86d5ec switch: id 0x1f59da00 -> slot 0x188; cAnimStateComponent::ComponentID()==0x1f59da00 (@0
    cLightEmitterComponent* pCompLightEmitter; // phaseN: AddComponent 0x0086d5ec switch id 0xb7134338 -> slot 0x190; cLightEmitterComponent::ComponentID 0x007bf220 returns 0xb7134338
    cTransformProvider* pCompTransformProvider; // AddComponent +0x198; retypeJ-A: cEntity::SetTransformProvider(cTransformProvider*) @0x00763874 (dynsym dem); field = transform-provider slot (
    void* pCullVolume; // phaseN: UIRayTest 0x0086352c vcall+0x10 (hit test); GetWorldBBox 0x00863930 vcall+0x18 (AABB); cTextWidget::OnSetEntity 0x00810eb0 stores &widget->v0g1 subobject
    uint8_t vWorldPos[12]; // GenerateVB vec3@0x1a8
    uint8_t bFlag_0x1b4[1];
    uint8_t pad_0x1b5[3];
    uint32_t dwField_0x1b8;
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cEntity(); // dtor D2 0x86214c / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto MoveToBack(); // _ZN7cEntity10MoveToBackEv @0x8645ec
    auto SetVisible(bool); // _ZN7cEntity10SetVisibleEb @0x863030
    auto AddFollower(FollowerComponent*); // _ZN7cEntity11AddFollowerEP17FollowerComponent @0x862dc4
    auto Deserialize(BitStream&); // _ZN7cEntity11DeserializeERN6RakNet9BitStreamE @0x865c50
    auto MoveToFront(); // _ZN7cEntity11MoveToFrontEv @0x8643f8
    auto RemoveChild(cEntity*); // _ZN7cEntity11RemoveChildEPS_ @0x8625a0
    auto SetPlatform(cEntity*); // _ZN7cEntity11SetPlatformEPS_ @0x863fac
    auto SetPristine(); // _ZN7cEntity11SetPristineEv @0x86686c
    auto SetSleeping(bool); // _ZN7cEntity11SetSleepingEb @0x86505c
    auto AddComponent(cEntityComponent*); // _ZN7cEntity12AddComponentEP16cEntityComponent @0x86d5ec
    auto ApplyVisible(); // _ZN7cEntity12ApplyVisibleEv @0x86309c
    auto CreateUINode(); // _ZN7cEntity12CreateUINodeEv @0x8630f0
    auto PushLuaEvent(char const*); // _ZN7cEntity12PushLuaEventEPKc @0x8634e8
    auto SetQueryPred(unsigned short, unsigned char, bool); // _ZN7cEntity12SetQueryPredEthb @0x864e14
    auto FindQueryPred(unsigned short, unsigned char, bool&); // _ZN7cEntity13FindQueryPredEthRb @0x864d4c
    auto SerializeTags(BitStream&, bool); // _ZN7cEntity13SerializeTagsERN6RakNet9BitStreamEb @0x8653b4
    auto SetPrefabName(char const*); // _ZN7cEntity13SetPrefabNameEPKc @0x862024
    auto FixupSpawnStep(); // _ZN7cEntity14FixupSpawnStepEv @0x86213c
    auto GetHistoryData(lua_State*); // _ZN7cEntity14GetHistoryDataEP9lua_State @0x8671d4
    auto RemoveFollower(FollowerComponent*); // _ZN7cEntity14RemoveFollowerEP17FollowerComponent @0x862ed8
    auto CreateWorldNode(); // _ZN7cEntity15CreateWorldNodeEv @0x862f18
    auto DeserializeTags(BitStream&); // _ZN7cEntity15DeserializeTagsERN6RakNet9BitStreamE @0x865fb8
    auto OnPostSerialize(); // _ZN7cEntity15OnPostSerializeEv @0x86664c
    auto GetSkinSignature(); // _ZN7cEntity16GetSkinSignatureEv @0x866f2c
    auto GetNetworkManager(); // _ZN7cEntity17GetNetworkManagerEv @0x862790
    auto PushLuaMouseEvent(char const*, KleiMath::Vector2<float> const&); // _ZN7cEntity17PushLuaMouseEventEPKcRKN8KleiMath7Vector2IfEE @0x8634f8
    auto RefreshQueryCache(unsigned char); // _ZN7cEntity17RefreshQueryCacheEh @0x864ee8
    auto RegisterLuaNetVar(unsigned int, cLuaNetworkVariable*); // _ZN7cEntity17RegisterLuaNetVarEjP19cLuaNetworkVariable @0x863320
    auto SerializeLuaState(BitStream&, bool); // _ZN7cEntity17SerializeLuaStateERN6RakNet9BitStreamEb @0x865a14
    auto FlushDirtyLuaState(); // _ZN7cEntity18FlushDirtyLuaStateEv @0x866b94
    auto ForceDirtyLuaState(); // _ZN7cEntity18ForceDirtyLuaStateEv @0x8669ec
    auto AddPlatformFollower(cEntity*); // _ZN7cEntity19AddPlatformFollowerEPS_ @0x86428c
    auto DeserializeLuaState(BitStream&); // _ZN7cEntity19DeserializeLuaStateERN6RakNet9BitStreamE @0x866340
    auto GetSkinAltSignature(int); // _ZN7cEntity19GetSkinAltSignatureEi @0x866ff0
    auto UpdateWorldPosition(); // _ZN7cEntity19UpdateWorldPositionEv @0x863834
    auto IsPredictingMovement(); // _ZN7cEntity20IsPredictingMovementEv @0x866e1c
    auto SetTransformProvider(cTransformProvider*); // _ZN7cEntity20SetTransformProviderEP18cTransformProvider @0x863874
    auto UnregisterLuaNetVars(); // _ZN7cEntity20UnregisterLuaNetVarsEv @0x862528
    auto PostPhysicsWallUpdate(float); // _ZN7cEntity21PostPhysicsWallUpdateEf @0x866f20
    auto RemovePlatformFollower(cEntity*); // _ZN7cEntity22RemovePlatformFollowerEPS_ @0x86262c
    auto SetIsPredictingMovement(bool); // _ZN7cEntity23SetIsPredictingMovementEb @0x866ef0
    auto EnableMovementPrediction(bool); // _ZN7cEntity24EnableMovementPredictionEb @0x866ef8
    auto OnInitializationComplete(); // _ZN7cEntity24OnInitializationCompleteEv @0x8627a0
    auto FlattenMovementPrediction(); // _ZN7cEntity25FlattenMovementPredictionEv @0x866f14
    auto OnPrefabConstructorComplete(); // _ZN7cEntity27OnPrefabConstructorCompleteEv @0x8626ec
    auto IsClientReadyForMovementPrediction(); // _ZN7cEntity34IsClientReadyForMovementPredictionEv @0x866da4
    auto IsServerReadyForMovementPrediction(); // _ZN7cEntity34IsServerReadyForMovementPredictionEv @0x866d44
    auto Setup(cSimulation*, unsigned int); // _ZN7cEntity5SetupEP11cSimulationj @0x8620ac
    auto Retire(); // _ZN7cEntity6RetireEv @0x862b68
    auto SetAABB(float, float); // _ZN7cEntity7SetAABBEff @0x863020
    auto AddChild(cEntity*, bool); // _ZN7cEntity8AddChildEPS_b @0x8640d0
    auto Serialize(BitStream&, bool); // _ZN7cEntity9SerializeERN6RakNet9BitStreamEb @0x86518c
    auto SetParent(cEntity*, bool); // _ZN7cEntity9SetParentEPS_b @0x863c50
    auto UIRayTest(KleiMath::Vector2<float> const&); // _ZN7cEntity9UIRayTestERKN8KleiMath7Vector2IfEE @0x86352c
};

struct cSimulation : public cEventListener<cGameEvent>, public cEventListener<SystemEvent> { // secondary base cEventListener<SystemEvent> @+0x20 (thunks in its vtable group)
    // (secondary base subobject at +0x20 per RTTI typeinfo; non-virtual fields begin at +0x40)
    uint8_t bPostUpdateTriggered[1]; // 0x40; ctor 0x87c948 strb wzr
    uint8_t pad_0x41[3]; // 0x41; no write
    float flTimeScale; // 0x44; ctor 0x87c768 sets 0x3f800000, 0x87c798 stur x9,[x19,#0x44]
    uint8_t UNKNOWN_0x48[8]; // 0x48; 2.3.1: unverified - high 4B cleared @0x87c798, +0x4c 2B cleared @0x87c7ac
    uint8_t strJsonSettings[24]; // 0x50; ctor 0x87c6ac/0x87c6b0 clears 24B; assign @0x87c7a8 (this+0x50)
    cEntityManager* pEntityManager; // 0x68; new(0x210) @0x87c7b0; ctor 0x85df78 via PLT 0x87c7c0; stored @0x87c7e8; retypeJ-B
    uint32_t dwSimStep; // 0x70; ctor 0x87c794 str wzr
    uint32_t nField_0x74; // 0x74; 2.3.1: unverified - no direct write
    cSimTime simTime; // 0x78; ctor 0x87c6bc/0x87c6c0 (this+0x78 via 0xf916b0)
    cSimTime simTime2; // 0x90; ctor 0x87c6c4/0x87c6d0 (this+0x90 via 0xf98430)
    float flTimeStep; // 0xa8; ctor 0x87c770 str s8 (param float)
    uint8_t UNKNOWN_0xac[4]; // 0xac; 2.3.1: unverified - only one byte cleared @0x87c7f4
    lua_State* pLuaState; // 0xb0; SetLuaState 0x87ca84 str x1; dtor 0x87ce18 reads then tears down Lua (was UNKNOWN_0xb0)
    cGame* pGame; // 0xb8; ctor 0x87c6e0 stp high slot (x24 param); retypeJ-C
    WorldSim* pWorldSim; // 0xc0; GenerateNewWorld 0x87d67c writes; dtor 0x87cd60/0x87cd6c calls WorldSim::~WorldSim (was UNKNOWN_0xc0; old declaration at 0xd0)
    cSimCamera* pMainCamera; // 0xc8; SetMainCamera @0x88108c str x20,[x19,#0xc8]; retypeJ-A
    uint8_t strAtD0[24]; // 0xd0; libc++ SSO string; ctor 0x87c6d8/0x87c6e4 clears 3 slots; dtor 0x87cf80 (flag) / 0x87cf88 (long ptr); 2.3.1 added
    float floatAtE8; // 0xe8; ctor 0x87c790 writes bit pattern 0x3a83126f; 2.3.1 added
    Timer timerAtF0; // 0xf0; Timer ctor 0x87c6dc/0x87c6ec; 16B, 8-aligned
    uint8_t UNKNOWN_0x100[8]; // 0x100; 2.3.1: unverified - gap before pDebugCamera at 0x108
    cSimCamera* pDebugCamera; // 0x108; SetDebugCamera 0x8810c4 writes +0x108; 2.3.1 added
    uint8_t UNKNOWN_0x110[16]; // 0x110; 2.3.1: unverified - region gap between pDebugCamera and the next anchor +0x120
    uint8_t UNKNOWN_0x120[8]; // 0x120; 2.3.1: unverified - ctor 0x87c6f4 stp xzr,xzr,[x19,#0x128] does not cover 0x120
    void* pVecQueuedSysEvents_begin; // 0x128; QueueSystemEvent 0x881100/0x881194/0x881198 (was 0xd8)
    void* pVecQueuedSysEvents_end; // 0x130; same (was 0xe0)
    void* pVecQueuedSysEvents_cap; // 0x138; same (was 0xe8)
    Mutex mutexSysEvents; // 0x140; QueueSystemEvent 0x8810ec; dtor 0x87cf68/0x87cf6c (was 0xf0)
    NdkVector pVecQueuedGameEvents; // 0x170; QueueGameEvent 0x881378/0x8813b4 writes; dtor 0x87cf18-0x87cf64 (was pVecUnknown170)
    Mutex mutexGameEvents; // 0x188; QueueGameEvent 0x881364 uses +0x188; dtor 0x87cf10/0x87cf14 (was 0x140)
    NdkTreeHead treeMigrations; // 0x1b8; self-ref 0x1c0 @0x87c744 / ctor 0x87c734
    uint8_t vecRestartMigrations[24]; // 0x1d0; 2.3.1: unverified - ctor 0x87c8cc writes a constant block; vector 3-pointer semantics not proven
    uint64_t qwField_0x1e8; // 0x1e8; same q1 region
    uint64_t qwTimer1; // 0x1f0; ctor 0x87c8c4 str d0 (0xffffffff/0xffffffff)
    uint64_t qwTimer2; // 0x1f8; 2.3.1: unverified - only low 4B written; no 8B Timer evidence
    uint64_t qwTimer3; // 0x200; ctor 0x87c8c8 str q1
    uint64_t qwTimer4; // 0x208; same q1
    uint64_t qwTimer5; // 0x210; ctor 0x87c8d0 str d0
    uint64_t qwTimer6; // 0x218; 2.3.1: unverified - only low 4B written @0x87c80c
    uint8_t UNKNOWN_0x220[8]; // 0x220; 2.3.1: unverified - low 4B @0x87c73c, high 4B unanchored
    uint8_t UNKNOWN_0x228[8]; // 0x228; 2.3.1: unverified - ctor 0x87c748/0x87c74c clears 0x228-0x257; dtor 0x87cee4-0x87cf00
    uint8_t UNKNOWN_0x230[8]; // 0x230; 2.3.1: unverified - same clear region
    uint8_t vecUnknown238[16]; // 0x238; 2.3.1: unverified - SSO flag/ptr pair per dtor 0x87cee4-0x87cf00
    uint8_t vecUnknown248[16]; // 0x248; 2.3.1: unverified - second SSO pair per dtor
    cBPWorld* pBPWorld; // 0x258; new(0x70) @0x87c8d4; ctor 0x857764 via PLT 0x87c8e4; stored @0x87c8f0; SimPhysicsUpdate 0x880d1c; retypeJ-B
    uint16_t wFlags260; // 0x260; ctor 0x87c738 strh wzr
    uint8_t pad_0x262[6]; // 0x262; no write
    uint8_t UNKNOWN_0x268[8]; // 0x268; 2.3.1: unverified - ctor 0x87c7dc str d0,[x19,#0x270] does not cover 0x268
    uint8_t UNKNOWN_0x270[8]; // 0x270; ctor 0x87c7dc str d0
    uint32_t dwField_0x278; // 0x278; ctor 0x87c7e4 str wzr
    uint8_t pad_0x27c[4]; // 0x27c; no write
    uint8_t UNKNOWN_0x280[8]; // 0x280; 2.3.1: unverified - ctor 0x87c778 anchors a byte flag only
    uint8_t UNKNOWN_0x288[8]; // 0x288; 2.3.1: unverified - ctor 0x87c78c anchors a byte flag only
    Mutex mutexShard; // 0x290; ctor 0x87c758, dtor 0x87cee0; next pointer +0x2c0
    JobThread_ThreadPhysics* pPhysicsThread; // 0x2c0; new(0xe8) @0x87c900 -> 0x87c934 str x27,[x19,#0x2c0]; retypeK-B
    uint8_t UNKNOWN_0x2c8[8]; // 0x2c8; 2.3.1: unverified - ctor 0x87c904 anchors a byte flag only
    uint32_t dwField_0x2d0; // 0x2d0; ctor 0x87c77c str wzr
    uint8_t pad_0x2d4[4]; // 0x2d4; ctor 0x87c954 strh wzr
    uint8_t simTime3[16]; // 0x2d8; 16B Timer ctor 0x87c75c/0x87c760 (resized 0x18->0x10)
    uint32_t dwField_0x2e8; // 0x2e8; ctor 0x87c774 str wzr
    uint8_t UNKNOWN_0x2ec[4]; // 0x2ec; remainder of the former 8B pad // 2.3.1: unverified
    cFreeCamera* pFreeCamera; // 0x2f0; cDontStarveSim ctor 0x76c760 clears; 0x772f60/0x772f70 pass as this to SetHeading/SetFocusPos; retypeJ-A
    uint8_t pad_0x2f8[8]; // 0x2f8; 2.3.1: unverified - cDontStarveSim ctor 0x76cb4c writes the low 4B
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cSimulation(); // 0x87cd08 (D1) / 0x87d1b8 (D0); secondary thunks 0x87d1b0/0x87d1dc; vtable 0xfc8110
    virtual __ret HandleEvent(cGameEvent const&); // _ZN11cSimulation11HandleEventERK10cGameEvent @0x88ad18
    virtual __ret RegisterLuaComponents(); // _ZN11cSimulation21RegisterLuaComponentsEv @0x88f1a0
    virtual __ret SetDebugCameraTarget(KleiMath::Vector3<float> const&); // _ZN11cSimulation20SetDebugCameraTargetERKN8KleiMath7Vector3IfEE @0x88f1a4
    virtual __ret SetDebugCameraRotation(float); // _ZN11cSimulation22SetDebugCameraRotationEf @0x88f1a8
    virtual __ret HandleEvent(SystemEvent const&); // _ZN11cSimulation11HandleEventERK11SystemEvent @0x88aae4
    virtual __ret GetInput(); // _ZN11cSimulation8GetInputEv @0x88f1ac
    virtual __ret DoReset(); // _ZN11cSimulation7DoResetEv @0x88f1b4
    virtual __ret DoUpdate(float); // _ZN11cSimulation8DoUpdateEf @0x774894
    virtual __ret DoPostUpdate(); // _ZN11cSimulation12DoPostUpdateEv @0x88f1bc
    // secondary vtable group @0xfc8188 (offset-to-top -32, 3 slots - thunks; SystemEvent thunk 0x8812d0)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ExecuteSay(cEntity const*, cPlayerListingData const&, char const*, bool, bool); // _ZN11cSimulation10ExecuteSayEPK7cEntityRK18cPlayerListingDataPKcbb @0x88b798
    auto ResetError(); // _ZN11cSimulation10ResetErrorEv @0x88eb0c
    auto DoLuaString(char const*); // _ZN11cSimulation11DoLuaStringEPKc @0x88af90
    // [dropped: signature failed clang] auto ExecuteTalk(cEntity*, char const*, float, Util_ETextFilterCtx, char const*); // _ZN11cSimulation11ExecuteTalkEP7cEntityPKcfN4Util14ETextFilterCtxES3_ @0x88b8bc
    auto GetLuaError(); // _ZN11cSimulation11GetLuaErrorEv @0x888138
    auto NewLuaState(); // _ZN11cSimulation11NewLuaStateEv @0x88708c
    auto SetCPUBoost(bool); // _ZN11cSimulation11SetCPUBoostEb @0x886fdc
    auto SetGCPaused(bool); // _ZN11cSimulation11SetGCPausedEb @0x887078
    auto SetLuaState(lua_State*); // _ZN11cSimulation11SetLuaStateEP9lua_State @0x886398
    auto HandleBackup(); // _ZN11cSimulation12HandleBackupEv @0x88f034
    auto LogLuaMemory(); // _ZN11cSimulation12LogLuaMemoryEv @0x886b18
    auto GetModVersion(bool, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN11cSimulation13GetModVersionEbRKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_ @0x88e948
    auto LoadWorldFile(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN11cSimulation13LoadWorldFileERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x88b13c
    auto PostSimUpdate(bool); // _ZN11cSimulation13PostSimUpdateEb @0x88a690
    auto SendCallstack(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN11cSimulation13SendCallstackERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_ @0x88814c
    auto SetMainCamera(cSimCamera*); // _ZN11cSimulation13SetMainCameraEP10cSimCamera @0x88a8f8
    auto GetLuaTableXML(char const*); // _ZN11cSimulation14GetLuaTableXMLEPKc @0x88ba0c
    auto HandleProfiler(float); // _ZN11cSimulation14HandleProfilerEf @0x889600
    auto OnRemoveEntity(unsigned int); // _ZN11cSimulation14OnRemoveEntityEj @0x8865a0
    auto OnServerPaused(bool, bool, bool, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN11cSimulation14OnServerPausedEbbbRKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x88ebdc
    auto QueueGameEvent(QueuedGameEvent const&); // _ZN11cSimulation14QueueGameEventERKNS_15QueuedGameEventE @0x88abe8
    auto SetDebugCamera(cSimCamera*); // _ZN11cSimulation14SetDebugCameraEP10cSimCamera @0x88a930
    auto WasErrorThrown(); // _ZN11cSimulation14WasErrorThrownEv @0x88eb20
    auto CallLuaFunction(int, int); // _ZN11cSimulation15CallLuaFunctionEii @0x885a98
    auto ExecuteSlashCmd(cNetworkClientObject2 const*, char const*); // _ZN11cSimulation15ExecuteSlashCmdEPK21cNetworkClientObject2PKc @0x88b1f8
    auto GetLightAtPoint(KleiMath::Vector3<float> const&, float&, float&, float const&); // _ZN11cSimulation15GetLightAtPointERKN8KleiMath7Vector3IfEERfS5_RKf @0x88eb50
    auto GetLuaCallStack(); // _ZN11cSimulation15GetLuaCallStackEv @0x88c8bc
    auto SetFrameAdvance(); // _ZN11cSimulation15SetFrameAdvanceEv @0x88f028
    auto SetServerPaused(bool, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN11cSimulation15SetServerPausedEbRKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x88ec90
    auto DoGarbageCollect(); // _ZN11cSimulation16DoGarbageCollectEv @0x88af78
    auto ExecuteRemoteLua(char const*); // _ZN11cSimulation16ExecuteRemoteLuaEPKc @0x88b1a0
    auto QueueSystemEvent(QueuedSystemEvent const&); // _ZN11cSimulation16QueueSystemEventERKNS_17QueuedSystemEventE @0x88a968
    auto SendProfileStats(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN11cSimulation16SendProfileStatsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_ @0x88dc60
    auto SimMessageUpdate(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN11cSimulation16SimMessageUpdateERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x88c6b4
    auto SimPhysicsUpdate(float, bool); // _ZN11cSimulation16SimPhysicsUpdateEfb @0x88a578
    auto TestForAutopause(float); // _ZN11cSimulation16TestForAutopauseEf @0x88a44c
    auto UpdatePauseState(); // _ZN11cSimulation16UpdatePauseStateEv @0x88eddc
    auto ClearFrameAdvance(); // _ZN11cSimulation17ClearFrameAdvanceEv @0x88a688
    auto ClearServerPaused(); // _ZN11cSimulation17ClearServerPausedEv @0x88ef70
    auto EnqueueLaunchHost(); // _ZN11cSimulation17EnqueueLaunchHostEv @0x88f188
    auto GetAreModsEnabled(bool); // _ZN11cSimulation17GetAreModsEnabledEb @0x88dc64
    auto InstantiatePrefab(char const*); // _ZN11cSimulation17InstantiatePrefabEPKc @0x88b084
    auto PrintLuaCallStack(); // _ZN11cSimulation17PrintLuaCallStackEv @0x88c76c
    auto SetGameAutopaused(bool); // _ZN11cSimulation17SetGameAutopausedEb @0x88ee90
    auto SetScenarioScript(char const*); // _ZN11cSimulation17SetScenarioScriptEPKc @0x887b5c
    auto StartFrameAdvance(); // _ZN11cSimulation17StartFrameAdvanceEv @0x88a560
    auto GetEntityLuaString(unsigned int); // _ZN11cSimulation18GetEntityLuaStringEj @0x88a7f0
    auto GetLightDirAtPoint(KleiMath::Vector3<float> const&, KleiMath::Vector3<float>&); // _ZN11cSimulation18GetLightDirAtPointERKN8KleiMath7Vector3IfEERS2_ @0x88ebb4
    auto NotifyMetricsEvent(char const*, char const*, char const*); // _ZN11cSimulation18NotifyMetricsEventEPKcS1_S1_ @0x88b988
    auto OnPhysicsCollision(cEntity*, cEntity*, KleiMath::Vector3<float>, KleiMath::Vector3<float>, KleiMath::Vector3<float>, int); // _ZN11cSimulation18OnPhysicsCollisionEP7cEntityS1_N8KleiMath7Vector3IfEES4_S4_i @0x88cb18
    auto CreateBTWorkerTread(); // _ZN11cSimulation19CreateBTWorkerTreadEv @0x8863a0
    auto DoGarbageCollection(float, lua_State*); // _ZN11cSimulation19DoGarbageCollectionEfP9lua_State @0x8864f0
    auto EnqueueLaunchClient(); // _ZN11cSimulation19EnqueueLaunchClientEv @0x88f194
    auto ExecuteAnnouncement(char const*, Colour const*, char const*); // _ZN11cSimulation19ExecuteAnnouncementEPKcPK6ColourS1_ @0x88b390
    auto GetModNamesDetailed(); // _ZN11cSimulation19GetModNamesDetailedEv @0x88e1ac
    auto OnPhysicsCollision2(unsigned int, unsigned int); // _ZN11cSimulation19OnPhysicsCollision2Ejj @0x88cc40
    auto SetServerAutopaused(bool); // _ZN11cSimulation19SetServerAutopausedEb @0x88a488
    auto HandleRotationScreen(); // _ZN11cSimulation20HandleRotationScreenEv @0x889fc4
    auto HandlQueuedGameEvent(QueuedGameEvent&); // _ZN11cSimulation20HandlQueuedGameEventERNS_15QueuedGameEventE @0x88ac70
    auto UpdateMaxLightRadius(); // _ZN11cSimulation20UpdateMaxLightRadiusEv @0x88ebd4
    auto DumpAllocsForHotspots(cSimulation*); // _ZN11cSimulation21DumpAllocsForHotspotsEPS_ @0x88d194
    auto HandleEnterBackground(); // _ZN11cSimulation21HandleEnterBackgroundEv @0x88a020
    auto SetDoServerAutopaused(bool); // _ZN11cSimulation21SetDoServerAutopausedEb @0x88ef68
    auto GetEntityAtScreenPoint(KleiMath::Vector2<float> const&); // _ZN11cSimulation22GetEntityAtScreenPointERKN8KleiMath7Vector2IfEE @0x88c70c
    auto GetGameModeDisplayName(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN11cSimulation22GetGameModeDisplayNameERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x88dfb0
    auto GetLuaGCTimer_Internal(); // _ZN11cSimulation22GetLuaGCTimer_InternalEv @0x8864bc
    auto HandleQueuedGameEvents(); // _ZN11cSimulation22HandleQueuedGameEventsEv @0x889b00
    auto RemoveEntityFromScript(unsigned int); // _ZN11cSimulation22RemoveEntityFromScriptEj @0x88bc94
    auto TrackAllocsForHotspots(cSimulation*, int, int); // _ZN11cSimulation22TrackAllocsForHotspotsEPS_ii @0x88c29c
    auto ExecuteRollAnnouncement(cPlayerListingData const&, std::__ndk1::vector<unsigned short, std::__ndk1::allocator<unsigned short> >, unsigned short); // _ZN11cSimulation23ExecuteRollAnnouncementERK18cPlayerListingDataNSt6__ndk16vectorItNS3_9allocatorItEEEEt @0x88b4ac
    auto ExecuteSkinAnnouncement(char const*, Colour const&, char const*); // _ZN11cSimulation23ExecuteSkinAnnouncementEPKcRK6ColourS1_ @0x88b42c
    auto ExecuteVoteAnnouncement(unsigned int, char const*, bool); // _ZN11cSimulation23ExecuteVoteAnnouncementEjPKcb @0x88b5e0
    auto HandleQueuedSystemEvent(QueuedSystemEvent&); // _ZN11cSimulation23HandleQueuedSystemEventERNS_17QueuedSystemEventE @0x88aa88
    auto PushEntityEventToScript(char const*, unsigned int); // _ZN11cSimulation23PushEntityEventToScriptEPKcj @0x88bb70
    auto ExecuteEventAnnouncement(char const*, char const*, Colour const*); // _ZN11cSimulation24ExecuteEventAnnouncementEPKcS1_PK6Colour @0x88b714
    auto GetAreClientModsDisabled(); // _ZN11cSimulation24GetAreClientModsDisabledEv @0x88e130
    auto GetEnabledServerModsInfo(); // _ZN11cSimulation24GetEnabledServerModsInfoEv @0x88e484
    auto HandleQueuedSystemEvents(); // _ZN11cSimulation24HandleQueuedSystemEventsEv @0x889a50
    auto InstantiateNetworkPrefab(char const*); // _ZN11cSimulation24InstantiateNetworkPrefabEPKc @0x88b024
    auto IsDataCollectionDisabled(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN11cSimulation24IsDataCollectionDisabledERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x88dbd0
    auto RegisterModRPCNamespaces(); // _ZN11cSimulation24RegisterModRPCNamespacesEv @0x8891e4
    auto StartLuaGCTimer_Internal(); // _ZN11cSimulation24StartLuaGCTimer_InternalEv @0x8864b4
    auto IncrementalGarbageCollect(); // _ZN11cSimulation25IncrementalGarbageCollectEv @0x88a07c
    auto GetModsEnabledConfiguration(); // _ZN11cSimulation27GetModsEnabledConfigurationEv @0x887a3c
    auto TriggerRotationScreenUpdate(); // _ZN11cSimulation27TriggerRotationScreenUpdateEv @0x88af10
    auto GetActiveFestivalProductName(); // _ZN11cSimulation28GetActiveFestivalProductNameEv @0x88de50
    auto PushEntityMouseEventToScript(char const*, unsigned int, KleiMath::Vector2<float> const&); // _ZN11cSimulation28PushEntityMouseEventToScriptEPKcjRKN8KleiMath7Vector2IfEE @0x88bbd8
    auto TriggerEnterBackgroundUpdate(); // _ZN11cSimulation28TriggerEnterBackgroundUpdateEv @0x88af44
    auto GetConsoleEnabledConfiguration(); // _ZN11cSimulation30GetConsoleEnabledConfigurationEv @0x887a68
    auto GetEnabledServerModsConfigData(); // _ZN11cSimulation30GetEnabledServerModsConfigDataEv @0x88e89c
    auto TimeLeftForGCTimeSlice_Internal(); // _ZN11cSimulation31TimeLeftForGCTimeSlice_InternalEv @0x8864c4
    auto GetActiveFestivalEventServerName(); // _ZN11cSimulation32GetActiveFestivalEventServerNameEv @0x88dcf0
    auto Quit(); // _ZN11cSimulation4QuitEv @0x88c760
    auto Reset(); // _ZN11cSimulation5ResetEv @0x888ad4
    auto Start(); // _ZN11cSimulation5StartEv @0x8895c4
    auto Update(float, bool); // _ZN11cSimulation6UpdateEfb @0x889604
    auto GetRand(); // _ZN11cSimulation7GetRandEv @0x88a8d4
    auto Profile(int); // _ZN11cSimulation7ProfileEi @0x8895fc
    auto VisitURL(char const*, bool); // _ZN11cSimulation8VisitURLEPKcb @0x886d08
    auto lua_alloc(void*, void*, unsigned long, unsigned long); // _ZN11cSimulation9lua_allocEPvS0_mm @0x88c14c
    auto SimUpdate(float, bool); // _ZN11cSimulation9SimUpdateEfb @0x889ba0
};

// cGameBase — RTTI si base of cGame (cGame flat evidence 0x20..0x460).
struct cGameBase : cEventListener<SystemEvent> {
    uint8_t UNKNOWN_0x20[8]; // 0x20; ctor 0x761b24 clears +0x20/+0x28; GetURL pointer saved at +0x28 @0x761bb4 // 2.3.1: unverified
    GetURL* pGetURL; // 0x28; ctor 0x761ba0/0x761bb0/0x761bb4 new(8)+GetURL ctor; dtor 0x761c7c/0x761c90 (was UNKNOWN_0x28)
    uint32_t dwField_0x30; // 0x30; ctor 0x761b34 str w3
    uint8_t pad_0x34[4]; // 0x34; no write
    uint8_t UNKNOWN_0x38[8]; // 0x38; ctor 0x761b40 str xzr
    uint8_t UNKNOWN_0x40[16]; // 0x40; ctor 0x761b38 stp xzr,xzr
    uint8_t bFlag_0x50; // 0x50; ctor 0x761b44 strb wzr
    uint8_t pad_0x51[7]; // 0x51; no write
    uint8_t strName[24]; // 0x58; std::string ctor @0x761b4c (this+0x58 via 0xf8aa40)
    uint32_t nGameIndex; // 0x70; game instance index; ctor 0x761b90 stores param a2 (0=Client0, 1=Client1, 2=Server, 3=CaveServer, 4=Overlay)
    uint8_t pad_0x74[4]; // 0x74; 2.3.1: pad unverified
    GameLibConfig* pGameLibConfig; // 0x78; ctor 0x761b74 low slot x23 (param x4); 2.3.1 added
    cDontStarveSettings* pDontStarveSettings; // 0x80; ctor 0x761b74 high slot x22 (param x5); 2.3.1 added
    uint8_t strCluster[24]; // 0x88; libc++ SSO string 'Cluster_1'; writes 0x761b64/0x761b84/0x761b94; dtor 0x761d60/0x761d68
    uint8_t strMaster[24]; // 0xa0; libc++ SSO string 'Master'; writes 0x761b7c/0x761b98/0x761b9c; dtor 0x761c9c/0x761d58
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cGameBase(); // 0x761c60 (D1) / 0x761d90 (D0, brk); vtable 0xfc0568
    virtual __ret HandleEvent(SystemEvent const&) = 0; // 3rd slot: __cxa_pure_virtual @0x11c9110
};

struct cGame : public cGameBase, public cEventListener<cGameEvent> { // secondary base cEventListener<cGameEvent> @+0xb8 (offset-to-top -0xb8, thunks in its vtable group); cGameBase region is shared 0x00-0xb7
    // 0xb8-0xd7: secondary base subobject (vptr @0xb8, tree head @0xc0-0xd7) per RTTI 0xfc0098 (offset_flags=0xb802)
    uint32_t dwField_0xd8; // 0xd8; 2.3.1: unverified - no direct write
    uint32_t dwField_0xdc; // 0xdc; ctor 0x750e88 str wzr
    uint16_t wField_0xe0; // 0xe0; ctor 0x750ea0 strh w9(0x100)
    uint8_t pad_0xe2[6]; // 0xe2; no write
    uint8_t UNKNOWN_0xe8[16]; // 0xe8; ctor 0x750e8c stp xzr,xzr,[x19,#0xe8]
    float flTimeScale; // 0xf8; ctor 0x750e9c str s8 (param float)
    uint8_t pad_0xfc[4]; // 0xfc; no write
    Mutex mutex_0x100; // 0x100; ctor 0x750e6c/0x750ea8 Mutex ctor; next zeroed region +0x130
    uint8_t UNKNOWN_0x130[32]; // 0x130; ctor 0x750ec4 stp q0,q0,[x19,#0x130]
    uint8_t UNKNOWN_0x150[16]; // 0x150; ctor 0x750ec0 str q0
    uint8_t UNKNOWN_0x160[8]; // 0x160; 2.3.1: unverified - no write
    uint8_t UNKNOWN_0x168[8]; // 0x168; ctor 0x750eb8 str xzr
    uint8_t UNKNOWN_0x170[104]; // 0x170-0x1d7; 2.3.1: unverified - no independent field writes in this continuous region
    uint8_t UNKNOWN_0x1d8[8]; // 0x1d8; 2.3.1: unverified - gap before qwField_0x1e0
    uint64_t qwField_0x1e0; // 0x1e0; ctor 0x750ebc stp xzr,x8,[x19,#0x1e0]
    uint64_t qwField_0x1e8; // 0x1e8; same stp high slot
    uint8_t UNKNOWN_0x1f0[16]; // 0x1f0; no write in ctor (PlayerId-adjacent region)
    uint8_t playerId[16]; // 0x200; GameService::PlayerId ctor @0x750ec8 (bl 0xf8d1f0)
    uint8_t UNKNOWN_0x210[16]; // 0x210; no write
    uint8_t UNKNOWN_0x220[8]; // 0x220; no write
    uint8_t UNKNOWN_0x228[16]; // 0x228; no write
    uint8_t UNKNOWN_0x238[8]; // 0x238; no write
    uint8_t bFlag_0x240; // 0x240; ctor 0x750ee0 strb wzr
    uint8_t pad_0x241; // 0x241; no write
    uint8_t bFlag_0x242; // 0x242; ctor 0x750ef0 strb w8=1
    uint8_t UNKNOWN_0x243[17]; // 0x243; no write
    uint32_t dwField_0x254; // 0x254; ctor 0x750f30 str wzr
    uint8_t UNKNOWN_0x258[16]; // 0x258; no write
    uint8_t UNKNOWN_0x268[8]; // 0x268; no write
    uint8_t UNKNOWN_0x270[16]; // 0x270; no write
    uint32_t dwField_0x280; // 0x280; 2.3.1: unverified - no direct write
    uint32_t dwColourBlack; // 0x284; ctor 0x750f28 str w9 (Colour::Black)
    uint32_t dwInvalid; // 0x288; ctor 0x750f3c str w10(-1)
    uint8_t pad_0x28c[4]; // 0x28c; no write
    uint8_t UNKNOWN_0x290[8]; // 0x290; no write
    uint8_t UNKNOWN_0x298[16]; // 0x298; no write
    uint8_t UNKNOWN_0x2a8[32]; // 0x2a8; no write
    uint8_t UNKNOWN_0x2c8[8]; // 0x2c8; no write
    DontStarveSystemService* pSystemService; // 0x2d0; ctor 0x750f08 str x24; retypeJ-B
    DontStarveGameService* pGameService; // 0x2d8; ctor 0x750f20 str x23; retypeJ-B
    uint8_t UNKNOWN_0x2e0[16]; // 0x2e0; no write
    uint8_t UNKNOWN_0x2f0[16]; // 0x2f0; no write
    uint8_t UNKNOWN_0x300[8]; // 0x300; no write
    uint32_t dwField_0x308; // 0x308; 2.3.1: unverified - no direct write
    uint8_t bFlag_0x30c; // 0x30c; ctor 0x750f48 strb wzr
    uint8_t pad_0x30d[3]; // 0x30d; no write
    float flRenderTime; // 0x310; ctor 0x750f58 str w9(60.0f)
    uint8_t pad_0x314[4]; // 0x314; no write
    uint8_t UNKNOWN_0x318[8]; // 0x318; no write
    uint8_t bFlag_0x320; // 0x320; ctor 0x750f5c strb wzr
    uint8_t pad_0x321[15]; // 0x321; no write
    uint8_t UNKNOWN_0x330[16]; // 0x330; no write
    uint8_t UNKNOWN_0x340[16]; // 0x340; no write
    uint8_t UNKNOWN_0x350[16]; // 0x350; no write
    uint8_t UNKNOWN_0x360[16]; // 0x360; no write
    uint8_t UNKNOWN_0x370[16]; // 0x370; no write
    uint8_t UNKNOWN_0x380[16]; // 0x380; no write
    uint8_t UNKNOWN_0x390[16]; // 0x390; no write
    uint8_t UNKNOWN_0x3a0[16]; // 0x3a0; no write
    uint8_t UNKNOWN_0x3b0[16]; // 0x3b0; no write
    uint8_t UNKNOWN_0x3c0[16]; // 0x3c0; ctor 0x750f64 str q0
    uint8_t bFlag_0x3d0; // 0x3d0; ctor 0x750f68 strb wzr
    uint8_t pad_0x3d1[15]; // 0x3d1; no write
    uint32_t dwField_0x3e0; // 0x3e0; ctor 0x750f60 str wzr
    uint8_t pad_0x3e4[4]; // 0x3e4; no write
    Mutex mutex_0x3e8; // 0x3e8; ctor 0x750ee8/0x750f6c Mutex ctor; next init region +0x418
    uint8_t UNKNOWN_0x418[32]; // 0x418; no write
    cApplication* pApplication; // 0x438; ctor 0x750f78 str x22 (param cApplication*); retypeJ-B
    uint8_t UNKNOWN_0x440[16]; // 0x440; ctor 0x750f80 str q0
    uint8_t UNKNOWN_0x450[16]; // 0x450; ctor 0x750f84 str q0; total to 0x460
    // --- virtuals (vtable slot order; Phase H; main table 0xfc0000, secondary 0xfc0070) ---
    virtual ~cGame(); // slot 0-1: 0x7537b4 (D1) / 0x754738 (D0); secondary thunks 0x754730/0x75473c
    virtual __ret HandleEvent(SystemEvent const&); // slot 2; _ZN5cGame11HandleEventERK11SystemEvent @0x75b4f8
    virtual __ret LuaPrint(char const*) const; // slot 3; _ZNK5cGame8LuaPrintEPKc @0x75aae8
    virtual __ret OnDebugGUIDChange(unsigned int); // slot 4; _ZN5cGame17OnDebugGUIDChangeEj @0x71c1e0
    virtual __ret OnNewSimFrame(); // slot 5; _ZN5cGame13OnNewSimFrameEv @0x71c1e4
    virtual __ret CreateSim() = 0; // slot 6; __cxa_pure_virtual @0x11c9110; cDontStarveGame override 0x7158b4
    virtual __ret DoGameSpecificInitialize() = 0; // slot 7; __cxa_pure_virtual @0x11c9110; cDontStarveGame override 0x715908
    virtual __ret DoGameSpecificStartNewGame() = 0; // slot 8; __cxa_pure_virtual @0x11c9110; cDontStarveGame override 0x715900
    virtual __ret HandleEvent(cGameEvent const&); // slot 9; _ZN5cGame11HandleEventERK10cGameEvent @0x75b548
    // secondary vtable group @0xfc0070 (offset-to-top -0xb8, 3 slots - thunks; inherited)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto CacheWorld(TDataCacheWorld*); // _ZN5cGame10CacheWorldEP15TDataCacheWorld @0x75bc8c
    auto LoadPrefab(char const*); // _ZN5cGame10LoadPrefabEPKc @0x75ab20
    auto CacheRender(TDataCacheGameRender*, float); // _ZN5cGame11CacheRenderEP20TDataCacheGameRenderf @0x75c074
    auto FocusGained(); // _ZN5cGame11FocusGainedEv @0x757768
    auto RequestStop(); // _ZN5cGame11RequestStopEv @0x75b608
    auto StartEditor(); // _ZN5cGame11StartEditorEv @0x75a928
    auto UnklumpFile(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, char const*); // _ZN5cGame11UnklumpFileERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEPKc @0x75c7a4
    auto LoadSettings(); // _ZN5cGame12LoadSettingsEv @0x754404
    auto RequestStart(); // _ZN5cGame12RequestStartEv @0x75b614
    auto StartPlaying(); // _ZN5cGame12StartPlayingEv @0x7593c8
    auto TestForPause(); // _ZN5cGame12TestForPauseEv @0x7596a0
    auto UnloadPrefab(char const*); // _ZN5cGame12UnloadPrefabEPKc @0x75ac00
    auto CacheRenderUI(TDataCacheOrthoScene*); // _ZN5cGame13CacheRenderUIEP20TDataCacheOrthoScene @0x758c48
    auto CheckCloudIDs(); // _ZN5cGame13CheckCloudIDsEv @0x755518
    auto CreateBuffers(); // _ZN5cGame13CreateBuffersEv @0x757a20
    auto GetDLCEnabled(int); // _ZN5cGame13GetDLCEnabledEi @0x75a810
    auto HandleRestart(); // _ZN5cGame13HandleRestartEv @0x759240
    auto SetDLCEnabled(int, bool); // _ZN5cGame13SetDLCEnabledEib @0x75a898
    auto UnklumpString(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, char const*); // _ZN5cGame13UnklumpStringERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEPKc @0x75c600
    auto UnloadPrefabs(); // _ZN5cGame13UnloadPrefabsEv @0x75af08
    auto DestroyBuffers(); // _ZN5cGame14DestroyBuffersEv @0x75723c
    auto PostInitialize(); // _ZN5cGame14PostInitializeEv @0x7562dc
    auto SetNetbookMode(bool); // _ZN5cGame14SetNetbookModeEb @0x7554c0
    auto DrawCacheRender(TDataCacheGameRender*, float); // _ZN5cGame15DrawCacheRenderEP20TDataCacheGameRenderf @0x757ec8
    auto GetDLCInstalled(int); // _ZN5cGame15GetDLCInstalledEi @0x75a79c
    auto MakeLetterBoxed(int&, int&, int&, int&); // _ZN5cGame15MakeLetterBoxedERiS0_S0_S0_ @0x758c44
    auto RequestShutdown(); // _ZN5cGame15RequestShutdownEv @0x75a2f0
    auto SaveNetbookMode(); // _ZN5cGame15SaveNetbookModeEv @0x7573fc
    auto CacheWorldRender(TDataCacheWorld*); // _ZN5cGame16CacheWorldRenderEP15TDataCacheWorld @0x758528
    auto ProcessTextInput(char const*); // _ZN5cGame16ProcessTextInputEPKc @0x75a3a8
    auto ShowDebugTexture(); // _ZN5cGame16ShowDebugTextureEv @0x758de8
    auto SimMessageUpdate(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&); // _ZN5cGame16SimMessageUpdateERNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x75ab18
    auto UnregisterPrefab(char const*); // _ZN5cGame16UnregisterPrefabEPKc @0x75ad00
    auto CreateCacheRender(); // _ZN5cGame17CreateCacheRenderEv @0x75551c
    auto GetPrefabFromName(char const*); // _ZN5cGame17GetPrefabFromNameEPKc @0x75af74
    auto HandleCommandLine(int, char const**); // _ZN5cGame17HandleCommandLineEiPPKc @0x753c1c
    auto InitializeBuffers(); // _ZN5cGame17InitializeBuffersEv @0x757d44
    auto StartGameInstance(int, char const**); // _ZN5cGame17StartGameInstanceEiPPKc @0x7545f0
    auto ToggleDebugCamera(); // _ZN5cGame17ToggleDebugCameraEv @0x75aad8
    auto CalcActualDrawRect(); // _ZN5cGame18CalcActualDrawRectEv @0x758bf4
    auto DestroyCacheRender(); // _ZN5cGame18DestroyCacheRenderEv @0x75b6b4
    auto InitPerfIndicators(); // _ZN5cGame18InitPerfIndicatorsEv @0x755740
    // [dropped: signature failed clang] auto ipcShutdownHandler(sem_t*); // _ZN5cGame18ipcShutdownHandlerEP5sem_t @0x756280
    auto SetInstanceSettings(char const*); // _ZN5cGame19SetInstanceSettingsEPKc @0x75ab10
    // [dropped: signature failed clang] auto CacheOrthoSceneGraph(TDataCacheOrthoScene*, KleiMath::Matrix4<float>, KleiMath::Matrix4<float>, SceneGraphNode*); // _ZN5cGame20CacheOrthoSceneGraphEP20TDataCacheOrthoSceneN8KleiMath7Matrix4IfEES4_P14SceneGraphNode @0x75c24c
    // [dropped: signature failed clang] auto CacheWorldSceneGraph(TDataCacheWorld*, KleiMath::Matrix4<float>, KleiMath::Matrix4<float>, KleiMath::Vector3<float>, QuadTreeNode*); // _ZN5cGame20CacheWorldSceneGraphEP15TDataCacheWorldN8KleiMath7Matrix4IfEES4_NS2_7Vector3IfEEP12QuadTreeNode @0x75b6c0
    auto DeInitPerfIndicators(); // _ZN5cGame20DeInitPerfIndicatorsEv @0x756f34
    auto UnregisterAllPrefabs(); // _ZN5cGame20UnregisterAllPrefabsEv @0x75ade0
    auto AddApplicationMessage(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN5cGame21AddApplicationMessageENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES6_ @0x75a180
    auto InitializeOnMainThread(void*, bool); // _ZN5cGame22InitializeOnMainThreadEPvb @0x7577fc
    auto ProcessApplicationMessages(); // _ZN5cGame26ProcessApplicationMessagesEv @0x8aee8c
    auto ShowAntiAddictionNotification(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN5cGame29ShowAntiAddictionNotificationERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x75b558
    auto ProcessTextInputDismissedEvent(); // _ZN5cGame30ProcessTextInputDismissedEventEv @0x75a734
    auto Stop(); // _ZN5cGame4StopEv @0x759278
    auto Update(float); // _ZN5cGame6UpdateEf @0x75984c
    auto Restart(); // _ZN5cGame7RestartEv @0x75b5fc
    auto AddPrefab(cPrefab*); // _ZN5cGame9AddPrefabEP7cPrefab @0x75b0e4
    auto FocusLost(); // _ZN5cGame9FocusLostEv @0x757550
    auto SetPaused(bool); // _ZN5cGame9SetPausedEb @0x75aa4c
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
struct MultiFileSettings {
    NdkTreeHead tree; // 2.3.1: ~MultiFileSettings 0xaab680: begin@0x0 (0xaab6c4 ldr x20,[x19]), root@0x8 (0xaab69c ldr x1,[x19,#0x8] -> __tree destroy 0xaab6b0), count@0x10 (0xaab694 ldr x8,[x0,#0x10]; 0xaab74c/0xaab750 decrement); GetSettingFile 0xaabacc __tree::find -- std::__ndk1::map<basic_string<char>,SettingFile*>
    PersistentStorage* pPersistentStorage; // 2.3.1: added @0x18 (SetPersistentStorage 0xaabbf4 str x1,[x0,#0x18]; 0xaab828 ldr x1,[x19,#0x18] -> SettingFile::SetPersistentStorage 0xfa46a0)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetPersistentStorage(PersistentStorage*); // _ZN17MultiFileSettings20SetPersistentStorageEP17PersistentStorage @0xaabbf4
    auto Load(char const*, char const*); // _ZN17MultiFileSettings4LoadEPKcS1_ @0xaab76c
    auto Unload(char const*); // _ZN17MultiFileSettings6UnloadEPKc @0xaab900
};

struct SettingFile {
    uint32_t nDataSize; // Load 0x00a9a5f4: stp xzr,xzr,[x0] zeroes 0x00/0x08 (nDataSize+nField_0x04)
    uint32_t nField_0x04; // same stp pair zero @0x00
    uint8_t UNKNOWN_0x08[8]; // zeroed qword (str xzr via stp pair)
    NdkTreeHead mapData; // Load 0x00a9a5f4: stp xzr,x8,[x0,#0x10] with x8=obj+0x20 -> tree {begin@0x10=0, root@0x18=&count, count@0x20=0}
    SettingFile* pList_next; // stp xzr,x9,[x0,#0x28]: next=0; retypeJ-B: intrusive circular list next=0 (stp xzr,x9,[x0,#0x28]); SettingFile* siblings per __tree<...,SettingFile*> sym
    SettingFile* pList_prev; // same stp: prev=obj+0x30 (circular intrusive list self-ref); retypeJ-B: intrusive circular list prev=obj+0x30 self-ref; SettingFile* siblings per __tree<...,SettingFile*> symbols @0x
    SettingFile* pListHead; // stp x9,xzr,[x0,#0x38]: head=obj+0x30; retypeJ-B: circular intrusive sibling list (hint: stp x9,xzr,[x0,#0x38] head=obj+0x30); sibling registration proven by li
    uint8_t UNKNOWN_0x40[11]; // not initialized in inline ctor
    bool bMultiKeyEnabled; // strb w8=1,[x0,#0x4b]
    uint32_t nUnmatched; // str wzr,[x0,#0x4c]
    cStdString strFileName; // strh wzr,[x0,#0x50] (SSO cap/size zero) — 24B libc++ string 0x50..0x67
    PersistentStorage* pPersistentStorage; // str xzr,[x0,#0x68]; SettingFile::SetPersistentStorage (thunk 0x00eacbc0) called with value from parent settings; retypeJ-A
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetPersistentStorage(PersistentStorage*); // _ZN11SettingFile20SetPersistentStorageEP17PersistentStorage @0xa9c684
    auto Set(char const*, char const*, char const*, char const*); // _ZN11SettingFile3SetEPKcS1_S1_S1_ @0xa9bfec
    auto Load(char const*); // _ZN11SettingFile4LoadEPKc @0xa9b744
    auto Save(char const*); // _ZN11SettingFile4SaveEPKc @0xa9bc88
    auto Delete(char const*, char const*); // _ZN11SettingFile6DeleteEPKcS1_ @0xa9c0a8
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct cDontStarveSettings {
    NdkTreeHead settingsMap; // new(0x28) site: [0]=this+8, [8]=0, [0x10]=0 (empty __tree self-ref); MultiFileSettings::GetSettingFile 0x00a9a954 __tree::find((tree*)this); MultiFileSettings::Load 0x00a9a5f4 __emplace_unique_key_args((tree*)this) — map<string,SettingFile*>; node value SettingFile*@node+0x38
    PersistentStorage* pTempStorage; // MultiFileSettings::Load 0x00a9a5f4: ldr x1,[x19,#0x18] passed to SettingFile::SetPersistentStorage; retypeJ-A: SettingFile::SetPersistentStorage(PersistentStorage*) @0x0099aa7c + cDontStarveSettings::SetPersistentStorage 
    PersistentStorage* pPersistentStorage; // cDontStarveSettings::SetPersistentStorage 0x0071cce0: str x1,[x0,#0x20]; retypeJ-A
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SaveAndUnloadTemp(char const*); // _ZN19cDontStarveSettings17SaveAndUnloadTempEPKc @0x71c68c
    auto LoadServerSettings(); // _ZN19cDontStarveSettings18LoadServerSettingsEv @0x71c534
    auto LoadClusterSettings(); // _ZN19cDontStarveSettings19LoadClusterSettingsEv @0x71c414
    auto SetPersistentStorage(PersistentStorage*); // _ZN19cDontStarveSettings20SetPersistentStorageEP17PersistentStorage @0x71cce0
    auto Load(); // _ZN19cDontStarveSettings4LoadEv @0x71c220
    auto LoadTemp(char const*); // _ZN19cDontStarveSettings8LoadTempEPKc @0x71c654
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cNetworkComponent : public cEntityComponent, public cNetworkReplica { // secondary base cNetworkReplica @+0x20 (thunks in its vtable group)
    // (secondary base subobject at +0x20 per RTTI typeinfo)
    uint64_t qwField_0x1b0; // ctor 0x007e4b44 str xzr,[x19,#0x1b0]
    uint16_t wField_0x1b8; // ctor 0x007e4b54 strh wzr,[x19,#0x1b8]
    uint8_t pad_0x1ba[6];
    uint8_t qwRegion_0x1c0[24]; // ctor 0x007e4b4c str x9(-1),[x19,#0x1c0]; 0x007e4b60 str q0,[x19,#0x1c8] (16B GUID-pair const)
    uint8_t qwRegion_0x1d8[24]; // ctor 0x007e4b70 str q0,[x19,#0x1d8] (16B const); 0x007e4b80 str xzr,[x19,#0x1e8]
    BitStream bitStream; // phaseO: ctor 0x007e4b74 bl BitStream ctor 0x009f1620 on this+0x1f0 (was 0x1f8); 0x1f0+0x120=0x310
    uint32_t dwField_0x310; // ctor 0x007e4b78 str wzr,[x19,#0x310]
    uint8_t UNKNOWN_0x314[4]; // phaseO: pad to pool stride 0x318 (Pool<cNetworkComponent> grow 0x00775dfc: mov w8,#0x318)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cNetworkComponent(); // dtor D2 0x7e4c1c / D0 next slot
    virtual __ret PostConstruction(); // _ZN17cNetworkComponent16PostConstructionEv @0x7e4bb4
    virtual __ret GetComponentID() const; // _ZNK17cNetworkComponent14GetComponentIDEv @0x7e687c
    virtual __ret GetComponentName() const; // _ZNK17cNetworkComponent16GetComponentNameEv @0x7e6888
    virtual __ret BuildDebugString(cStringBuilder&) const; // _ZNK17cNetworkComponent16BuildDebugStringER14cStringBuilder @0x7e4fa0
    virtual __ret OnSetEntity(); // _ZN17cNetworkComponent11OnSetEntityEv @0x7e4f90
    virtual __ret OnUserReplicaPostSerializeTick(); // _ZN17cNetworkComponent30OnUserReplicaPostSerializeTickEv @0x7e628c
    virtual __ret GetName() const; // _ZNK17cNetworkComponent7GetNameEv @0x7e6894
    virtual __ret WriteAllocationID(Connection_RM3*, BitStream*) const; // _ZNK17cNetworkComponent17WriteAllocationIDEPN6RakNet14Connection_RM3EPNS0_9BitStreamE @0x7e68a0
    virtual __ret SerializeConstruction(BitStream*, Connection_RM3*); // _ZN17cNetworkComponent21SerializeConstructionEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x7e5ab4
    virtual __ret DeserializeConstruction(BitStream*, Connection_RM3*); // _ZN17cNetworkComponent23DeserializeConstructionEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x7e5b78
    virtual __ret Serialize(SerializeParameters*); // _ZN17cNetworkComponent9SerializeEPN6RakNet19SerializeParametersE @0x7e5210
    virtual __ret Deserialize(DeserializeParameters*); // _ZN17cNetworkComponent11DeserializeEPN6RakNet21DeserializeParametersE @0x7e5694
    virtual __ret DeallocReplica(Connection_RM3*); // _ZN17cNetworkComponent14DeallocReplicaEPN6RakNet14Connection_RM3E @0x7e5b88
    virtual __ret QueryDestruction(Connection_RM3*, ReplicaManager3*); // _ZN17cNetworkComponent16QueryDestructionEPN6RakNet14Connection_RM3EPNS0_15ReplicaManager3E @0x7e643c
    virtual __ret QueryConstruction(Connection_RM3*, ReplicaManager3*); // _ZN17cNetworkComponent17QueryConstructionEPN6RakNet14Connection_RM3EPNS0_15ReplicaManager3E @0x7e5c00
    virtual __ret QueryRemoteConstruction(Connection_RM3*); // _ZN17cNetworkComponent23QueryRemoteConstructionEPN6RakNet14Connection_RM3E @0x7e5df8
    virtual __ret QueryRelayDestruction(Connection_RM3*) const; // _ZNK17cNetworkComponent21QueryRelayDestructionEPN6RakNet14Connection_RM3E @0x7e6854
    virtual __ret QuerySerialization(Connection_RM3*); // _ZN17cNetworkComponent18QuerySerializationEPN6RakNet14Connection_RM3E @0x7e5e44
    virtual __ret QueryActionOnPopConnection(Connection_RM3*) const; // _ZNK17cNetworkComponent26QueryActionOnPopConnectionEPN6RakNet14Connection_RM3E @0x7e5e9c
    virtual __ret SerializeConstructionRequestAccepted(BitStream*, Connection_RM3*); // _ZN17cNetworkComponent36SerializeConstructionRequestAcceptedEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x7e68f8
    virtual __ret DeserializeConstructionRequestAccepted(BitStream*, Connection_RM3*); // _ZN17cNetworkComponent38DeserializeConstructionRequestAcceptedEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x7e6904
    virtual __ret SerializeConstructionRequestRejected(BitStream*, Connection_RM3*); // _ZN17cNetworkComponent36SerializeConstructionRequestRejectedEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x7e6910
    virtual __ret DeserializeConstructionRequestRejected(BitStream*, Connection_RM3*); // _ZN17cNetworkComponent38DeserializeConstructionRequestRejectedEPN6RakNet9BitStreamEPNS0_14Connection_RM3E @0x7e691c
    virtual __ret OnPoppedConnection(Connection_RM3*); // _ZN17cNetworkComponent18OnPoppedConnectionEPN6RakNet14Connection_RM3E @0x7e6928
    virtual __ret StopTracking(RakNetGUID const&); // _ZN17cNetworkComponent12StopTrackingERKN6RakNet10RakNetGUIDE @0x7e5e94
    virtual __ret IsRetired(); // _ZN17cNetworkComponent9IsRetiredEv @0x7e6588
    // secondary vtable group v0g1 @0xec9d10 (offset-to-top -32, 42 slots — thunks; inherited)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN17cNetworkComponent11ComponentIDEv @0x7e4afc
    auto RegisterLua(lua_State*); // _ZN17cNetworkComponent11RegisterLuaEP9lua_State @0x7e73b4
    auto ComponentWallUpdate(float, cEntityManager*); // _ZN17cNetworkComponent19ComponentWallUpdateEfP14cEntityManager @0x7e65a0
    auto SetClassifiedTarget(RakNetGUID const&); // _ZN17cNetworkComponent19SetClassifiedTargetERKN6RakNet10RakNetGUIDE @0x7e5e30
    auto DoSeamlessPlayerSwap(RakNetGUID const&); // _ZN17cNetworkComponent20DoSeamlessPlayerSwapERKN6RakNet10RakNetGUIDE @0x7e5eec
    auto SetNetworkSleepingFlag(bool, unsigned long); // _ZN17cNetworkComponent22SetNetworkSleepingFlagEbm @0x7e609c
    auto SetAllNetworkSleepingFlags(bool, unsigned long); // _ZN17cNetworkComponent26SetAllNetworkSleepingFlagsEbm @0x7e4be0
    auto SetOwner(RakNetGUID const&); // _ZN17cNetworkComponent8SetOwnerERKN6RakNet10RakNetGUIDE @0x7e4d48
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct cPrefab {
    cHashedString name; // ctor str wzr,[x0] @0x008a0c58; SetName via PLT 0x00ea0f40 (hash-only write, 4B — Phase A/B cHashedString arm64 = 4B)
    uint8_t UNKNOWN_0x04[4]; // alignment padding; never written by ctor/AddAsset/AddDep
    NdkVector vecAssets; // AddAsset 0x008847a0: begin=[0x08], end=[0x10], cap=[0x18]; elements 0x10 {u32 assetType enum (const table cmp), cHashedString name (via 0x00ea0f40→[sp]), float param s8, u32 -1}; ctor zeroes 0x08-0x18
    uint32_t nFlags_0x20; // ctor 0x008a0c68: str wzr,[x20,#0x20]
    uint8_t UNKNOWN_0x24[4]; // padding (untouched)
    cGame* pGame; // ctor 0x008a0c74: stp x23,[x20,#0x28] with x23=[x21+8]+0xb8 (engine ptr param); retypeJ-D
    NdkVector vecDeps; // AddDep 0x0088466c: vector @this+0x30 ([0x38]/[0x40] begin/end, insert 0x00e95320(this+0x30)); elements cStdString 0x18; dtor 0x008845f0-0x0088463c walks [0x30]/[0x38] freeing [elem+0x10]
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto AddPrefDep(char const*); // _ZN7cPrefab10AddPrefDepEPKc @0x88466c
    auto Load(); // _ZN7cPrefab4LoadEv @0x8852c0
    auto Unload(bool); // _ZN7cPrefab6UnloadEb @0x8853a8
    auto AddAsset(char const*, char const*, float); // _ZN7cPrefab8AddAssetEPKcS1_f @0x8847a0
    auto LoadAsset(sPrefabAsset&, bool); // _ZN7cPrefab9LoadAssetER12sPrefabAssetb @0x884a54
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cHashedStringLookup : public cSingleton<cHashedStringLookup> {
    Mutex criticalSection; // ctor: CriticalSection::CriticalSection((CriticalSection*)&this->criticalSection) — 48B (S0 primitive)
    NdkVector lookupVec; // ctor: begin/end/cap = 0 then new(480000) buffer, cap=buf+480000
    char* pStringPool; // ctor: pStringPool = operator_new(0x300000)
    char* pStringPoolEnd; // ctor: pStringPoolEnd = same pool ptr
    uint32_t nStringPoolSize; // ctor: nStringPoolSize = 0x300000; new(0x68) @Startup 0x0070f50c confirms total size
    uint8_t pad_0x64[4]; // tail pad to 0x68 (new(0x68) Startup)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cHashedStringLookup(); // dtor D2 0xa9897c / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto GetStringValue(unsigned int); // _ZN19cHashedStringLookup14GetStringValueEj @0xa987b8
    auto SetStringValue(unsigned int, char const*, bool); // _ZN19cHashedStringLookup14SetStringValueEjPKcb @0xa984f0
};

// ---------------------------------------------------------------------------
// UI / Widgets / Screens
// ---------------------------------------------------------------------------
struct cInputTextEvent : public cGameEvent {
    uint8_t pad_0x0c[4]; // 2.3.1: 4B alignment pad (baseline placed sText at +0x0c) // 2.3.1: unverified
    cStdString sText; // 0x10: libc++ SSO 24B string -- 0x757cac add x22,x10,#0x10, 0x757ce0 strb w8,[sp,#0x10], 0x757d04 stp x21,x0,[sp,#0x18]; D0 0x75c430/0x75c440 read +0x10/+0x20
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cInputTextEvent(); // dtor D1 0x757f50 / D0 0x75c418 next slot
};

struct cLineEditor {
    char pSBuffer[1000]; // memset(this,0,0x3ec) covers buffer + cursor
    uint32_t nCursorPos; // within memset range; baseline offset kept
    uint32_t nLength; // str d0(0),[this+0x3ec] covers 0x3ec..0x3f3; ctor sets nLength=0
    uint32_t nHistoryCount; // ctor sets nHistoryCount=0 (same d0 store)
    bool fInsertMode; // strb w8(1),[x19,#0x3f4] => fInsertMode=true
    uint8_t UNKNOWN_0x3f5[3]; // pad
    NdkVector pVecHistory; // x8=this+0x3f8: str q0,[x8] zeroes begin/end 0x3f8/0x400, str xzr,[x8,#0x10] zeroes cap 0x408
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto PushHistory(); // _ZN11cLineEditor11PushHistoryEv @0xa960f4
    auto InsertString(char const*); // _ZN11cLineEditor12InsertStringEPKc @0xa95ff0
    auto InsertCharacter(char); // _ZN11cLineEditor15InsertCharacterEc @0xa95f44
    auto SetString(char const*); // _ZN11cLineEditor9SetStringEPKc @0xa95ef4
};

struct DontStarveInputHandler : public InputHandler {
    void* pStateObj; // 0x08: 0x77b284 strb wzr,[x21,#0x8] only proves the first byte is writable, no pointer-width or semantic evidence -- baseline name kept, semantics LOW // 2.3.1: unverified
    uint8_t UNKNOWN_0x10[16]; // 0x10..0x1f: ctor writes 0x18 only (0x77b094 str xzr,[x19,#0x18]!); +0x10..+0x17 have no access // 2.3.1: unverified
    uint8_t pad_0x20[16]; // 0x20..0x2f: 0x77b080 stp xzr,xzr,[x0,#0x20] (all zero)
    uint8_t pad_0x30[8]; // 0x30..0x37: gap between pad_0x20 and pMInitVec(+0x38); report lists no member here // 2.3.1: pad unverified
    uint8_t pMInitVec[8]; // 0x38..0x3f: 2.3.1 resized 16->8 -- 0x77b0bc str x8,[x0,#0x38]; +0x40 holds the 8B pInputManager
    IInputManager* pInputManager; // 0x40: 0x77b0c4 ldr x10,[x1,#0x1a8] + 0x77b108 stp x10,x11,[x0,#0x40]; 0x77b100 passes it to ControlMapper::ControlMapper (Input::IInputManager*, 0x7888ac); Update 0x781ecc reads it and calls through its vptr (2.3.1)
    cEventDispatcher* pGameEventDispatcher; // 0x48: 0x77b108 stp high half (x11 = *(game+0x1f0)); direct dispatch consumed by OnInputEvent at 0x783514 (ldr) and 0x783528 (bl 0xf8da70), listener slot 2 called at 0x757e80
    uint8_t UNKNOWN_0x50[16]; // 0x50..0x5f: 0x77b0dc stp xzr,xzr,[x0,#0x50] (all zero)
    uint32_t pControlSentinels[16]; // 0x60..0x9f: 0x77b0c8 stp q1,q1,[x0,#0x60] + 0x77b10c stp q1,q1,[x0,#0x80], q1 = mvni v1.4S,#0x1 => 16 dwords of 0xfffffffe
    NdkVector pVecControls; // 0xa0: 0x77b0e0 str xzr,[x22,#0xa0]!; 0x77b2ec stp x25,x20,[x21,#0xa0]; 0x77b2f0 str x19,[x21,#0xb0]
    NdkTreeHead pControlMapTree; // 0xb8: 0x77b0ec str x23,[x20,#0xb8]! (x23 = this+0xc0); 0x77b0f0 str xzr,[x0,#0xc8] count
    uint8_t UNKNOWN_0xd0[512]; // 0xd0..0x2cf: sparse zero-init only (0x77b0d0/d4/d8, 0x77b0f4/f8/fc), next anchor +0x2d0 // 2.3.1: unverified
    ControlMapper oControlMapper; // 0x2d0: 0x77b0b4 add x25,x0,#0x2d0; 0x77b110 mov x0,x25; 0x77b114 bl 0x00f8e3f0(->0x7888ac)
    Mutex criticalSection; // 0x338: 0x77b118 add x0,x21,#0x338; CriticalSection ctor at 0x77b128; next member +0x368
    NdkVector pVecQueuedEvents; // 0x368: 0x77b130 add x10,x21,#0x368; 0x77b148 str xzr,[x10,#0x10]; 0x77b150 str q0,[x10]
    cGame* pGame; // 0x380: 0x77b140 str x24,[x21,#0x380] (x24 = ctor param cGame*)
    bool bField_0x388; // 0x388: 0x77b144 strb wzr,[x21,#0x388]
    uint8_t pad_0x389[3]; // 0x389..0x38b: merge gap-fill // 2.3.1: unverified
    uint32_t pSentinelTail[2]; // 0x38c..0x393: 0x77b138 add x8,x21,#0x38c; 0x77b154 str d1 (0xffffffffffffffff = two -1 dwords)
    uint8_t UNKNOWN_0x394[4]; // 0x394..0x397: tail pad // 2.3.1: unverified
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~DontStarveInputHandler(); // dtor D1 0x7814a4 / D0 0x781790 next slot
    virtual __ret Clear(); // _ZN22DontStarveInputHandler5ClearEv @0x7835dc
    virtual __ret Update(); // _ZN22DontStarveInputHandler6UpdateEv @0x7836b0
    virtual __ret GetPosition() const override; // _ZNK22DontStarveInputHandler11GetPositionEv @0x784310
    virtual __ret GetAnalogControlValue(unsigned int) const override; // _ZNK22DontStarveInputHandler21GetAnalogControlValueEj @0x7843c0
    virtual __ret GetDigitalControlValue(unsigned int) const override; // _ZNK22DontStarveInputHandler22GetDigitalControlValueEj @0x784384
    virtual __ret DEV_GetKeyState(Input::Key) const override; // _ZNK22DontStarveInputHandler15DEV_GetKeyStateEN5Input3KeyE @0x782a5c
    virtual __ret DEV_GetMouseButtonState(Input::MouseButton) const override; // _ZNK22DontStarveInputHandler23DEV_GetMouseButtonStateEN5Input11MouseButtonE @0x782af0
    virtual __ret DEV_GetMouseButtonPressed(Input::MouseButton) const override; // _ZNK22DontStarveInputHandler25DEV_GetMouseButtonPressedEN5Input11MouseButtonE @0x782b74
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto IsPasteKey(int); // _ZN22DontStarveInputHandler10IsPasteKeyEi @0x784f1c
    auto MapControl(unsigned int, unsigned int); // _ZN22DontStarveInputHandler10MapControlEjj @0x786740
    auto FindControl(unsigned int); // _ZN22DontStarveInputHandler11FindControlEj @0x78431c
    auto LoadMapping(Input_IInputDevice*, BinaryBufferReader&); // _ZN22DontStarveInputHandler11LoadMappingEPN5Input12IInputDeviceER18BinaryBufferReader @0x7871b4
    auto LoadMapping(unsigned long&, BinaryBufferReader&); // _ZN22DontStarveInputHandler11LoadMappingERmR18BinaryBufferReader @0x787078
    auto RegisterLua(lua_State*); // _ZN22DontStarveInputHandler11RegisterLuaEP9lua_State @0x7830c0
    auto RegisterSim(cSimulation*); // _ZN22DontStarveInputHandler11RegisterSimEP11cSimulation @0x783174
    auto SaveMapping(unsigned int, unsigned long&, BinaryBufferWriter&); // _ZN22DontStarveInputHandler11SaveMappingEjRmR18BinaryBufferWriter @0x7872a8
    auto SaveMapping(unsigned int, Input_DeviceType&, BinaryBufferWriter&); // _ZN22DontStarveInputHandler11SaveMappingEjRN5Input10DeviceTypeER18BinaryBufferWriter @0x787348
    auto AddVibration(unsigned int, double, double, bool); // _ZN22DontStarveInputHandler12AddVibrationEjddb @0x789488
    auto EnableDevice(unsigned int, bool); // _ZN22DontStarveInputHandler12EnableDeviceEjb @0x785478
    auto OnInputEvent(Input_Event const&); // _ZN22DontStarveInputHandler12OnInputEventERKN5Input5EventE @0x784590
    auto UnMapControl(unsigned int, unsigned int); // _ZN22DontStarveInputHandler12UnMapControlEjj @0x786aec
    auto CancelMapping(); // _ZN22DontStarveInputHandler13CancelMappingEv @0x786a28
    auto ClearDevices(); // _ZN22DontStarveInputHandler13ControlMapper12ClearDevicesEv @0x789f7c
    auto ClearMapping(); // _ZN22DontStarveInputHandler13ControlMapper12ClearMappingEv @0x784144
    auto ResetToCurrent(); // _ZN22DontStarveInputHandler13ControlMapper14ResetToCurrentEv @0x785a28
    auto ResetToDefault(); // _ZN22DontStarveInputHandler13ControlMapper14ResetToDefaultEv @0x785c2c
    auto OnControlMapped(Input_BaseInput const*); // _ZN22DontStarveInputHandler13ControlMapper15OnControlMappedEPKN5Input9BaseInputE @0x789ed8
    auto DoOnControlMapped(Input_BaseInput const*); // _ZN22DontStarveInputHandler13ControlMapper17DoOnControlMappedEPKN5Input9BaseInputE @0x78a304
    auto Map(unsigned int, Control const&); // _ZN22DontStarveInputHandler13ControlMapper3MapEjRKNS_7ControlE @0x78684c
    auto Init(); // _ZN22DontStarveInputHandler13ControlMapper4InitEv @0x7855e8
    auto Quit(); // _ZN22DontStarveInputHandler13ControlMapper4QuitEv @0x78584c
    auto Apply(); // _ZN22DontStarveInputHandler13ControlMapper5ApplyEv @0x785e34
    auto UnMap(unsigned int, Control const&); // _ZN22DontStarveInputHandler13ControlMapper5UnMapEjRKNS_7ControlE @0x786bfc
    auto Cancel(); // _ZN22DontStarveInputHandler13ControlMapper6CancelEv @0x786a90
    auto ForceMap(unsigned int, Control const&, Input_BaseInput const*); // _ZN22DontStarveInputHandler13ControlMapper8ForceMapEjRKNS_7ControlEPKN5Input9BaseInputE @0x786590
    auto StopVibration(); // _ZN22DontStarveInputHandler13StopVibrationEv @0x78975c
    auto UnregisterSim(cSimulation*); // _ZN22DontStarveInputHandler13UnregisterSimEP11cSimulation @0x7834ac
    auto DispatchEvents(); // _ZN22DontStarveInputHandler14DispatchEventsEv @0x784174
    auto GetDeviceIndex(unsigned int); // _ZN22DontStarveInputHandler14GetDeviceIndexEj @0x78555c
    auto EnableVibration(bool); // _ZN22DontStarveInputHandler15EnableVibrationEb @0x789874
    auto OnLoginComplete(bool, unsigned int); // _ZN22DontStarveInputHandler15OnLoginCompleteEbj @0x7842f8
    auto QueueInputEvent(Input_Event const&); // _ZN22DontStarveInputHandler15QueueInputEventERKN5Input5EventE @0x782b34
    auto RemoveVibration(unsigned int); // _ZN22DontStarveInputHandler15RemoveVibrationEj @0x789630
    auto FlushLatestInput(); // _ZN22DontStarveInputHandler16FlushLatestInputEv @0x7873ec
    auto CopyControlMapping(unsigned int, unsigned int, unsigned int); // _ZN22DontStarveInputHandler18CopyControlMappingEjjj @0x7862b8
    auto ResetMouseLocation(); // _ZN22DontStarveInputHandler18ResetMouseLocationEv @0x78999c
    auto ApplyControlMapping(); // _ZN22DontStarveInputHandler19ApplyControlMappingEv @0x785d04
    auto StopMappingControls(); // _ZN22DontStarveInputHandler19StopMappingControlsEv @0x7857ac
    auto VerifyLoginComplete(); // _ZN22DontStarveInputHandler19VerifyLoginCompleteEv @0x784230
    auto StartMappingControls(); // _ZN22DontStarveInputHandler20StartMappingControlsEv @0x7855e0
    auto UpdateVirtualKeyboard(unsigned int); // _ZN22DontStarveInputHandler21UpdateVirtualKeyboardEj @0x789ba4
    auto ReleaseVirtualKeyboard(unsigned int); // _ZN22DontStarveInputHandler22ReleaseVirtualKeyboardEj @0x789b64
    auto GetVirtualKeyboardHeight(unsigned int); // _ZN22DontStarveInputHandler24GetVirtualKeyboardHeightEj @0x789c8c
    auto GetVirtualKeyboardString(unsigned int, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&); // _ZN22DontStarveInputHandler24GetVirtualKeyboardStringEjRNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x789be4
    auto SetVirtualKeyboardString(unsigned int, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN22DontStarveInputHandler24SetVirtualKeyboardStringEjRKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x789c38
    auto LoadCurrentControlMapping(); // _ZN22DontStarveInputHandler25LoadCurrentControlMappingEv @0x7858ec
    auto LoadDefaultControlMapping(); // _ZN22DontStarveInputHandler25LoadDefaultControlMappingEv @0x785afc
    auto SetAnalogControlFromInput(Control&); // _ZN22DontStarveInputHandler25SetAnalogControlFromInputERNS_7ControlE @0x783fe0
    auto SetDigitalControlFromInput(Control&); // _ZN22DontStarveInputHandler26SetDigitalControlFromInputERNS_7ControlE @0x783ed8
    auto UpdateForSecondPlayerRegistration(); // _ZN22DontStarveInputHandler33UpdateForSecondPlayerRegistrationEv @0x78422c
    auto FlushInput(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy10FlushInputEP9lua_State @0x78ce14
    auto MapControl(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy10MapControlEP9lua_State @0x78b910
    auto AddVibration(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy12AddVibrationEP9lua_State @0x78cf64
    auto LoadControls(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy12LoadControlsEP9lua_State @0x78c01c
    auto LogUserAsync(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy12LogUserAsyncEP9lua_State @0x78d8b4
    auto SaveControls(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy12SaveControlsEP9lua_State @0x78c3e4
    auto UnMapControl(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy12UnMapControlEP9lua_State @0x78ba68
    auto CancelMapping(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy13CancelMappingEP9lua_State @0x78b9b0
    auto StopVibration(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy13StopVibrationEP9lua_State @0x78d0c0
    auto GetOSCursorPos(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy14GetOSCursorPosEP9lua_State @0x78d29c
    auto RegisterPlayer(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy14RegisterPlayerEP9lua_State @0x78dcc4
    auto SetOSCursorPos(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy14SetOSCursorPosEP9lua_State @0x78d21c
    auto EnableVibration(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy15EnableVibrationEP9lua_State @0x78d148
    auto RemoveVibration(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy15RemoveVibrationEP9lua_State @0x78d03c
    auto SetCursorVisible(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy16SetCursorVisibleEP9lua_State @0x78d1d4
    auto EnableInputDevice(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy17EnableInputDeviceEP9lua_State @0x78b408
    auto GetUserController(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy17GetUserControllerEP9lua_State @0x78dadc
    auto HasMappingChanged(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy17HasMappingChangedEP9lua_State @0x78bb14
    auto IsMainUserChanged(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy17IsMainUserChangedEP9lua_State @0x78dee0
    auto SetUserController(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy17SetUserControllerEP9lua_State @0x78da68
    auto CopyControlMapping(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy18CopyControlMappingEP9lua_State @0x78b850
    auto GetInputDeviceName(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy18GetInputDeviceNameEP9lua_State @0x78a6c8
    auto GetInputDeviceType(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy18GetInputDeviceTypeEP9lua_State @0x78a7f8
    auto IsMainUserLoggedIn(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy18IsMainUserLoggedInEP9lua_State @0x78dd74
    auto ApplyControlMapping(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy19ApplyControlMappingEP9lua_State @0x78bf20
    auto GetInputDeviceCount(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy19GetInputDeviceCountEP9lua_State @0x78a58c
    auto GetLocalizedControl(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy19GetLocalizedControlEP9lua_State @0x78b69c
    auto LoadConsoleControls(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy19LoadConsoleControlsEP9lua_State @0x78c72c
    auto OpenVirtualKeyboard(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy19OpenVirtualKeyboardEP9lua_State @0x78d348
    auto SaveConsoleControls(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy19SaveConsoleControlsEP9lua_State @0x78cac8
    auto StopMappingControls(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy19StopMappingControlsEP9lua_State @0x78b5ac
    auto CloseVirtualKeyboard(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy20CloseVirtualKeyboardEP9lua_State @0x78d3b4
    auto IsInputDeviceEnabled(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy20IsInputDeviceEnabledEP9lua_State @0x78b2dc
    auto StartMappingControls(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy20StartMappingControlsEP9lua_State @0x78b538
    auto GetPlayerGamertagById(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy21GetPlayerGamertagByIdEP9lua_State @0x78df40
    auto IsAnyControllerActive(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy21IsAnyControllerActiveEP9lua_State @0x78ab50
    auto LogSecondaryUserAsync(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy21LogSecondaryUserAsyncEP9lua_State @0x78d9c4
    auto UpdateVirtualKeyboard(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy21UpdateVirtualKeyboardEP9lua_State @0x78d520
    auto AcquireVirtualKeyboard(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy22AcquireVirtualKeyboardEP9lua_State @0x78d3bc
    auto IsInputDeviceConnected(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy22IsInputDeviceConnectedEP9lua_State @0x78b1b4
    auto IsSecondaryUserChanged(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy22IsSecondaryUserChangedEP9lua_State @0x78df00
    auto ReleaseVirtualKeyboard(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy22ReleaseVirtualKeyboardEP9lua_State @0x78d4d0
    auto IsSecondaryUserLoggedIn(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy23IsSecondaryUserLoggedInEP9lua_State @0x78de14
    auto RegisterSecondaryPlayer(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy23RegisterSecondaryPlayerEP9lua_State @0x78dccc
    auto GetVirtualKeyboardHeight(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy24GetVirtualKeyboardHeightEP9lua_State @0x78d7d0
    auto GetVirtualKeyboardString(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy24GetVirtualKeyboardStringEP9lua_State @0x78d5a4
    auto IsAnyControllerConnected(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy24IsAnyControllerConnectedEP9lua_State @0x78ad7c
    auto SetVirtualKeyboardString(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy24SetVirtualKeyboardStringEP9lua_State @0x78d68c
    auto IsAnyInputDeviceConnected(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy25IsAnyInputDeviceConnectedEP9lua_State @0x78af94
    auto IsMainControllerConnected(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy25IsMainControllerConnectedEP9lua_State @0x78dcd4
    auto LoadCurrentControlMapping(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy25LoadCurrentControlMappingEP9lua_State @0x78bd28
    auto LoadDefaultControlMapping(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy25LoadDefaultControlMappingEP9lua_State @0x78be24
    auto GetSecondaryUserController(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy26GetSecondaryUserControllerEP9lua_State @0x78dc4c
    auto SetSecondaryUserController(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy26SetSecondaryUserControllerEP9lua_State @0x78dbcc
    auto GetLastActiveControllerIndex(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy28GetLastActiveControllerIndexEP9lua_State @0x78a924
    auto GetControllerWithActiveButton(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy29GetControllerWithActiveButtonEP9lua_State @0x78d9cc
    auto IsSecondaryControllerConnected(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy30IsSecondaryControllerConnectedEP9lua_State @0x78dd14
    auto AreMainAndSecondaryUsersDifferent(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy33AreMainAndSecondaryUsersDifferentEP9lua_State @0x78df20
    auto EnableInputForSecondPlayerRegistration(lua_State*); // _ZN22DontStarveInputHandler8LuaProxy38EnableInputForSecondPlayerRegistrationEP9lua_State @0x78d854
    auto Register(lua_State*, DontStarveInputHandler*); // _ZN22DontStarveInputHandler8LuaProxy8RegisterEP9lua_StatePS_ @0x78311c
    // [dropped: signature failed clang] auto IsKeyDown(Input_Key); // _ZN22DontStarveInputHandler9IsKeyDownEN5Input3KeyE @0x784f10
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct MapComponentBase : public cEntityComponent, public cBBoxProvider, public SceneGraphNode { // secondary base cBBoxProvider @+0x20 (thunks in its vtable group) // secondary base SceneGraphNode @+0x28 (thunks in its vtable group)
    // (secondary base subobject at +0x20 per RTTI typeinfo)
    // (secondary base subobject at +0x28 per RTTI typeinfo)
    uint64_t UNKNOWN_0xE0[4]; // ctor 0x007c4eec stp q1,q1,[x19,#0xe0] zero 0xe0-0xff; 8-aligned: first member after SGN dsize 0xdc -> 0xe0
    uint32_t nField_0x100; // ctor 0x007c4ef8 str wzr,[x19,#0x100]
    float flBounds_0x104[6]; // ctor 0x007c4ef0 str q0(const 0x49c9c0),[0x104]; 0x007c4f0c str d0(FLT_MAX pair),[0x114] — AABB min/max
    uint8_t UNKNOWN_0x11C[4]; // untouched pad
    uint8_t UNKNOWN_0x120[44]; // ctor 0x007c4f20-0x007c4f2c q1 zeros (stp q1,q1 + stur q1,[+0x1c])
    uint8_t UNKNOWN_0x14C[4]; // untouched pad
    uint64_t nField_0x150; // ctor 0x007c4f50 str xzr,[x19,#0x150]
    NdkVector pVecRenderLayers; // phaseO: ctor 0x007c4f20 stp q1,q1,[x9=x19+0x158] — vec@0x158 (region 0x158-0x187 zeroed in one pass); name from baseline
    NdkVector pVecTiles; // phaseO: vec@0x170; ctor 0x007c4f24 str q1,[x9,#0x20=0x178]
    NdkTreeHead mapTileCountTree; // ctor 0x007c4f3c stp x8(x19+0x190),xzr,[x19,#0x188] __tree self-ref (beginNode=&root@0x190); count@0x198 zeroed
    uint64_t UNKNOWN_0x1A0; // ctor 0x007c4f08 stp xzr,xzr,[x19,#0x198] covers [0x1a0]
    uint64_t nField_0x1A8; // ctor 0x007c4f14 str xzr,[x19,#0x1a8]
    uint8_t UNKNOWN_0x1B0[8]; // untouched
    void* pBucketArray_0x1B8; // ctor 0x007c4f54 stp x9(&eastl::gpEmptyBucketArray),x8(1),[x19,#0x1b8]
    uint32_t nField_0x1C0; // same stp: value 1 (eastl hash container header)
    uint8_t UNKNOWN_0x1C4[4]; // untouched pad
    float flField_0x1C8[2]; // ctor 0x007c4f48 str d0(const {1.0f,2.0f}),[x19,#0x1c8]
    uint32_t nField_0x1D0; // ctor 0x007c4f4c str wzr,[x19,#0x1d0]
    uint8_t UNKNOWN_0x1D4[4]; // phaseO: dsize tail — MapComponent ctor 0x007c2558 add x20,x0,#0x1d8 places first derived member at 0x1d8; MapComponentBase true size 0x1d8 (old 0x1f8 had 0x20 phantom tail)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~MapComponentBase(); // dtor D2 0x7c5054 / D0 next slot
    virtual __ret GetComponentID() const = 0; // __cxa_pure_virtual @0x100000; signature from sibling vtable __ret GetComponentID() const
    virtual __ret OnPrefabConstructorComplete(); // _ZN16MapComponentBase27OnPrefabConstructorCompleteEv @0x7c5ae8
    virtual __ret GetComponentName() const = 0; // __cxa_pure_virtual @0x100000; signature from sibling vtable __ret GetComponentName() const
    virtual __ret GetLocalBBox() const; // _ZNK16MapComponentBase12GetLocalBBoxEv @0x7c4b98
    virtual __ret RayTest(bool, KleiMath::Vector2<float> const&, KleiMath::Vector3<float>&) const; // _ZNK16MapComponentBase7RayTestEbRKN8KleiMath7Vector2IfEERNS0_7Vector3IfEE @0x7c5b7c
    virtual __ret GetCullRadius() const; // _ZNK16MapComponentBase13GetCullRadiusEv @0x7c5f7c
    virtual __ret CalculateAABB(KleiMath::Matrix4 const&, KleiMath::Matrix4 const&) const; // slot 23 _ZNK16MapComponentBase13CalculateAABBERKN8KleiMath7Matrix4IfEES4_ @0x7b7d68
    // secondary vtable group v0g1 @0xec8dd8 (offset-to-top -32, 5 slots — thunks; inherited)
    // secondary vtable group v0g2 @0xec8e10 (offset-to-top -40, 16 slots — thunks; inherited)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto RebuildLayer(int, int, unsigned short, GameRenderer*); // _ZN16MapComponentBase12RebuildLayerEiitP12GameRenderer @0x7c5388
    auto ResetVisited(); // _ZN16MapComponentBase12ResetVisitedEv @0x7c6928
    auto RebuildLayers(unsigned short, unsigned short, KleiMath::Vector2<int> const&); // _ZN16MapComponentBase13RebuildLayersEttRKN8KleiMath7Vector2IiEE @0x7c56dc
    auto SetTileNodeId(int, int, unsigned short const&); // _ZN16MapComponentBase13SetTileNodeIdEiiRKt @0x7c618c
    auto AddRenderLayer(unsigned int); // _ZN16MapComponentBase14AddRenderLayerEj @0x7c6a8c
    auto GetTileAtPoint(KleiMath::Vector3<float> const&); // _ZN16MapComponentBase14GetTileAtPointERKN8KleiMath7Vector3IfEE @0x7c6800
    auto SetOverlayLerp(float); // _ZN16MapComponentBase14SetOverlayLerpEf @0x7c6ba8
    auto SetOverlayTexture(char const*); // _ZN16MapComponentBase17SetOverlayTextureEPKc @0x7c6ba0
    auto CalcTotalSeeableTiles(); // _ZN16MapComponentBase21CalcTotalSeeableTilesEv @0x7c75e4
    auto GetRandomPointsForSite(KleiMath::Vector2<float>&, std::__ndk1::vector<KleiMath::Vector2<float>, std::__ndk1::allocator<KleiMath::Vector2<float> > >&, int); // _ZN16MapComponentBase22GetRandomPointsForSiteERN8KleiMath7Vector2IfEERNSt6__ndk16vectorIS2_NS4_9allocatorIS2_EEEEi @0x7c6c5c
    auto RepopulateNodeIdTileMap(unsigned short, KleiMath::Vector2<float>&, std::__ndk1::vector<KleiMath::Vector2<float>, std::__ndk1::allocator<KleiMath::Vector2<float> > >&, float, float); // _ZN16MapComponentBase23RepopulateNodeIdTileMapEtRN8KleiMath7Vector2IfEERNSt6__ndk16vectorIS2_NS4_9allocatorIS2_EEEEff @0x7c6208
    auto GetMapLayerRenderDataForTile(unsigned short); // _ZN16MapComponentBase28GetMapLayerRenderDataForTileEt @0x7c5528
    auto SetSize(unsigned int, unsigned int); // _ZN16MapComponentBase7SetSizeEjj @0x7c5db4
    auto VisitTile(int, int); // _ZN16MapComponentBase9VisitTileEii @0x7c6878
};

struct MapComponent : public MapComponentBase {
    float flField_0x1D8[12]; // 0x1d8; ctor 0x7b3710 fmov v0.4S,#0x3f800000; stp q0,q0,[x20]; str q0,[x20,#0x20] (0x1d8-0x207)
    SceneGraphNode* pSceneNode_0x208; // 0x208; OnSetEntity 0x7b392c str x20(new(0xc0) SGN-derived),[x19,#0x208] @0x7b39d4
    SceneGraphNode* pSceneNode_0x210; // 0x210; OnSetEntity 0x7b3a20 str x20 (same SGN-derived allocation)
    uint8_t bField_0x218; // 0x218; ctor 0x7b3718 strb wzr
    uint8_t UNKNOWN_0x219[7]; // 0x219; pad, no write
    uint8_t UNKNOWN_0x220[8]; // 0x220; ctor 0x7b3760 str q0
    MapRenderer* pMapRenderer_0x228; // 0x228; OnSetEntity 0x7b3ad0 str x20(new(0x38)+MapRenderer ctor)
    uint8_t UNKNOWN_0x230[24]; // 0x230; 2.3.1: unverified - ctor 0x7b3754 clears 32B, runtime pointer +0x248 overlaps
    void* pField_0x248; // 0x248; OnSetEntity 0x7b3a70 str x20(new(0x1d8) obj)
    uint8_t UNKNOWN_0x250[10]; // 0x250; 2.3.1: unverified - ctor 0x7b3758 clears +0x24a..+0x259, no 10B member evidence
    uint16_t nField_0x25A; // 0x25a; ctor 0x7b3778 str w10(0x00800020),[this+0x25a]
    uint16_t UNKNOWN_0x25C; // 0x25c; high half of the 0x25a store
    uint16_t UNKNOWN_0x25E; // 0x25e; pad, no write
    float flOverlayScale; // 0x260; ctor 0x7b3768 str x9(0x0101_0000_40400000) low dword 0x40400000=3.0f
    uint32_t nField_0x264; // 0x264; high dword 0x01010000 of the same store
    // --- virtuals (vtable slot order; Phase H) ---
    // 2.3.1: derived table 0xfc2cc8 appends 5 slots over MapComponentBase
    //        (0xfc2d98-0xfc2db8; targets 0x7b5028/0x7b5d64/0x7b5c54/0x7b5c68/0x7b5d6c).
    virtual __ret SetTile(int, int, unsigned short); // 0x7b5028
    virtual __ret RendersAlpha() const; // 0x7b5d64
    virtual __ret DoCacheForRender(KleiMath::Matrix4 const&, std::__ndk1::vector<TDataCacheSceneNode*, std::__ndk1::allocator<TDataCacheSceneNode*> >&) const; // 0x7b5c54
    virtual __ret DrawCacheRender(GameRenderer*, TDataCacheBase const*, Camera const&, TRenderCache*, bool) const; // 0x7b5c68
    virtual __ret GetPrototype() const; // 0x7b5d6c
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetNavSize(unsigned int, unsigned int); // _ZN12MapComponent10SetNavSizeEjj @0x7c29a0
    auto ComponentID(); // _ZN12MapComponent11ComponentIDEv @0x7c253c
    // [dropped: signature failed clang] auto OnSetEntity(); // _ZN12MapComponent11OnSetEntityEv @0x7c2780
    auto RegisterLua(lua_State*); // _ZN12MapComponent11RegisterLuaEP9lua_State @0x7cb6c0
    auto DoOceanRender(bool); // _ZN12MapComponent13DoOceanRenderEb @0x7c39ac
    auto GetNavAtIndex(int, int); // _ZN12MapComponent13GetNavAtIndexEii @0x7c39fc
    auto GetNavAtPoint(KleiMath::Vector3<float> const&); // _ZN12MapComponent13GetNavAtPointERKN8KleiMath7Vector3IfEE @0x7c3a48
    auto LoadWaterfalls(GameRenderer*); // _ZN12MapComponent14LoadWaterfallsEP12GameRenderer @0x7c3448
    auto RebuildWalkable(int, int, unsigned short, unsigned short); // _ZN12MapComponent15RebuildWalkableEiitt @0x7c2bbc
    auto RetrofitNavGrid(); // _ZN12MapComponent15RetrofitNavGridEv @0x7c4118
    auto SetOceanEnabled(bool); // _ZN12MapComponent15SetOceanEnabledEb @0x7c39a4
    auto DoPhysicsRebuild(); // _ZN12MapComponent16DoPhysicsRebuildEv @0x7c2a24
    auto AddFalloffTexture(unsigned int const&, unsigned int, bool, unsigned int, bool); // _ZN12MapComponent17AddFalloffTextureERKjjbjb @0x7c3bd8
    // [dropped: signature failed clang] auto DoRenderForLights(GameRenderer*, KleiMath::Matrix4<float> const&, Camera const&); // _ZN12MapComponent17DoRenderForLightsEP12GameRendererRKN8KleiMath7Matrix4IfEERK6Camera @0x7c3d7c
    auto AddTileCollisionSet(short, unsigned int, bool, unsigned int, bool, float, unsigned short); // _ZN12MapComponent19AddTileCollisionSetEsjbjbft @0x7c3bc8
    auto RebuildWaterTexture(int, int, unsigned short, unsigned short); // _ZN12MapComponent19RebuildWaterTextureEiitt @0x7c2c58
    auto RebuildFalloffRegion(int, int, unsigned short, unsigned short); // _ZN12MapComponent20RebuildFalloffRegionEiitt @0x7c2adc
    // [dropped: signature failed clang] auto DoDynamicTileConversion(eastl_hash_map<unsigned short, unsigned short, eastl_hash<unsigned short>, eastl_equal_to<unsigned short>, eastl_allocator, false> const&); // _ZN12MapComponent23DoDynamicTileConversionERKN5eastl8hash_mapIttNS0_4hashItEENS0_8equal_toItEENS0_9allocatorELb0EEE @0x7c2c78
    auto SetOceanNoiseParameters(int, float, float, float, float); // _ZN12MapComponent23SetOceanNoiseParametersEiffff @0x7c39cc
    auto RebuildAllFalloffRegions(); // _ZN12MapComponent24RebuildAllFalloffRegionsEv @0x7c2b64
    auto SetInstantPhysicsRebuild(bool); // _ZN12MapComponent24SetInstantPhysicsRebuildEb @0x7c2ab0
    auto SetUndergroundFadeHeight(float); // _ZN12MapComponent24SetUndergroundFadeHeightEf @0x7c399c
    auto RebuildTileCollisionRegion(int, int, unsigned short, unsigned short); // _ZN12MapComponent26RebuildTileCollisionRegionEiitt @0x7c2a14
    auto SetOceanTextureBlendAmount(float); // _ZN12MapComponent26SetOceanTextureBlendAmountEf @0x7c39bc
    auto SetWaterfallFadeParameters(float, float, float, float); // _ZN12MapComponent26SetWaterfallFadeParametersEffff @0x7c39ec
    auto SetWaterfallNoiseParameters(int, float, float, float, float); // _ZN12MapComponent27SetWaterfallNoiseParametersEiffff @0x7c39dc
    auto NetworkTileRegionDeserialized(); // _ZN12MapComponent29NetworkTileRegionDeserializedEv @0x7c2a34
    auto Fill(unsigned short); // _ZN12MapComponent4FillEt @0x7c34f0
    auto Replace(unsigned short, unsigned short); // _ZN12MapComponent7ReplaceEtt @0x7c3624
    auto Finalize(); // _ZN12MapComponent8FinalizeEv @0x7c2d00
    auto UpdateMap(float); // _ZN12MapComponent9UpdateMapEf @0x7c3d3c
};

struct MapGenSim : public cEntityComponent {
    btDynamicsWorld* pWorld; // baseline order; not written by ctor; retypeM-A
    uint32_t nField_0x28; // baseline nField_0x14 analog
    uint32_t nCollObjCount; // ctor 0x007d352c stp wzr,wzr,[x19,#0x2c]
    uint32_t nCollObjCap; // same stp pair
    uint8_t UNKNOWN_0x34[4]; // alignment pad
    btCollisionShape** pCollObjs; // ctor 0x007d3528 str xzr,[x19,#0x38]; retypeM-B
    bool bAlignedAlloc; // ctor 0x007d3538 strb w9(1),[x19,#0x40]
    uint8_t UNKNOWN_0x41[7]; // pad to 0x48
    btDbvtBroadphase* pBroadphase; // baseline order (bullet sub-object, cBPWorld-pattern); ctor unwritten; retypeM-A
    btCollisionDispatcher* pDispatcher; // baseline order; retypeM-A
    btSequentialImpulseConstraintSolver* pSolver; // baseline order; retypeM-A
    btDefaultCollisionConfiguration* pConfig; // baseline order; retypeM-A
    NdkVector pVecNodes; // ctor 0x007d3530/0x007d353c/0x007d3540 zeros @0x68,0x70,0x78 (begin/end/cap triple)
    btCollisionShape* pShapeBox; // baseline order between vecNodes and vecConstraints; retypeM-A
    btCollisionShape* pShapeTri; // baseline order; retypeM-A
    btCollisionShape* pShapeCylinder; // baseline order; retypeM-A
    NdkVector pVecConstraints; // ctor 0x007d3540/0x007d3548 zeros @0x98,0xa0,0xa8 (second 24B triple) - exact fit to 0xb0
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~MapGenSim(); // dtor D2 0x7d3558 / D0 next slot
    virtual __ret Update(float); // _ZN9MapGenSim6UpdateEf @0x7d3f48
    virtual __ret GetComponentID() const; // _ZNK9MapGenSim14GetComponentIDEv @0x7d4908
    virtual __ret GetComponentName() const; // _ZNK9MapGenSim16GetComponentNameEv @0x7d4914
    virtual __ret BuildDebugString(cStringBuilder&) const; // _ZNK9MapGenSim16BuildDebugStringER14cStringBuilder @0x7d3fb0
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN9MapGenSim11ComponentIDEv @0x7d34fc
    // [dropped: signature failed clang] auto CreateShape(float, float, Shape); // _ZN9MapGenSim11CreateShapeEffNS_5ShapeE @0x7d4010
    auto ExitPhysics(); // _ZN9MapGenSim11ExitPhysicsEv @0x7d3de8
    auto InitPhysics(); // _ZN9MapGenSim11InitPhysicsEv @0x7d3650
    auto RegisterLua(lua_State*); // _ZN9MapGenSim11RegisterLuaEP9lua_State @0x7d520c
    auto CreateCircle(float, float, float); // _ZN9MapGenSim12CreateCircleEfff @0x7d4008
    auto GetNodePosition(int); // _ZN9MapGenSim15GetNodePositionEi @0x7d4700
    auto CreateConstraint(int, int); // _ZN9MapGenSim16CreateConstraintEii @0x7d43c0
    auto GetMinimumRadius(std::__ndk1::vector<float, std::__ndk1::allocator<float> >, btVector3&, float&); // _ZN9MapGenSim16GetMinimumRadiusENSt6__ndk16vectorIfNS0_9allocatorIfEEEER9btVector3Rf @0x7d4764
    auto CreateBox(float, float, float, float); // _ZN9MapGenSim9CreateBoxEffff @0x7d43b8
};

struct Maze {
    float flBounds_minx; // ctor 0x00b121d4 stp s3,s2,[x19]; init q0 const @0x00b12168
    float flBounds_miny; // same stp pair
    float flBounds_maxx; // ctor 0x00b121e4 stp s1,s0,[x19,#0x8]
    float flBounds_maxy; // same stp pair
    NdkVector pVecPoints; // ctor 0x00b12344 stp x8,x9,[x19,#0x10]; str x10,[x19,#0x20] (vector growth, 8B Vector2 elements)
    uint32_t nEMazeType; // ctor 0x00b12174 stp w2,w5,[x0,#0x28] (param w2)
    uint32_t nField_0x2C; // same stp (param w5)
    uint32_t nField_0x30; // ctor 0x00b12178 str w6,[x0,#0x30]; RunMaze passes 8
    uint16_t wField_0x34; // ctor 0x00b1217c strh w3,[x0,#0x34]
    uint16_t wField_0x36; // ctor 0x00b12180 strh w4,[x0,#0x36]
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto CopyToGrid(TileGrid*, TileGrid const&, bool); // _ZN4Maze10CopyToGridEP8TileGridRKS0_b @0xb174f0
    // [dropped: signature failed clang] auto Run(TileGrid*, std::__ndk1::map<int, std::__ndk1::vector<KleiMath::Vector2<float>, std::__ndk1::allocator<KleiMath::Vector2<float> > >, std::__ndk1::less<int>, std::__ndk1::allocator<std::__ndk1::pair<int const, std::__ndk1::vector<KleiMath::Vector2<float>, std::__ndk1::allocator<KleiMath::Vector2<float> > > > > >&); // _ZN4Maze3RunEP8TileGridRNSt6__ndk13mapIiNS2_6vectorIN8KleiMath7Vector2IfEENS2_9allocatorIS7_EEEENS2_4lessIiEENS8_INS2_4pairIKiSA_EEEEEE @0xb171e0
};

struct QuadTreeNode_Node {
    float flBounds_minx; // RecCreate 0x0085b24c stp d0,d1,[x0]; RecAddToQuadTree 0x0085b7d4 ldr s1,[x0] bound test
    float flBounds_miny; // RecAddToQuadTree 0x0085b7fc ldr s1,[x0,#0x4]
    float flBounds_maxx; // RecAddToQuadTree 0x0085b824 ldr s1,[x19,#0x8]
    float flBounds_maxy; // RecAddToQuadTree 0x0085b848 ldr s1,[x19,#0xc]
    QuadTreeNode_Node* pChild0; // RecCreate 0x0085b284 str x0,[x19,#0x10]; RecAddToQuadTree 0x0085b86c ldr x0,[x19,#0x10]; retypeJ-B: RecCreate 0x0085b284 str x0,[x19,#0x10]; child allocated via QuadTreeNode::Node ctor @0x75b134; RecAddToQuadTr
    QuadTreeNode_Node* pChild1; // RecCreate 0x0085b2a8 str x0,[x19,#0x18]; RecAddToQuadTree 0x0085b898 ldr x0,[x19,#0x18]; retypeJ-B: RecCreate 0x0085b2a8 str x0,[x19,#0x18]; QuadTreeNode::Node::Node @0x75b134; RecAddToQuadTree 0x0085b898
    QuadTreeNode_Node* pChild2; // RecCreate 0x0085b2c8 str x0,[x19,#0x20]; RecAddToQuadTree 0x0085b8c0 ldr x0,[x19,#0x20]; retypeJ-B: RecCreate 0x0085b2c8 str x0,[x19,#0x20]; QuadTreeNode::Node::Node @0x75b134; RecAddToQuadTree 0x0085b8c0
    QuadTreeNode_Node* pChild3; // RecCreate 0x0085b2e0 str x0,[x19,#0x28]; RecAddToQuadTree 0x0085b8e8 ldr x0,[x19,#0x28]; retypeJ-B: RecCreate 0x0085b2e0 str x0,[x19,#0x28]; QuadTreeNode::Node::Node @0x75b134; RecAddToQuadTree 0x0085b8e8
    NdkTreeHead set; // RecCreate 0x0085b248-0x0085b254: str xzr,[x0,#0x40](count); str xzr,[x8=self+0x38]; str x8,[x0,#0x30] self-ref; AddToQuadTree 0x0085b7a0 count++ @0x40
};

struct QuadTreeNode : public SceneGraphNode {
    uint8_t UNKNOWN_0xB4[4]; // pad SGN end 0xb4 -> 8-align
    QuadTreeNode_Node* pRootNode; // ctor 0x0085bdd0 str x0(node factory result),[x19,#0xb8]; dtor 0x0085bf58 ldr x20,[x0,#0xb8]; delete via 0x00e9f970/0x00e92ae0; retypeJ-B: ctor 0x0085bdd0 stores node factory result @0xb8; nodes created by QuadTreeNode::Node::Node @0x75b134 / RecCre
    NdkTreeHead elementTree; // ctor 0x0085bdb0 str x9(self+0xc8),[x19+0xc0] __tree self-ref; [0xc8]=0,[0xd0]=0; UpdateQuadTreeForNode 0x0085c460 count++ @0xd0; dtor destroys via 0x00e9f980
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~QuadTreeNode(); // dtor D2 0x85bf40 / D0 next slot
    // [dropped: signature failed clang] virtual __ret CollectNodes(Camera const&, KleiMath::Matrix4<float> const&, std::__ndk1::vector<NodeRecord, std::__ndk1::allocator<NodeRecord> >&, SortKey const*); // _ZN12QuadTreeNode12CollectNodesERK6CameraRKN8KleiMath7Matrix4IfEERNSt6__ndk16vectorI10NodeRecordNS8_9allocatorISA_EEEEPK7SortKey @0x85bff8
    virtual __ret AddChild(SceneGraphNode*, bool); // _ZN12QuadTreeNode8AddChildEP14SceneGraphNodeb @0x85c188
    virtual __ret RemoveChild(SceneGraphNode*); // _ZN12QuadTreeNode11RemoveChildEP14SceneGraphNode @0x85c258
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto CreateTree(); // _ZN12QuadTreeNode10CreateTreeEv @0x85be1c
    auto UpdateExtents(float); // _ZN12QuadTreeNode13UpdateExtentsEf @0x85c47c
    // [dropped: signature failed clang] auto UpdateAllAABBs(KleiMath::Matrix4<float> const&); // _ZN12QuadTreeNode14UpdateAllAABBsERKN8KleiMath7Matrix4IfEE @0x85c050
    auto UpdateQuadTreeForNode(SceneGraphNode*); // _ZN12QuadTreeNode21UpdateQuadTreeForNodeEP14SceneGraphNode @0x85c394
    auto AddToQuadTree(SceneGraphNode*); // _ZN12QuadTreeNode4Node13AddToQuadTreeEP14SceneGraphNode @0x85b658
    auto UpdateExtents(KleiMath::Vector2<float> const&, KleiMath::Vector2<float> const&, int); // _ZN12QuadTreeNode4Node13UpdateExtentsERKN8KleiMath7Vector2IfEES5_i @0x85b418
    auto RecAddToQuadTree(SceneGraphNode*, AABB3F const&); // _ZN12QuadTreeNode4Node16RecAddToQuadTreeEP14SceneGraphNodeRK6AABB3F @0x85b7c0
    auto RemoveFromQuadTree(SceneGraphNode*); // _ZN12QuadTreeNode4Node18RemoveFromQuadTreeEP14SceneGraphNode @0x85ba28
    auto RecCreate(KleiMath::Vector2<float> const&, KleiMath::Vector2<float> const&, int); // _ZN12QuadTreeNode4Node9RecCreateERKN8KleiMath7Vector2IfEES5_i @0x85b1f0
};

struct AStarSearch_PathNode { // polymorphic (vtable _ZTV11AStarSearchI8PathNode16PathfinderParamsE @0xeca1f8); explicit pVtable dropped — implicit vptr
    uint32_t nStatus; // StartSearch 0x007ecb8c str wzr,[x19,#0x8]; FindPath checks local_120==1 after AdvanceSearch
    uint8_t UNKNOWN_0x0C[4]; // pad; possibly flSearchTime half of qword (unproven)
    NdkVector openSet; // StartSearch push: stp x23,x27,[x19,#0x10]; str x25,[x19,#0x20]; dtor deletes 8B elements + buffer
    NdkVector closedSet; // dtor 0x007ec8d4 ldp x20,x21,[x0,#0x28] element-free loop; buffer delete @0x007ec914-0x007ec920
    PathfinderParams* pParams; // StartSearch 0x007ecb84 str x20(param),[x19,#0x40]; retypeJ-A: hpp_dynsig: AStarSearch<PathNode, PathfinderParams>::StartSearch(PathfinderParams const*) + hint StartSearch 0
    NdkVector path; // dtor 0x007ec90c-0x007ec910: ldr x8,[x19,#0x48](begin) delete; str x8,[x19,#0x50](end=begin); FindPath iterates 0xc-stride PathNodes down to begin
    uint32_t nField_0x60; // StartSearch 0x007ecb80 str wzr,[x19,#0x60]; baseline flSearchTime tail analog
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~AStarSearch_PathNode(); // vtable located (Phase H); slots resolve to unrepresented base impls
};

struct AStarSearch_ulong { // polymorphic (vtable _ZTV11AStarSearchIm11AstarParamsE @0xedf540); explicit pVtable dropped — implicit vptr
    uint32_t nStatus; // StartSearch 0x00b29a58 str wzr,[x19,#0x8]
    uint8_t UNKNOWN_0x0C[4]; // pad
    NdkVector openSet; // StartSearch 0x00b29abc stp x0,x8,[x19,#0x10]; str x8,[x19,#0x20]
    NdkVector closedSet; // dtor 0x00b18a4c ldp x20,x21,[x0,#0x28] element-free loop
    AstarParams* pParams; // StartSearch 0x00b29a50 str x20,[x19,#0x40]; retypeJ-A: hpp_dynsig: AStarSearch<unsigned long, AstarParams>::StartSearch(AstarParams const*) + hint StartSearch 0x00b2
    NdkVector path; // dtor 0x00b18a74/0x00b18a84: ldr x8,[x19,#0x48]; str x8,[x19,#0x50]; delete
    uint32_t nField_0x60; // StartSearch 0x00b29a4c str wzr,[x19,#0x60]
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~AStarSearch_ulong(); // vtable located (Phase H); slots resolve to unrepresented base impls
};

struct PathfinderComponent : public cEntityComponent {
    uint8_t UNKNOWN_0x20[16]; // ctor 0x007eb548 stp xzr,xzr,[x19,#0x20]; baseline 3 ints nField_0x10/14/18
    NdkTreeHead tree1_0x30; // ctor 0x007eb550 stp xzr,x8(self+0x40),[x19,#0x30]; str xzr,[0x40]
    NdkTreeHead tree2_0x48; // ctor 0x007eb578 stp xzr,x10(self+0x58),[x19,#0x48]; dtor destroys via 0x00e9c530 @0x007eb65c
    NdkTreeHead searches_0x60; // ctor 0x007eb568 stp xzr,x8(self+0x70),[x19,#0x60]; dtor 0x007eb64c
    NdkTreeHead tree4_0x78; // ctor 0x007eb58c stp xzr,x9(self+0x88),[x19,#0x78]; dtor 0x007eb640
    NdkTreeHead tree5_0x90; // ctor 0x007eb580 stp xzr,x8(self+0xa0),[x19,#0x90]; dtor 0x007eb634
    uint64_t UNKNOWN_0xA8; // ctor 0x007eb55c str xzr,[x19,#0xa8]
    uint32_t nNextSearchId; // ctor 0x007eb590 str w8(1),[x19,#0xb0]
    uint8_t UNKNOWN_0xB4[4]; // tail pad to 0xb8
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~PathfinderComponent(); // dtor D2 0x7eb5a0 / D0 next slot
    virtual __ret Update(float); // _ZN19PathfinderComponent6UpdateEf @0x7eb7dc
    virtual __ret GetComponentID() const; // _ZNK19PathfinderComponent14GetComponentIDEv @0x7ef7f4
    virtual __ret OnPrefabConstructorComplete(); // _ZN19PathfinderComponent27OnPrefabConstructorCompleteEv @0x7eb684
    virtual __ret GetComponentName() const; // _ZNK19PathfinderComponent16GetComponentNameEv @0x7ef800
    virtual __ret BuildDebugString(cStringBuilder&) const; // _ZNK19PathfinderComponent16BuildDebugStringER14cStringBuilder @0x7ebce8
    virtual __ret OnSetEntity(); // _ZN19PathfinderComponent11OnSetEntityEv @0x7eb680
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto KillSearch(unsigned int); // _ZN19PathfinderComponent10KillSearchEj @0x7eceb8
    auto RemoveWall(TileIndex const&); // _ZN19PathfinderComponent10RemoveWallERK9TileIndex @0x7edc5c
    auto SmoothPath(PathCaps const&, std::__ndk1::vector<PathNode, std::__ndk1::allocator<PathNode> >&); // _ZN19PathfinderComponent10SmoothPathERK8PathCapsRNSt6__ndk16vectorI8PathNodeNS3_9allocatorIS5_EEEE @0x7ecd04
    auto ComponentID(); // _ZN19PathfinderComponent11ComponentIDEv @0x7eb518
    auto RegisterLua(lua_State*); // _ZN19PathfinderComponent11RegisterLuaEP9lua_State @0x7f1740
    auto SubmitSearch(KleiMath::Vector3<float> const&, KleiMath::Vector3<float> const&, PathCaps const&, unsigned int&, int); // _ZN19PathfinderComponent12SubmitSearchERKN8KleiMath7Vector3IfEES4_RK8PathCapsRji @0x7ec9a8
    auto UpdateSearch(PathSearchRecord&, unsigned int); // _ZN19PathfinderComponent12UpdateSearchER16PathSearchRecordj @0x7eba54
    auto HasWallInTile(TileIndex const&); // _ZN19PathfinderComponent13HasWallInTileERK9TileIndex @0x7ed4ac
    auto IsNavWalkable(PathNode const&); // _ZN19PathfinderComponent13IsNavWalkableERK8PathNode @0x7ee738
    auto GetPathNodeType(PathNode const&); // _ZN19PathfinderComponent15GetPathNodeTypeERK8PathNode @0x7ee6a4
    auto GetSearchResult(unsigned int, std::__ndk1::vector<PathNode, std::__ndk1::allocator<PathNode> >&); // _ZN19PathfinderComponent15GetSearchResultEjRNSt6__ndk16vectorI8PathNodeNS0_9allocatorIS2_EEEE @0x7ece3c
    auto GetPathNodeCenter(PathNode const&, KleiMath::Vector3<float>&); // _ZN19PathfinderComponent17GetPathNodeCenterERK8PathNodeRN8KleiMath7Vector3IfEE @0x7ee578
    auto GetPathNodeFromPoint(KleiMath::Vector3<float> const&, PathNode&); // _ZN19PathfinderComponent20GetPathNodeFromPointERKN8KleiMath7Vector3IfEER8PathNode @0x7ebff4
    auto GetPathIndexFromPoint(KleiMath::Vector3<float> const&, TileIndex&); // _ZN19PathfinderComponent21GetPathIndexFromPointERKN8KleiMath7Vector3IfEER9TileIndex @0x7ee540
    auto GetMapIndexFromPathNode(PathNode const&); // _ZN19PathfinderComponent23GetMapIndexFromPathNodeERK8PathNode @0x7ee6ec
    auto GetMapIndexFromPathIndex(TileIndex const&, TileIndex&); // _ZN19PathfinderComponent24GetMapIndexFromPathIndexERK9TileIndexRS0_ @0x7edc30
    auto GetPathIndexFromMapIndex(TileIndex const&, TileIndex&, unsigned int, unsigned int); // _ZN19PathfinderComponent24GetPathIndexFromMapIndexERK9TileIndexRS0_jj @0x7ee7a0
    auto AddStaticHoppablePlatform(TileIndex const&); // _ZN19PathfinderComponent25AddStaticHoppablePlatformERK9TileIndex @0x7edf7c
    auto HasStaticHoppablePlatform(TileIndex const&); // _ZN19PathfinderComponent25HasStaticHoppablePlatformERK9TileIndex @0x7ee4c4
    auto RemoveStaticHoppablePlatform(TileIndex const&); // _ZN19PathfinderComponent28RemoveStaticHoppablePlatformERK9TileIndex @0x7ee220
    auto HasStaticHoppablePlatformInTile(TileIndex const&); // _ZN19PathfinderComponent31HasStaticHoppablePlatformInTileERK9TileIndex @0x7ed530
    auto AddWall(TileIndex const&); // _ZN19PathfinderComponent7AddWallERK9TileIndex @0x7ed98c
    auto HasWall(TileIndex const&); // _ZN19PathfinderComponent7HasWallERK9TileIndex @0x7edf00
    auto IsClear(PathNode const&, PathNode const&, PathCaps const&); // _ZN19PathfinderComponent7IsClearERK8PathNodeS2_RK8PathCaps @0x7ed5b4
    auto FindPath(KleiMath::Vector3<float> const&, KleiMath::Vector3<float> const&, PathCaps const&, std::__ndk1::vector<PathNode, std::__ndk1::allocator<PathNode> >&); // _ZN19PathfinderComponent8FindPathERKN8KleiMath7Vector3IfEES4_RK8PathCapsRNSt6__ndk16vectorI8PathNodeNS8_9allocatorISA_EEEE @0x7ebcf8
    auto HasCreep(PathNode const&); // _ZN19PathfinderComponent8HasCreepERK8PathNode @0x7ed3d0
    auto CanPathTo(PathNode const&, PathCaps const&); // _ZN19PathfinderComponent9CanPathToERK8PathNodeRK8PathCaps @0x7ed168
};

struct cShardBroadcast {
    void* pListHead; // 0x00 dtor 0x9c150c ldr x0,[x19] (list head); 0x9c1514 ldp x8,x19,[x0] walks node chain
    cStdString strField_0x08; // 0x08-0x1f libc++ SSO string; dtor 0x9c14f0 ldrb w8,[x19,#0x8] SSO bit, 0x9c14f8 ldr x0,[x19,#0x18] heap ptr (2.3.1: 1.1.28 offset +0x08)
    cStdString strField_0x20; // 0x20-0x37 libc++ SSO string; dtor 0x9c14e8 ldrb w8,[x19,#0x20] SSO bit, 0x9c1558 ldr x0,[x19,#0x30] heap ptr (2.3.1: 1.1.28 offset +0x08)
    cStdString strField_0x38; // 0x38-0x4f libc++ SSO string; dtor 0x9c14e0 ldrb w8,[x19,#0x38] SSO bit, 0x9c1548 ldr x0,[x19,#0x48] heap ptr
    cGame* pGame; // 0x50 ctor 0x9c13dc str x1,[x0,#0x50] (param cGame*)
    uint8_t m_netId[64]; // 0x58-0x97 ctor 0x9c13ec add x0,x0,#0x58 -> cNetID2::Clear 0x9393a8; 0x9c14d8 reads +0x80 SSO bit, 0x9c1538 reads +0x90 heap ptr
    uint8_t Timer_1[16]; // 0x98-0xa7 ctor 0x9c1400 add x0,x19,#0x98 -> Timer::Timer; 0xa7c658 ldp x10,x8,[x19] reads 2x8B time values
    HttpRequester* pHttpRequester; // 0xa8 ctor 0x9c1408 ldr w1,[x20,#0x70] + 0x9c1414 bl 0xf9b320 (NewHttpRequester) + 0x9c1418 str x0,[x19,#0xa8]
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto GetDestinationInfo(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned int, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned long); // _ZN15cShardBroadcast18GetDestinationInfoERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_jS8_m @0x9c092c
    auto RegisterSecondaryShard(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&); // _ZN15cShardBroadcast22RegisterSecondaryShardERNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES7_ @0x9bffac
    auto OnDestinationInfoResponse(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN15cShardBroadcast25OnDestinationInfoResponseERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x9c0e0c
    auto OnSecondaryShardGetIPResponse(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN15cShardBroadcast29OnSecondaryShardGetIPResponseERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x9c042c
    auto ParseSecondaryShardGetIPResponse(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int); // _ZN15cShardBroadcast32ParseSecondaryShardGetIPResponseERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbi @0x9c0750
    auto OnSecondaryShardRegistrationResponse(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN15cShardBroadcast36OnSecondaryShardRegistrationResponseERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x9c0468
    auto ParseSecondaryShardRegistrationResponse(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int); // _ZN15cShardBroadcast39ParseSecondaryShardRegistrationResponseERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbi @0x9c04a4
    auto Update(float); // _ZN15cShardBroadcast6UpdateEf @0x9bfc94
};

struct cShardManager : public AsyncCallbackRecipient { // polymorphic: implicit vptr @0x00; non-polymorphic base AsyncCallbackRecipient subobject @+0x08 (RTTI base descriptor 0xfca240=0x802)
    // (secondary base subobject at +0x8 per RTTI typeinfo; 2.3.1: RTTI base descriptor 0xfca240=0x802 -> +0x8)
    uint32_t nField_10; // 0x10 ctor 0x9adca8 str wzr,[x0,#0x10]; Start 0x9bb800 str w9(2),[x19,#0x10]
    uint8_t UNKNOWN_0x14[4]; // 0x14 no own access; bounded by 0x9adca8 str wzr,[x0,#0x10] (4B) and 0x9adcb0 str xzr,[x0,#0x18]
    cStdString strClusterName; // 0x18-0x2f ctor 0x9adcb0 str xzr@0x18 + 0x9adcb8 str wzr@0x20 + 0x9adcc0 strb wzr@0x24 + 0x9add28 str xzr,[x27,#0x28]! (libc++ string 24B SSO clear)
    uint8_t UNKNOWN_0x30[16]; // 0x30-0x3f ctor 0x9adcc8 stp xzr,xzr,[x0,#0x30] (16B zero)
    uint32_t dwShardId; // 0x40 ctor 0x9adcd4 str wzr,[x0,#0x40]; Start 0x9bb7fc str w8(1),[x19,#0x40], 0x9bb8f0 str w0,[x19,#0x40], 0x9bb90c ldr w1,[x19,#0x40]; Update 0x9bc1e0 ldr w9,[x19,#0x40]
    uint8_t UNKNOWN_0x44[4]; // 0x44 no own access; bounded by 0x40 (4B) and 0x9add34 str q0,[x28,#0x48]!
    cStdString strWorldSession; // 0x48-0x5f ctor 0x9add34 str q0,[x28,#0x48]! (0x48-0x57 zero) + 0x9adcd8 stur q0,[x0,#0x58] (0x58-0x67 zero)
    uint8_t UNKNOWN_0x60[88]; // 0x60-0xb7 ctor 0x9adcd8/0x9adcf0/0x9adcf4/0x9add04/0x9add08/0x9add0c consecutive stur q0 cover 0x60-0xb7 (inner structure not decoded)
    NdkTreeHead m_shardPlayers; // 0xb8-0xcf ctor 0x9adcdc str xzr,[x8,#0xc0]!; 0x9adce0 str x8,[x21,#0xb8]! ([0xb8]=this+0xc0); 0x9adcc4 str xzr@0xc8 (count)
    uint32_t nDefaultFlag; // 0xd0 ctor 0x9add2c str w8(1),[x21,#0x18] (x21=this+0xb8 -> 0xd0)
    uint8_t p_pad[4]; // 0xd4 alignment pad; bounded by 0xd0 (4B) and 0xd8, no access
    NdkTreeHead m_incomingMigrations; // 0xd8-0xef ctor 0x9adcfc str x8,[x19,#0x20]! (x19=this+0xb8); 0x9adcf8 str xzr,[x8,#0x28]! ([0xe0]=0); 0x9add20 str xzr,[x21,#0x30] (count@0xe8)
    uint8_t bIncomingMigrationActive; // 0xf0 ctor 0x9add38 strb wzr,[x21,#0x38]
    uint8_t p_pad_2[7]; // 0xf1 alignment pad; bounded by 0xf0 (1B) and 0xf8
    NdkTreeHead m_restartMigrations; // 0xf8-0x10f ctor 0x9add18 str x8,[x22,#0x40]! (x22=this+0xb8 -> 0xf8); 0x9add14 str xzr,[x8,#0x48]! ([0x100]=0); 0x9add40 str xzr,[x21,#0x50] (count@0x108)
    float flReconnectInterval; // 0x110 ctor 0x9add30 mov w8,#0x42f00000 + 0x9add3c str w8,[x21,#0x58] (=120.0f)
    uint8_t p_pad_3[4]; // 0x114 alignment pad; bounded by 0x110 (4B) and 0x118
    uint8_t Timer_1[16]; // 0x118-0x127 ctor 0x9add10 add x0,x21,#0x60 (x21=this+0xb8 -> 0x118), 0x9add50 calls Timer ctor; 0xa7c658 ldp x10,x8,[x19] proves 2x8B
    uint8_t UNKNOWN_0x128[8]; // 0x128-0x12f no access evidence for purpose // 2.3.1: unverified
    uint8_t Timer_2[16]; // 0x130-0x13f ctor 0x9add54 add x0,x20,#0x130 + 0x9add58 calls Timer ctor; 0xa7c658 ldp proves 2x8B
    cShardManager* m_list_next; // 0x140 ctor 0x9add5c add x24,x20,#0x140 + 0x9add6c str x24,[x20,#0x140] (self-referential list head)
    cShardManager* m_list_prev; // 0x148 ctor 0x9add68 stp x24,xzr,[x20,#0x148] ([0x148]=&next)
    uint32_t dwListSize; // 0x150 high half of the same stp ([0x150]=0)
    uint8_t UNKNOWN_0x154[12]; // 0x154-0x15f 0x9add70 stur wzr,[x24,#0x17] (=this+0x157, clears only 0x157-0x15a); bounded by 0x150 (4B)/0x160
    tCheshireCat_Shard* pCheshireCat; // 0x160 ctor 0x9add74 mov w0,#0x60 + 0x9add78 bl 0xf8a760 + 0x9addb8 str x26,[x8] (add x8,x20,#0x160)
    void* pField_0x168; // 0x168 ctor 0x9add60 stp xzr,xzr,[x20,#0x160] ([0x168]=0)
    cShardBroadcast* pShardBroadcast; // 0x170 ctor 0x9addbc mov w0,#0xb0 + 0x9addc0 bl 0xf8a760 + 0x9addc8 ldr x1,[x20,#0x178] + 0x9addcc bl 0xf9f680 (cShardBroadcast ctor) + 0x9addd4 str x26,[x20,#0x170]
    cGame* pGame; // 0x178 ctor 0x9add64 stp xzr,x25,[x20,#0x170] ([0x178]=param cGame*, x25=x1); 0x9addc8 ldr x1,[x20,#0x178]
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cShardManager(); // 2.3.1: D1 0x9b707c / D0 0x9b7584 (vtable 0xfca200, slot @1/2)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Disconnect(); // _ZN13cShardManager10DisconnectEv @0x9b7288
    auto checkConfig(char const*, bool); // _ZN13cShardManager11checkConfigEPKcb @0x9ac274
    auto Clear(); // _ZN13cShardManager12tCheshireCat5ClearEv @0x9b5ccc
    auto StartMigration(char const*, unsigned int); // _ZN13cShardManager14StartMigrationEPKcj @0x9bd820
    auto GetPlayerFromId(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN13cShardManager15GetPlayerFromIdERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x9b718c
    auto OnDoneLoadingMap(); // _ZN13cShardManager16OnDoneLoadingMapEv @0x9b8f54
    auto RestartMigration(cNetworkClientObject2*, bool&); // _ZN13cShardManager16RestartMigrationEP21cNetworkClientObject2Rb @0x9bdb18
    auto OnPlayerConnected(cNetworkClientObject2 const*, SystemAddress const&); // _ZN13cShardManager17OnPlayerConnectedEPK21cNetworkClientObject2RKN6RakNet13SystemAddressE @0x9b81d8
    auto OnStartLoadingMap(); // _ZN13cShardManager17OnStartLoadingMapEv @0x9b8c4c
    auto TryBeginMigration(char const*, unsigned int, unsigned int); // _ZN13cShardManager17TryBeginMigrationEPKcjj @0x9b7b58
    auto EnterReconnectLoop(); // _ZN13cShardManager18EnterReconnectLoopEv @0x9b7494
    auto SignalStartupError(char const*); // _ZN13cShardManager18SignalStartupErrorEPKc @0x9bc3bc
    // [dropped: signature failed clang] auto HandleGameRPCPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager19HandleGameRPCPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b4f24
    auto OnPlayerListChanged(); // _ZN13cShardManager19OnPlayerListChangedEv @0x9b8784
    auto BroadcastVoicePacket(BitStream&); // _ZN13cShardManager20BroadcastVoicePacketERN6RakNet9BitStreamE @0x9be928
    // [dropped: signature failed clang] auto HandleConnectionLost(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager20HandleConnectionLostEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9af744
    // [dropped: signature failed clang] auto HandleWaitDataPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager20HandleWaitDataPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b1368
    auto OnPlayerDisconnected(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN13cShardManager20OnPlayerDisconnectedERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x9b8b74
    auto ReadSaveLocationFile(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN13cShardManager20ReadSaveLocationFileERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x9b62ec
    auto SendMasterInfoPacket(unsigned int); // _ZN13cShardManager20SendMasterInfoPacketEj @0x9bc770
    auto SendMigrationMetrics(cClusterPlayer*, int, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN13cShardManager20SendMigrationMetricsEP14cClusterPlayeriNSt6__ndk112basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEE @0x9ba720
    auto ForceDisconnectPlayer(char const*, DefaultMessageIDTypes); // _ZN13cShardManager21ForceDisconnectPlayerEPKc21DefaultMessageIDTypes @0x9bc054
    auto ForceDisconnectPlayer(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, DefaultMessageIDTypes); // _ZN13cShardManager21ForceDisconnectPlayerERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE21DefaultMessageIDTypes @0x9b7638
    // [dropped: signature failed clang] auto ForwardPacketIfNeeded(RakNet::Packet*, BitStream*); // _ZN13cShardManager21ForwardPacketIfNeededEPN6RakNet6PacketEPNS0_9BitStreamE @0x9bb670
    auto ForwardPlayerIfNeeded(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned int, bool); // _ZN13cShardManager21ForwardPlayerIfNeededERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEjb @0x9b7710
    auto GetShardDetailsFromId(unsigned int, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&, int&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&); // _ZN13cShardManager21GetShardDetailsFromIdEjRNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERiS7_ @0x9b6b4c
    // [dropped: signature failed clang] auto HandleVoiceDataPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager21HandleVoiceDataPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b5074
    auto WriteSaveLocationFile(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned int); // _ZN13cShardManager21WriteSaveLocationFileERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEj @0x9b5df8
    auto BroadcastGameRPCPacket(char, BitStream&); // _ZN13cShardManager22BroadcastGameRPCPacketEcRN6RakNet9BitStreamE @0x9be808
    // [dropped: signature failed clang] auto HandleConnectionFailed(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager22HandleConnectionFailedEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9af434
    // [dropped: signature failed clang] auto HandleMasterFullPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager22HandleMasterFullPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9af6a4
    // [dropped: signature failed clang] auto HandleMasterInfoPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager22HandleMasterInfoPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b0bc8
    auto SendLuaWorldDataPacket(BitStream&, bool, unsigned int); // _ZN13cShardManager22SendLuaWorldDataPacketERN6RakNet9BitStreamEbj @0x9b9a08
    auto SetSecondaryLoadingLua(bool); // _ZN13cShardManager22SetSecondaryLoadingLuaEb @0x9bcacc
    auto GetSecondaryShardFromId(unsigned int); // _ZN13cShardManager23GetSecondaryShardFromIdEj @0x9b6978
    // [dropped: signature failed clang] auto HandleSimpleErrorPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager23HandleSimpleErrorPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b5390
    // [dropped: signature failed clang] auto HandleWorldPausedPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager23HandleWorldPausedPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b44f8
    auto SendMigrationInfoPacket(char const*, unsigned int, char const*, char const*, unsigned long); // _ZN13cShardManager23SendMigrationInfoPacketEPKcjS1_S1_m @0x9bd0f8
    auto SendNetworkInfoToMaster(unsigned long); // _ZN13cShardManager23SendNetworkInfoToMasterEm @0x9bd6e8
    // [dropped: signature failed clang] auto HandleLuaWorldDataPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager24HandleLuaWorldDataPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b431c
    auto OnPlayerDataLoadComplete(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN13cShardManager24OnPlayerDataLoadCompleteEbPKcS1_jjPv @0x9be180
    auto OnPlayerDataSaveComplete(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN13cShardManager24OnPlayerDataSaveCompleteEbPKcS1_jjPv @0x9be390
    auto OnShardLuaProxyDestroyed(); // _ZN13cShardManager24OnShardLuaProxyDestroyedEv @0x9b770c
    auto GetSecondaryShardFromGUID(RakNetGUID const&); // _ZN13cShardManager25GetSecondaryShardFromGUIDERKN6RakNet10RakNetGUIDE @0x9b69c4
    // [dropped: signature failed clang] auto HandleM2DPlayerDataPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager25HandleM2DPlayerDataPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b1f84
    // [dropped: signature failed clang] auto HandleO2MPlayerDataPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager25HandleO2MPlayerDataPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b1a6c
    // [dropped: signature failed clang] auto HandlePlayerForwardPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager25HandlePlayerForwardPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b3a48
    auto SendGameRPCPacketToMaster(char, BitStream&); // _ZN13cShardManager25SendGameRPCPacketToMasterEcRN6RakNet9BitStreamE @0x9be734
    auto OnReadSaveLocationComplete(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN13cShardManager26OnReadSaveLocationCompleteEbPKcS1_jjPv @0x9b6260
    // [dropped: signature failed clang] auto HandleD2MSaveLocationPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager27HandleD2MSaveLocationPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b28d4
    // [dropped: signature failed clang] auto HandleMigrationFailedPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager27HandleMigrationFailedPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b53fc
    // [dropped: signature failed clang] auto HandleNewAcceptedConnection(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager27HandleNewAcceptedConnectionEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9af490
    // [dropped: signature failed clang] auto HandlePlayerConnectedPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager27HandlePlayerConnectedPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b3340
    // [dropped: signature failed clang] auto HandleVersionMismatchPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager27HandleVersionMismatchPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b51c0
    // [dropped: signature failed clang] auto HandleWorldResetStartPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager27HandleWorldResetStartPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b4378
    auto OnWriteSaveLocationComplete(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN13cShardManager27OnWriteSaveLocationCompleteEbPKcS1_jjPv @0x9b62e8
    auto SetSecondaryLoadingInternal(bool); // _ZN13cShardManager27SetSecondaryLoadingInternalEb @0x9ba274
    auto WriteShardPlayersToLuaTable(lua_State*, int&, std::__ndk1::list<cPlayerListingData, std::__ndk1::allocator<cPlayerListingData> > const&); // _ZN13cShardManager27WriteShardPlayersToLuaTableEP9lua_StateRiRKNSt6__ndk14listI18cPlayerListingDataNS3_9allocatorIS5_EEEE @0x9be404
    // [dropped: signature failed clang] auto HandleGameModeMismatchPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager28HandleGameModeMismatchPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b52b8
    // [dropped: signature failed clang] auto HandleMigrationRequestPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager28HandleMigrationRequestPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b1000
    // [dropped: signature failed clang] auto HandleWorldSaveRequestPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager28HandleWorldSaveRequestPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b4540
    auto OnSecondaryShardLobbyWritten(); // _ZN13cShardManager28OnSecondaryShardLobbyWrittenEv @0x9bc1bc
    auto ProcessRestartMigrationQueue(); // _ZN13cShardManager28ProcessRestartMigrationQueueEv @0x9bb1d4
    auto SendWorldSaveRequestToMaster(); // _ZN13cShardManager28SendWorldSaveRequestToMasterEv @0x9be5c4
    auto SetLocalShardClientComponent(cShardClientComponent*); // _ZN13cShardManager28SetLocalShardClientComponentEP21cShardClientComponent @0x9b76f8
    auto ForceDisconnectSecondaryShard(RakNetGUID const&, bool); // _ZN13cShardManager29ForceDisconnectSecondaryShardERKN6RakNet10RakNetGUIDEb @0x9bbf5c
    // [dropped: signature failed clang] auto HandleClusterPlayerListPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager29HandleClusterPlayerListPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b49b8
    // [dropped: signature failed clang] auto HandleD2MMigrationReadyPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager29HandleD2MMigrationReadyPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b2b04
    // [dropped: signature failed clang] auto HandleM2OMigrationReadyPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager29HandleM2OMigrationReadyPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b30ec
    auto OnMasterServerBroadcastFailed(); // _ZN13cShardManager29OnMasterServerBroadcastFailedEv @0x9bc658
    auto OnUpdateSecondaryShardLoading(); // _ZN13cShardManager29OnUpdateSecondaryShardLoadingEv @0x9bc8e8
    // [dropped: signature failed clang] auto SendForwardablePacketInternal(unsigned char, BitStream*, unsigned int, bool, SystemAddress const*, SystemAddress const*, PacketPriority, PacketReliability, char); // _ZN13cShardManager29SendForwardablePacketInternalEhPN6RakNet9BitStreamEjbPKNS0_13SystemAddressES5_14PacketPriority17PacketReliabilityc @0x9bbbf0
    auto SetLocalShardNetworkComponent(cShardNetworkComponent*); // _ZN13cShardManager29SetLocalShardNetworkComponentEP22cShardNetworkComponent @0x9b76f0
    // [dropped: signature failed clang] auto HandlePlayerDisconnectedPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager30HandlePlayerDisconnectedPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b35fc
    // [dropped: signature failed clang] auto HandleSecondaryShardInfoPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager30HandleSecondaryShardInfoPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9afc48
    // [dropped: signature failed clang] auto OnReceivedPacketFromMainServer(RakNet::Packet*); // _ZN13cShardManager30OnReceivedPacketFromMainServerEPN6RakNet6PacketE @0x9bcb64
    // [dropped: signature failed clang] auto HandleSecondaryShardReadyPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager31HandleSecondaryShardReadyPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b045c
    // [dropped: signature failed clang] auto HandleSecondaryNetworkInfoPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager32HandleSecondaryNetworkInfoPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b0e90
    // [dropped: signature failed clang] auto HandleWorldRollbackRequestPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager32HandleWorldRollbackRequestPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b45c0
    auto OnMasterServerBroadcastSucceeded(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN13cShardManager32OnMasterServerBroadcastSucceededERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_ @0x9bc67c
    auto OnSecondaryShardLobbyWriteFailed(); // _ZN13cShardManager32OnSecondaryShardLobbyWriteFailedEv @0x9bc384
    auto SendWorldRollbackRequestToMaster(int); // _ZN13cShardManager32SendWorldRollbackRequestToMasterEi @0x9be614
    // [dropped: signature failed clang] auto HandleSecondaryShardPlayerListPacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager36HandleSecondaryShardPlayerListPacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b46e4
    // [dropped: signature failed clang] auto HandleSecondaryShardStateChangePacket(RakNet::Packet*, unsigned char, BitStream*, unsigned int); // _ZN13cShardManager37HandleSecondaryShardStateChangePacketEPN6RakNet6PacketEhPNS0_9BitStreamEj @0x9b3f08
    auto Stop(bool); // _ZN13cShardManager4StopEb @0x9ba290
    auto Start(bool); // _ZN13cShardManager5StartEb @0x9b9d5c
    auto Update(float); // _ZN13cShardManager6UpdateEf @0x9ba724
    auto Connect(); // _ZN13cShardManager7ConnectEv @0x9b9288
    auto SetGame(cGame*); // _ZN13cShardManager7SetGameEP5cGame @0x9be9f8
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cAccountManager {
    uint8_t UNKNOWN_0x00[8]; // 2.3.1 ctor 0x8ffb20 stores xzr here (0x8ffb6c); non-polymorphic, not a vptr // 2.3.1: unverified
    uint8_t UNKNOWN_0x08[8]; // 2.3.1 ctor 0x8ffb78 clears this 8B // 2.3.1: unverified
    cStdString str_0x10; // 2.3.1: hpp str_0x00 shifted +0x10; dtor 0x9009ec tests SSO flag, 0x9009f4 reads data @+0x20
    cStdString str_0x28; // 2.3.1: hpp str_0x18 shifted +0x10; ctor 0x8ffb74 clears head, dtor 0x9009e4/0x900b44 (@+0x38)
    cStdString str_0x40; // 2.3.1: hpp UNKNOWN_0x30 split; SetAuthenticatedData 0x9c9584 writes this head
    cStdString str_0x58; // 2.3.1: hpp UNKNOWN_0x30 split; SetAuthenticatedData 0x9c959c writes this head
    cStdString str_0x70; // 2.3.1: hpp str_0x48 shifted +0x28; SetAuthenticatedData 0x9c95a4 writes here (1.1.28: +0x58)
    cStdString str_0x88; // 2.3.1: hpp str_0x60 shifted +0x28; SetAuthenticatedData 0x9c95b0 writes here (1.1.28: +0x70)
    cStdString str_0xa0; // 2.3.1: hpp str_0x78 shifted +0x28; SetAuthenticatedData 0x9c95bc writes here (1.1.28: +0x88)
    cStdString str_0xb8; // 2.3.1: hpp UNKNOWN_0x90 resolved as auth token string; ctor 0x8ffb90 writes +0xb8, UpdateAuthToken 0x90116c reads +0xb8 (1.1.28: +0xa0)
    uint8_t UNKNOWN_0x0d0[8]; // 2.3.1: unaccounted gap between auth-token string @0xb8 and string @0xd8; no direct evidence // 2.3.1: unverified
    cStdString str_0xd8; // 2.3.1: hpp str_0xb0 shifted +0x28; SetUsername 0x901154 writes here (1.1.28: +0xc0)
    cStdString str_0xf0; // 2.3.1: hpp str_0xc8 shifted +0x28; dtor 0x9009a4/0x900ac4 handles this string (1.1.28: +0xd8) // 2.3.1: unverified
    cStdString str_0x108; // 2.3.1: hpp str_0xe0 shifted +0x28; dtor 0x90099c/0x900ab4 handles this string (1.1.28: +0xf0) // 2.3.1: unverified
    cStdString str_0x120; // 2.3.1: hpp str_0xf8 shifted +0x28; ServerLogin 0x9012c0 reads here (1.1.28: +0x108)
    uint8_t UNKNOWN_0x138[8]; // 2.3.1: hpp UNKNOWN_0x110 remainder; ctor 0x8ffbb0 clears +0x138 // 2.3.1: unverified
    cStdString str_0x140; // 2.3.1: hpp UNKNOWN_0x128 resolved as string; dtor 0x90098c/0x900a94 confirms head @0x140 // 2.3.1: unverified
    cAccountCommunication* pCommunication; // 2.3.1: hpp +0x140 shifted +0x18; 0x8ffcbc stores NewAccountCommunication(this); ServerLogin 0x9012e0 and dtor 0x900948 read it (1.1.28: +0x140)
    cEventDispatcher* pSystemEventDispatcher; // 2.3.1: shifted +0x18 (1.1.28 +0x148), hpp undeclared separately; cEventDispatcher<SystemEvent> specialization; GetSystemEventDispatcher 0x901908 reads / 0x901910 writes +0x160
    uint8_t bState_0x168; // 2.3.1: hpp nField_0x148 resolved 1B; Login 0x901048 writes 1B at +0x168, ctor 0x8ffbbc does 4B merged init from +0x168 (1.1.28: +0x150)
    uint8_t bState_0x169; // 2.3.1: shifted +0x18 (1.1.28 +0x151), hpp undeclared separately; ctor 0x8ffd04-0x8ffd0c writes, Update 0x900e40/0x900e64 reads/clears
    uint8_t bState_0x16a; // 2.3.1: shifted +0x18 (1.1.28 +0x152), hpp undeclared separately; LoadSettings 0x9002bc writes
    uint8_t pad_0x16b[5]; // 2.3.1: 3 state bytes @0x168 to next string @0x170; only the 4B merged store @0x168 touches it // 2.3.1: unverified
    cStdString str_0x170; // 2.3.1: hpp UNKNOWN_0x158 resolved as cached game session token; GetCachedGameSessionToken 0x901abc/0x901a1c (1.1.28: +0x158)
    cStdString str_0x188; // 2.3.1: hpp UNKNOWN_0x158 resolved as token comparison string; GetCachedGameSessionToken 0x901abc/0x901a1c (1.1.28: +0x170)
    cStdString str_0x1a0; // 2.3.1: hpp str_0x178 shifted +0x28; SetOfflineUserID 0x902188 reads, SetGame 0x900c9c-0x900ca8 writes (1.1.28: +0x188)
    cStdString str_0x1b8; // 2.3.1: hpp str_0x190 shifted +0x28; GetAnalyticsJWT 0x901c34 reads here (1.1.28: +0x1a0)
    cStdString str_0x1d0; // 2.3.1: hpp UNKNOWN_0x1b8 resolved as cached user ID string; OnLoadCachedUserIDFile 0x901930 reads +0x1d0, dtor 0x900964/0x900a44 handles head @0x1d0/ptr @0x1e0 (1.1.28: +0x1b8)
    cStdString strCachedNetID; // 2.3.1: added; OnLoadCachedNetIDFile 0x901998/0x9019a0 stores @+0x1e8; dtor 0x90095c reads the SSO flag @+0x1e8, 0x900a34 reads the heap pointer @+0x1f8
    cGame* pGame; // 2.3.1: hpp +0x1d0 shifted +0x30; ctor 0x8ffbd8 writes +0x200 and 0x8ffbec reads back, SetGame 0x900b98 writes it (1.1.28: +0x1d0)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto CacheUserID(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN15cAccountManager11CacheUserIDENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x90abf8
    auto ServerLogin(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cAccountManager11ServerLoginERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x90a298
    auto SetUsername(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cAccountManager11SetUsernameERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x90a150
    auto LoadSettings(); // _ZN15cAccountManager12LoadSettingsEv @0x909234
    auto TokenPurpose(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cAccountManager12TokenPurposeERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x90a780
    auto CreateAccount(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cAccountManager13CreateAccountERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_S8_ @0x90a6e8
    auto ReportListing(tServerListing const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cAccountManager13ReportListingERK14tServerListingRKNSt6__ndk112basic_stringIcNS3_11char_traitsIcEENS3_9allocatorIcEEEE @0x90a994
    auto ChangePassword(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cAccountManager14ChangePasswordERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_S8_ @0x90a760
    auto OnLoadTokenFile(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN15cAccountManager15OnLoadTokenFileEbPKcS1_jjPv @0x909148
    auto RecoverPassword(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cAccountManager15RecoverPasswordERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_ @0x90a770
    auto UpdateAuthToken(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cAccountManager15UpdateAuthTokenERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x90a158
    auto SetOfflineUserID(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cAccountManager16SetOfflineUserIDERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x90adec
    auto OnSaveCachedUserID(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN15cAccountManager18OnSaveCachedUserIDEbPKcS1_jjPv @0x90ada8
    auto SetGameSessionToken(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cAccountManager19SetGameSessionTokenERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_S8_S8_ @0x90a7f4
    // [dropped: signature failed clang] auto SetAuthenticatedData(tAuthenticated); // _ZN15cAccountManager20SetAuthenticatedDataENS_14tAuthenticatedE @0x9c79d4
    auto OnLoadCachedUserIDFile(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN15cAccountManager22OnLoadCachedUserIDFileEbPKcS1_jjPv @0x90a914
    auto GenerateGameSessionToken(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cAccountManager24GenerateGameSessionTokenERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_ @0x90a790
    auto SetDataCollectionSetting(bool); // _ZN15cAccountManager24SetDataCollectionSettingEb @0x90a98c
    // [dropped: signature failed clang] auto SetSystemEventDispatcher(cEventDispatcher<SystemEvent>*); // _ZN15cAccountManager24SetSystemEventDispatcherEP16cEventDispatcherI11SystemEventE @0x90a90c
    auto ValidateGameSessionToken(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, SystemAddress const&, RakNetGUID const&); // _ZN15cAccountManager24ValidateGameSessionTokenERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERKN6RakNet13SystemAddressERKNS9_10RakNetGUIDE @0x90aa64
    auto GetCachedGameSessionToken(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cAccountManager25GetCachedGameSessionTokenERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x90a9a4
    auto Login(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned int); // _ZN15cAccountManager5LoginERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEj @0x90a184
    auto Login(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool const&, unsigned int); // _ZN15cAccountManager5LoginERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_S8_RKbj @0x909fd0
    auto Logout(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cAccountManager6LogoutERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x90a360
    auto Update(float); // _ZN15cAccountManager6UpdateEf @0x909e1c
    auto SetGame(cGame*); // _ZN15cAccountManager7SetGameEP5cGame @0x909b64
    auto LogoutAll(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cAccountManager9LogoutAllERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_ @0x90a520
};

// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct cTwitchManager {
    void* pVtable;
    tCheshireCat_Twitch* pCheshireCat; // retypeJ-D: name prior: pCheshireCat pattern matches cShardManager->tCheshireCat_Shard (B-proven there); tCheshireCat_Twit
    int32_t nTVInitialized;
    Timer Timer;
    uint8_t bDeferredInit;
    uint8_t p_gap_0x15[3];
    uint8_t pM_username[4];
    uint8_t bEnabled;
    int32_t nState;
    uint8_t pM_channelName[4];
};

// ---------------------------------------------------------------------------
// Net / RakNet
// ---------------------------------------------------------------------------
struct LuaHttpQuery : public cSingleton<LuaHttpQuery>, public AsyncCallbackRecipient { // secondary base AsyncCallbackRecipient @+0x8 (thunks in its vtable group)
    // (secondary base subobject at +0x8 per RTTI typeinfo)
    NdkTreeHead mRequests; // inline ctor: [0x10]=this+0x18 (begin->end), [0x18]=0, [0x20]=0; AddRequestHandle 0x00894518 walks tree via [this+0x18]/[this+0x10]; map<uint64,RequestInfo>, nodes new(0x38) {key@0x20,pSim@0x28,state@0x30,handle@0x34}
    uint64_t qwRequestCounter; // inline ctor: puVar9[5]=1; AddRequestHandle 0x00894530: ldr x19,[x0,#0x28]; add x8,x19,#1; str — 64-bit handle counter
    Mutex mutex; // inline ctor: Mutex::Mutex(puVar9+6); AddRequestHandle: Lock/Unlock (0x00e92ea0/0x00e92eb0) on this+0x30; D1 calls ~Mutex(this+0x30)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~LuaHttpQuery(); // dtor D2 0x716594 / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto CancelCallbacks(cSimulation*); // _ZN12LuaHttpQuery15CancelCallbacksEP11cSimulation @0x894760
    auto CompleteRequest(unsigned long, cSimulation*&, int&); // _ZN12LuaHttpQuery15CompleteRequestEmRP11cSimulationRi @0x894644
    auto AddRequestHandle(cSimulation*, int); // _ZN12LuaHttpQuery16AddRequestHandleEP11cSimulationi @0x894518
    auto QueryServerComplete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN12LuaHttpQuery19QueryServerCompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x8949b0
    auto Submit(cSimulation*, int, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, long, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN12LuaHttpQuery6SubmitEP11cSimulationiRKNSt6__ndk112basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEESA_SA_lSA_ @0x894c3c
};

// 2.3.1: 0xb8-byte inline request payload embedded by value at CurlRequest+0x08 (copy ctor 0x9a87d8, dtor 0x9a8c80-0x9a8c8c from +0x08).
struct HttpRequest2 {
    uint8_t UNKNOWN_0x00[8]; // 0x00-0x07; outer 0x08-0x0f; opaque head
    cStdString strM_url; // 0x08-0x1f; outer 0x10; SetupCurlHandle CURLOPT_URL (0x9aa7f8)
    cStdString strM_0x20; // 0x20-0x37; outer 0x28; copied at 0x9aa688-0x9aa710
    NdkVector vec_0x38; // 0x38-0x4f; outer 0x40; 24B-element string vector copied at 0x9aa688-0x9aa710
    cStdString strM_postData; // 0x50-0x67; outer 0x58; SetupCurlHandle POSTFIELDS (0x271f)
    uint8_t UNKNOWN_0x68[24]; // 0x68-0x7f; outer 0x70-0x87; opaque
    int64_t lowSpeedTime; // 0x80-0x87; outer 0x88; passed to CURLOPT_LOW_SPEED_TIME (0x14) at 0x9aac14-0x9aac1c
    uint8_t UNKNOWN_0x88[16]; // 0x88-0x97; outer 0x90-0x9f; raw byte copy 0x9aa724-0x9aa740 // 2.3.1: unverified
    cStdString strM_authToken; // 0x98-0xaf; outer 0xa0; 'Authorization: Bearer' in SetupCurlHandle
    uint8_t UNKNOWN_0xb0[8]; // 0xb0-0xb7; outer 0xb8-0xbf; opaque tail
};

struct CurlRequest { // 2.3.1: POD (inline HttpRequest2 value subobject @0x08 + curl handles); sizeof 0x238 (0x9a87b4-0x9a87b8)
    uint32_t dwM_id; // 2.3.1: 0x9a87c0 reads 4B queue ID, 0x9a87d0 str w8,[x23],#0x8 writes +0x00
    uint8_t UNKNOWN_0x04[4]; // 2.3.1: gap between ID and the +0x08 value member // 2.3.1: unverified
    HttpRequest2 httpRequest; // 0x08-0xbf; value subobject (copy ctor 0x9a87d8, dtor 0x9a8c80-0x9a8c8c from +0x08)
    void* hCurl1; // 2.3.1: +0xc0 (shifted +0x18); 0x9a87ec write, 0x9a8c2c read, teardown 0x9a8c34
    void* hCurl2; // 2.3.1: +0xc8; 0x9aa830 ldr easy handle
    void* hCurl3; // 2.3.1: +0xd0; dtor 0x9a8c40 -> 0xdb8414
    void* hCurl4; // 2.3.1: +0xd8; dtor 0x9a8c48 -> 0xdb8414
    void* hCurl5; // 2.3.1: +0xe0; dtor 0x9a8c54 -> 0xdb80e4
    uint8_t UNKNOWN_0xE8[16]; // 2.3.1: 0xe8-0xf7; 0x9a87f0 writes +0xf0 // 2.3.1: unverified
    cStdString strResponse; // 2.3.1: added @0xf8; 0x9aaed0-0x9aaedc appends, dtor 0x9a8c70-0x9a8c7c (SSO)
    NdkVector responseBuf; // 2.3.1: +0x110 (shifted +0x18); 0x9aae98 add x0,x3,#0x110 + vector<char>::insert; dtor 0x9a8c60-0x9a8c6c
    uint8_t UNKNOWN_0x128[272]; // 2.3.1: 0x128-0x237 (old UNKNOWN_0x110 shifted +0x18); object ends 0x238 // 2.3.1: unverified
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetupCurlHandle(); // _ZN11CurlRequest15SetupCurlHandleEv @0x9a9414
    auto CurlWriteCallback(char*, unsigned long, unsigned long, void*); // _ZN11CurlRequest17CurlWriteCallbackEPcmmPv @0x9a999c
    auto CurlHeadersCallback(char*, unsigned long, unsigned long, void*); // _ZN11CurlRequest19CurlHeadersCallbackEPcmmPv @0x9a9978
    auto CurlHeadersCallbackImp(char*, unsigned long, unsigned long, void*); // _ZN11CurlRequest22CurlHeadersCallbackImpEPcmmPv @0x9a9a18
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cCachedPingResults {
    uint32_t UNKNOWN_0x0; // ctor decompile: this->nRbTreeHeader=0 (w 写 0x0)
    uint32_t UNKNOWN_0x4; // ctor decompile: pM_cachedPings[0..3]=0
    NdkTreeHead mapPings; // ctor: *(u8**)(0x8)=this+0x10 (__tree self-ref begin=&end_node); *(u64*)0x10=0; 0x18=0; dtor 0x0096c48c: __tree<__value_type<uint,ushort>>::destroy(this+0x4(=mech 0x8), *(node**)(mech 0x10)) 直证 tree@0x8..0x1f
    NdkVector vecPings; // ctor 尾: 0x20=new buffer(begin), 0x28=begin+size, 0x30=begin+5000*4(cap end); operator_new(uVar5<<2) realloc 直证
    bool bDirty; // dtor: if (this[1].pM_cachedPings[8](=0x38 字节) != 0) SaveCached(this)
    uint8_t UNKNOWN_0x39[3]; // ctor 未写
    uint32_t nCapCount; // ctor 尾: *(uint*)(mech this[1].pM_cachedPings+0xc = 0x3c) = cached_ping_size(默认 5000, NETWORK/cached_ping_size 设置)
    cMasterServer* pMasterServer; // ctor: this[1].nMapNodeCount+pM_hashCache[0..3](=0x40..0x47) 合写 8B param_2 (cMasterServer*); retypeJ-B
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto LoadCached(); // _ZN18cCachedPingResults10LoadCachedEv @0x96ccc4
    auto SaveCached(); // _ZN18cCachedPingResults10SaveCachedEv @0x96c4f8
    auto OnLoadCached(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN18cCachedPingResults12OnLoadCachedEbPKcS1_jjPv @0x96cdfc
    auto OnSaveCached(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN18cCachedPingResults12OnSaveCachedEbPKcS1_jjPv @0x96ceb4
    auto SetCached(unsigned int, int); // _ZN18cCachedPingResults9SetCachedEji @0x96c8dc
    auto SetCached(tServerListing const&, int); // _ZN18cCachedPingResults9SetCachedERK14tServerListingi @0x96c8ac
};

struct cGiftingManager {
    void* pVtable; // str xzr,[x0] @0x0090bf8c (ctor zeroes; vtable store not observed)
    uint32_t nState; // str wzr,[x0,#0x8] @0x0090bf90
    uint8_t UNKNOWN_0x0c[4]; // pad
    NdkListNode_GiftItemStruct* pM_giftItems_next; // stp x20,x20,[x0,#0x10] circular list self-refs (x20=this+0x10) @0x0090bf94; baseline pM_listA_next/prev; retypeK-B
    NdkListNode_GiftItemStruct* pM_giftItems_prev; // stp x20,x20,[x0,#0x10] second slot @0x0090bf94; retypeK-B
    uint64_t qwList_0x20; // str xzr,[x0,#0x20] @0x0090bf98 (list count)
    Mutex Mutex_1; // Mutex ctor bl 0x00e930f0 on x21=this+0x28 @0x0090bfa0; 48B -> 0x57
    NdkTreeNode_GiftMap* pM_unverifiedReceipts_next; // str x26(=this+0x60),[x22,#0x58]! circular self-ref @0x0090bfb0; retypeK-B
    NdkTreeNode_GiftMap* pM_unverifiedReceipts_prev; // str xzr,[x26,#0x60]! -> prev-node base this+0x60 @0x0090bfac; retypeK-B
    uint64_t qwUnverifiedCount; // stp xzr,x23,[x22,#0x10] first slot @0x0090bfbc
    NdkTreeHead pM_giftItems_map; // self-refs stp x23(=this+0x70),xzr @0x78 / stp xzr,x23... region 0x70-0x87 zeroed+self-ref'd @0x0090bfbc-c4; UnverifiedReceiptStruct sort fn 0x0090e994 references this map
    Mutex Mutex_2; // Mutex ctor bl 0x00e930f0 on x25=this+0x88 @0x0090bfc8; 48B -> 0xb7
    cGame* pField_0xb8; // str x24,[x19,#0xb8] param_1 @0x0090bfd0; retypeJ-A: ctor cGiftingManager(cGame*) (dynsym); android-batch-b13.md: param@0xb8; comment: str x24(param_1),[x19,#0xb8]
    HttpRequester* pHttpRequester; // str x0,[x19,#0xc0] of NewHttpRequester(3,*(param+0x70),0) result @0x0090bfe0; retypeK-C
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto AddGiftItem(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned long const&, cHashedString const&); // _ZN15cGiftingManager11AddGiftItemERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERKmRK13cHashedString @0x90d274
    // [dropped: signature failed clang] auto AddGiftItem(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned long const&, cHashedString const&, std::__ndk1::list<GiftItemStruct, std::__ndk1::allocator<GiftItemStruct> >*); // _ZN15cGiftingManager11AddGiftItemERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERKmRK13cHashedStringPNS0_4listINS_14GiftItemStructENS4_ISF_EEEE @0x90e194
    auto GetGiftItems(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cGiftingManager12GetGiftItemsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x90de44
    auto OpenGiftItem(cNetworkClientObject2*, unsigned long const&, cHashedString&); // _ZN15cGiftingManager12OpenGiftItemEP21cNetworkClientObject2RKmR13cHashedString @0x90df38
    auto ClearGiftItems(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cGiftingManager14ClearGiftItemsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x90e2b0
    // [dropped: signature failed clang] auto ClearGiftItems(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::list<GiftItemStruct, std::__ndk1::allocator<GiftItemStruct> >*); // _ZN15cGiftingManager14ClearGiftItemsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEPNS0_4listINS_14GiftItemStructENS4_ISA_EEEE @0x90e328
    auto RemoveGiftItem(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned long const&, cHashedString&); // _ZN15cGiftingManager14RemoveGiftItemERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERKmR13cHashedString @0x90e0d8
    // [dropped: signature failed clang] auto RemoveGiftItem(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned long const&, cHashedString&, std::__ndk1::list<GiftItemStruct, std::__ndk1::allocator<GiftItemStruct> >*); // _ZN15cGiftingManager14RemoveGiftItemERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERKmR13cHashedStringPNS0_4listINS_14GiftItemStructENS4_ISE_EEEE @0x90e230
    auto Debug_LocalGift(); // _ZN15cGiftingManager15Debug_LocalGiftEv @0x90cb6c
    auto ClearItemReceipts(); // _ZN15cGiftingManager17ClearItemReceiptsEv @0x90d440
    auto StopTrackingGifts(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cGiftingManager17StopTrackingGiftsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x90de78
    auto ReceiveItemReceipt(long const&); // _ZN15cGiftingManager18ReceiveItemReceiptERKl @0x90d1bc
    auto StartTrackingGifts(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool); // _ZN15cGiftingManager18StartTrackingGiftsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEb @0x90dd58
    auto VerifyGiftReceipts(); // _ZN15cGiftingManager18VerifyGiftReceiptsEv @0x90cb70
    auto DeserializeGiftItems(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, BitStream&); // _ZN15cGiftingManager20DeserializeGiftItemsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERN6RakNet9BitStreamE @0x90e5b4
    auto SendItemDropHeartbeat(float); // _ZN15cGiftingManager21SendItemDropHeartbeatEf @0x90c25c
    auto ResetItemDropHeartbeat(); // _ZN15cGiftingManager22ResetItemDropHeartbeatEv @0x90c254
    auto Debug_ForceHeartbeatGift(char const*); // _ZN15cGiftingManager24Debug_ForceHeartbeatGiftEPKc @0x90cb68
    // [dropped: signature failed clang] auto ReceiveUnverifiedReceipt(BitStream*, RakNet::Packet*); // _ZN15cGiftingManager24ReceiveUnverifiedReceiptEPN6RakNet9BitStreamEPNS0_6PacketE @0x90d7ac
    auto VerifyGiftReceipts_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN15cGiftingManager27VerifyGiftReceipts_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x90cee4
    // [dropped: signature failed clang] auto ReceiveInventoryNotification(BitStream*, RakNet::Packet*); // _ZN15cGiftingManager28ReceiveInventoryNotificationEPN6RakNet9BitStreamEPNS0_6PacketE @0x90dafc
    auto SendItemDropHeartbeat_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN15cGiftingManager30SendItemDropHeartbeat_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x90c924
    auto Update(float); // _ZN15cGiftingManager6UpdateEf @0x90d534
};

struct DontStarveGameService { // polymorphic (vtable _ZTV21DontStarveGameService @0xec6130); explicit pVtable dropped — implicit vptr
    DontStarveSystemService* pSystemService; // stp x8,x1,[x0] second slot = param_2 (DontStarveSystemService*) @0x0076435c; retypeJ-B
    uint32_t nField_0x10; // stp xzr,xzr,[x0,#0x10] @0x00764350
    uint32_t nField_0x14; // stp xzr,xzr,[x0,#0x10] upper half @0x00764350
    uint8_t UNKNOWN_0x18[8]; // zeroed @0x00764350
    NdkTreeHead pM_achievements; // self-ref str x22(=this+0x28),[x19,#0x20]! @0x00764348 + str xzr,[x22,#0x28]! @0x00764344 + str xzr,[x0,#0x30] (count=0); tree 0x20-0x37
    cStdString str_0x38; // assign(this+0x38,"") bl 0x00e934c0 @0x0076437c
    cStdString str_0x50; // assign(this+0x50,"") bl 0x00e934c0 @0x0076438c
    bool bField_0x68; // strb wzr,[x0,#0x68] @0x00764364
    uint8_t pPad_0x69[7]; // tail pad to 0x70
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~DontStarveGameService(); // dtor D2 0x7643fc / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto RegisterLua(lua_State*); // _ZN21DontStarveGameService11RegisterLuaEP9lua_State @0x7644e4
    auto RegisterSim(cSimulation*); // _ZN21DontStarveGameService11RegisterSimEP11cSimulation @0x764588
    auto UnregisterSim(cSimulation*); // _ZN21DontStarveGameService13UnregisterSimEP11cSimulation @0x764658
    auto NotifyPresence(char const*, int, int, GameService_PlayerId const&); // _ZN21DontStarveGameService14NotifyPresenceEPKciiRKN11GameService8PlayerIdE @0x764f50
    auto NotifyProgress(char const*, float, GameService_PlayerId const&); // _ZN21DontStarveGameService14NotifyProgressEPKcfRKN11GameService8PlayerIdE @0x7650c0
    auto AwardAchievement(cHashedString const&, GameService_PlayerId const&); // _ZN21DontStarveGameService16AwardAchievementERK13cHashedStringRKN11GameService8PlayerIdE @0x764a20
    auto ResetAchievements(); // _ZN21DontStarveGameService17ResetAchievementsEv @0x764a1c
    auto OnPlayerRegistered(GameService_Result const&, void*); // _ZN21DontStarveGameService18OnPlayerRegisteredERKN11GameService6ResultEPv @0x765228
    auto RegisterAchievement(char const*, GameService_AchievementId const&); // _ZN21DontStarveGameService19RegisterAchievementEPKcRKN11GameService13AchievementIdE @0x764888
    auto OnAchievementAwarded(GameService_Result const&, void*); // _ZN21DontStarveGameService20OnAchievementAwardedERKN11GameService6ResultEPv @0x764ba0
    auto OnPlayerUnregistered(GameService_Result const&, void*); // _ZN21DontStarveGameService20OnPlayerUnregisteredERKN11GameService6ResultEPv @0x7656d0
    auto RegisterInitialPlayer(GameService_PlayerId); // _ZN21DontStarveGameService21RegisterInitialPlayerEN11GameService8PlayerIdE @0x7659ec
    auto RegisterSecondaryPlayer(GameService_PlayerId); // _ZN21DontStarveGameService23RegisterSecondaryPlayerEN11GameService8PlayerIdE @0x765af0
    auto UnregisterInitialPlayer(GameService_PlayerId); // _ZN21DontStarveGameService23UnregisterInitialPlayerEN11GameService8PlayerIdE @0x765a88
    auto AwardAchievementProgress(cHashedString const&, GameService_PlayerId const&, int); // _ZN21DontStarveGameService24AwardAchievementProgressERK13cHashedStringRKN11GameService8PlayerIdEi @0x764e10
    auto OnInitialPlayerRegistered(GameService_Result const&, void*); // _ZN21DontStarveGameService25OnInitialPlayerRegisteredERKN11GameService6ResultEPv @0x764720
    auto UnregisterSecondaryPlayer(GameService_PlayerId); // _ZN21DontStarveGameService25UnregisterSecondaryPlayerEN11GameService8PlayerIdE @0x765b8c
    auto AssignPlayerToGameInstance(GameService_PlayerInfo const*, int); // _ZN21DontStarveGameService26AssignPlayerToGameInstanceEPKN11GameService10PlayerInfoEi @0x7652ac
    auto PlayerSigninStateChangedCB(GameService_PlayerId const&, bool, cNetID2 const&); // _ZN21DontStarveGameService26PlayerSigninStateChangedCBERKN11GameService8PlayerIdEbRK7cNetID2 @0x765858
    auto OnInitialPlayerUnregistered(GameService_Result const&, void*); // _ZN21DontStarveGameService27OnInitialPlayerUnregisteredERKN11GameService6ResultEPv @0x765448
    auto UnassignPlayerFromGameInstance(cGame*); // _ZN21DontStarveGameService30UnassignPlayerFromGameInstanceEP5cGame @0x7654d0
    auto Update(int); // _ZN21DontStarveGameService6UpdateEi @0x764660
    auto NotifyPresence(lua_State*); // _ZN21DontStarveGameService8LuaProxy14NotifyPresenceEP9lua_State @0x7662d0
    auto NotifyProgress(lua_State*); // _ZN21DontStarveGameService8LuaProxy14NotifyProgressEP9lua_State @0x7662d8
    auto AwardAchievement(lua_State*); // _ZN21DontStarveGameService8LuaProxy16AwardAchievementEP9lua_State @0x765d48
    auto ResetAchievements(lua_State*); // _ZN21DontStarveGameService8LuaProxy17ResetAchievementsEP9lua_State @0x765cd8
    auto RegisterAchievement(lua_State*); // _ZN21DontStarveGameService8LuaProxy19RegisterAchievementEP9lua_State @0x765bfc
    auto GetPlayerInfoFromIndex(lua_State*); // _ZN21DontStarveGameService8LuaProxy22GetPlayerInfoFromIndexEP9lua_State @0x7664b4
    auto AwardAchievementProgress(lua_State*); // _ZN21DontStarveGameService8LuaProxy24AwardAchievementProgressEP9lua_State @0x766014
    auto GetUserNameForGameInstance(lua_State*); // _ZN21DontStarveGameService8LuaProxy26GetUserNameForGameInstanceEP9lua_State @0x766698
    auto Register(lua_State*, DontStarveGameService*); // _ZN21DontStarveGameService8LuaProxy8RegisterEP9lua_StatePS_ @0x764538
};

struct DontStarveSystemService { // 2.3.1: sizeof fixed per adjudicate-size-G6 — alloc 0x208 (0x708958 mov w0,#0x208) and ctor 0x767880 max store 0x200 (+8 = 0x208). AsyncCallbackRecipient is the secondary base at +0x8 (pCallbackListHead == nField_0x08); the primary vptr is implicit.
    uint64_t nField_0x08; // str xzr,[x20,#0x8]! @0x007699cc; doubles as the AsyncCallbackRecipient subobject's list head
    uint8_t UNKNOWN_0x10[16]; // str xzr,[x24,#0x10]! + stp xzr,xzr,[x0,#0x18] @0x007699d0-d8
    uint8_t UNKNOWN_0x20[8]; // ctor silent (gap before Mutex)
    Mutex Mutex_0x28; // Mutex ctor bl 0x00e930f0 on x21=this+0x28 @0x007699e0; 48B -> 0x57
    bool bField_0x58; // strb w8(1),[x19,#0x58] @0x007699f0
    uint8_t UNKNOWN_0x59[7]; // pad
    uint8_t pCallbacks[192]; // 12x16B delegate objects 0x60-0x11f: zeroed stp q0,q0 @0x60/0x80/0xa0/0xc0/0xe0/0x100 (0x009699f4-0a8) then 12 vtable-pair stores stp x19,x8/x9/xzr @0x60-0x117 (0x00969a4c-aa8)
    GameService_PlayerId m_playerId; // bl 0x00e968e0 sub-ctor on this+0x120 @0x00769a10; 0x24B (baseline pM_playerId[36])
    uint8_t UNKNOWN_0x144[164]; // ctor silent 0x144-0x1e7; 164B (2.3.1: was 165, one byte overran 0x1e8)
    uint32_t nStorageState; // str wzr,[x19,#0x1e8] @0x00769a1c (baseline nStorageStateA/B region)
    uint8_t UNKNOWN_0x1ec[4]; // ctor silent
    NdkTreeHead map_0x1f0; // double self-ref stp x8,x8,[x19,#0x1f0] (x8=this+0x1f0) @0x00769a2c; str xzr,[x19,#0x200] count=0 @0x00769a18; 24B -> 0x208
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~DontStarveSystemService(); // dtor D2 0x76ac84 / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto OnFileSaved(SystemService_Result const&, void*); // _ZN23DontStarveSystemService11OnFileSavedERKN13SystemService6ResultEPv @0x76a4c0
    auto RegisterLua(lua_State*); // _ZN23DontStarveSystemService11RegisterLuaEP9lua_State @0x76b6c4
    auto RegisterSim(cSimulation*); // _ZN23DontStarveSystemService11RegisterSimEP11cSimulation @0x76b718
    auto SetStalling(bool); // _ZN23DontStarveSystemService11SetStallingEb @0x7684e8
    auto OnFileLoaded(SystemService_Result const&, void*); // _ZN23DontStarveSystemService12OnFileLoadedERKN13SystemService6ResultEPv @0x76a250
    auto RegisterGame(cGame*); // _ZN23DontStarveSystemService12RegisterGameEP5cGame @0x76b924
    auto EnableStorage(cGame*, bool); // _ZN23DontStarveSystemService13EnableStorageEP5cGameb @0x768c30
    auto OnFileChecked(SystemService_Result const&, void*); // _ZN23DontStarveSystemService13OnFileCheckedERKN13SystemService6ResultEPv @0x76a7b4
    auto OnFileDeleted(SystemService_Result const&, void*); // _ZN23DontStarveSystemService13OnFileDeletedERKN13SystemService6ResultEPv @0x76a6fc
    auto OnSystemEvent(SystemService_Event const&, void*); // _ZN23DontStarveSystemService13OnSystemEventERKN13SystemService5EventEPv @0x769cd8
    auto UnregisterSim(cSimulation*); // _ZN23DontStarveSystemService13UnregisterSimEP11cSimulation @0x76b89c
    auto EnableAutosave(cGame*, bool); // _ZN23DontStarveSystemService14EnableAutosaveEP5cGameb @0x768d10
    auto GetInErrorMode(cGame*); // _ZN23DontStarveSystemService14GetInErrorModeEP5cGame @0x769078
    auto PrepareStorage(cGame*); // _ZN23DontStarveSystemService14PrepareStorageEP5cGame @0x76855c
    auto RestoreStorage(cGame*); // _ZN23DontStarveSystemService14RestoreStorageEP5cGame @0x768a70
    auto SetInErrorMode(cGame*, bool); // _ZN23DontStarveSystemService14SetInErrorModeEP5cGameb @0x769004
    auto OverwriteStorage(cGame*); // _ZN23DontStarveSystemService16OverwriteStorageEP5cGame @0x7688a4
    auto OnStoragePrepared(SystemService_Result const&, void*); // _ZN23DontStarveSystemService17OnStoragePreparedERKN13SystemService6ResultEPv @0x769d3c
    auto OnStorageRestored(SystemService_Result const&, void*); // _ZN23DontStarveSystemService17OnStorageRestoredERKN13SystemService6ResultEPv @0x76a08c
    auto ClearGroupPlayInfo(); // _ZN23DontStarveSystemService18ClearGroupPlayInfoEv @0x769c58
    auto ClearLastOperation(cGame*); // _ZN23DontStarveSystemService18ClearLastOperationEP5cGame @0x7691cc
    auto OnStorageOverwritten(SystemService_Result const&, void*); // _ZN23DontStarveSystemService20OnStorageOverwrittenERKN13SystemService6ResultEPv @0x769ec8
    auto OnSessionDataObtained(std::__ndk1::vector<char, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN23DontStarveSystemService21OnSessionDataObtainedERKNSt6__ndk16vectorIcNS0_9allocatorIcEEEEbiPv @0x76b930
    auto UpdateDisplaySafeArea(); // _ZN23DontStarveSystemService21UpdateDisplaySafeAreaEv @0x76b894
    auto DeletePersistentStorage(PersistentStorage*); // _ZN23DontStarveSystemService23DeletePersistentStorageEP17PersistentStorage @0x76b404
    auto OnCacheFileSynchronized(SystemService_Result const&, void*); // _ZN23DontStarveSystemService23OnCacheFileSynchronizedERKN13SystemService6ResultEPv @0x76a86c
    auto UpdateMoviePlayerStatus(); // _ZN23DontStarveSystemService23UpdateMoviePlayerStatusEv @0x76b92c
    auto RegisterGameInstanceUser(char const*, cGame*); // _ZN23DontStarveSystemService24RegisterGameInstanceUserEPKcP5cGame @0x76aec0
    auto SetOnStoragePreparedHandler(cGame*); // _ZN23DontStarveSystemService27SetOnStoragePreparedHandlerEP5cGame @0x768758
    auto SynchronizeCacheWithStorage(PerInstanceData*); // _ZN23DontStarveSystemService27SynchronizeCacheWithStorageEPNS_15PerInstanceDataE @0x76b0a8
    // [dropped: signature failed clang] auto Retry(cGame*, Operation, char const*); // _ZN23DontStarveSystemService5RetryEP5cGameNS_9OperationEPKc @0x768df0
    auto Update(cGame*); // _ZN23DontStarveSystemService6UpdateEP5cGame @0x76b91c
};

struct cNetworkLuaProxy : public cEventListener<cGameEvent>, public AsyncCallbackRecipient { // secondary base AsyncCallbackRecipient @+0x20 (thunks in its vtable group)
    // (secondary base subobject at +0x20 per RTTI typeinfo)
    void* pNetworkContext; // ctor 0x00984f08: str x0,[x19,#0x28](fn 0x00e93cf0(param) 结果);随后经其 +0xb8→+0x1f0 注册 handler 0xd/0xe/0xf
    uint8_t UNKNOWN_0x30[4]; // 未 store 区
    uint32_t dwField_0x34; // ctor 0x00984ef0: stp wzr,wzr,[x0,#0x34](低字)
    uint32_t dwField_0x38; // 同上 stp 高字;尾 pad @0x3c
    uint8_t pad_0x3c[4]; // tail pad to anchor size
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cNetworkLuaProxy(); // dtor D2 0x984f7c / D0 next slot
    virtual __ret HandleEvent(cGameEvent const&); // _ZN16cNetworkLuaProxy11HandleEventERK10cGameEvent @0x9854a4
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto BanForTime(lua_State*); // _ZN16cNetworkLuaProxy10BanForTimeEP9lua_State @0x987cb8
    auto Disconnect(lua_State*); // _ZN16cNetworkLuaProxy10DisconnectEP9lua_State @0x989700
    auto LeaveParty(lua_State*); // _ZN16cNetworkLuaProxy10LeavePartyEP9lua_State @0x9935b4
    auto CheckNoSpam(); // _ZN16cNetworkLuaProxy11CheckNoSpamEv @0x9871e0
    auto GetIsClient(lua_State*); // _ZN16cNetworkLuaProxy11GetIsClientEP9lua_State @0x985610
    auto GetIsServer(lua_State*); // _ZN16cNetworkLuaProxy11GetIsServerEP9lua_State @0x9855e0
    auto IsDedicated(lua_State*); // _ZN16cNetworkLuaProxy11IsDedicatedEP9lua_State @0x9856a4
    auto SetGameData(lua_State*); // _ZN16cNetworkLuaProxy11SetGameDataEP9lua_State @0x990c8c
    auto StartClient(lua_State*); // _ZN16cNetworkLuaProxy11StartClientEP9lua_State @0x985ba4
    auto StartInvite(lua_State*); // _ZN16cNetworkLuaProxy11StartInviteEP9lua_State @0x988938
    auto StartServer(lua_State*); // _ZN16cNetworkLuaProxy11StartServerEP9lua_State @0x985800
    auto AdvanceFrame(lua_State*); // _ZN16cNetworkLuaProxy12AdvanceFrameEP9lua_State @0x994be4
    auto BeginSession(lua_State*); // _ZN16cNetworkLuaProxy12BeginSessionEP9lua_State @0x989798
    auto CallShardRPC(lua_State*); // _ZN16cNetworkLuaProxy12CallShardRPCEP9lua_State @0x986940
    auto EndWorldSave(lua_State*); // _ZN16cNetworkLuaProxy12EndWorldSaveEP9lua_State @0x989878
    auto GetBlacklist(lua_State*); // _ZN16cNetworkLuaProxy12GetBlacklistEP9lua_State @0x987f44
    auto GetIsHosting(lua_State*); // _ZN16cNetworkLuaProxy12GetIsHostingEP9lua_State @0x9856e0
    auto GetMachineId(lua_State*); // _ZN16cNetworkLuaProxy12GetMachineIdEP9lua_State @0x994f40
    auto GetServerPVP(lua_State*); // _ZN16cNetworkLuaProxy12GetServerPVPEP9lua_State @0x992f78
    auto IsOnlineMode(lua_State*); // _ZN16cNetworkLuaProxy12IsOnlineModeEP9lua_State @0x992780
    auto PrintNetwork(lua_State*); // _ZN16cNetworkLuaProxy12PrintNetworkEP9lua_State @0x987054
    auto SetBlacklist(lua_State*); // _ZN16cNetworkLuaProxy12SetBlacklistEP9lua_State @0x988200
    auto AnnounceDeath(lua_State*); // _ZN16cNetworkLuaProxy13AnnounceDeathEP9lua_State @0x987554
    auto CallClientRPC(lua_State*); // _ZN16cNetworkLuaProxy13CallClientRPCEP9lua_State @0x9868a8
    auto DeleteCluster(lua_State*); // _ZN16cNetworkLuaProxy13DeleteClusterEP9lua_State @0x989820
    auto DeleteSession(lua_State*); // _ZN16cNetworkLuaProxy13DeleteSessionEP9lua_State @0x9897dc
    auto GetNetUpdates(lua_State*); // _ZN16cNetworkLuaProxy13GetNetUpdatesEP9lua_State @0x985670
    auto GetPartyTable(lua_State*); // _ZN16cNetworkLuaProxy13GetPartyTableEP9lua_State @0x993324
    auto GetPVPEnabled(lua_State*); // _ZN16cNetworkLuaProxy13GetPVPEnabledEP9lua_State @0x990500
    auto GetServerName(lua_State*); // _ZN16cNetworkLuaProxy13GetServerNameEP9lua_State @0x9905e8
    auto InviteToParty(lua_State*); // _ZN16cNetworkLuaProxy13InviteToPartyEP9lua_State @0x9934a0
    auto IsClanIDValid(lua_State*); // _ZN16cNetworkLuaProxy13IsClanIDValidEP9lua_State @0x98964c
    auto IsVoiceActive(lua_State*); // _ZN16cNetworkLuaProxy13IsVoiceActiveEP9lua_State @0x988804
    auto IsWhiteListed(lua_State*); // _ZN16cNetworkLuaProxy13IsWhiteListedEP9lua_State @0x993d30
    auto ListSnapshots(lua_State*); // _ZN16cNetworkLuaProxy13ListSnapshotsEP9lua_State @0x98fdb0
    auto ReportListing(lua_State*); // _ZN16cNetworkLuaProxy13ReportListingEP9lua_State @0x991ecc
    auto SearchServers(lua_State*); // _ZN16cNetworkLuaProxy13SearchServersEP9lua_State @0x986318
    auto SetAutopaused(lua_State*); // _ZN16cNetworkLuaProxy13SetAutopausedEP9lua_State @0x994a24
    auto SetOnlineMode(lua_State*); // _ZN16cNetworkLuaProxy13SetOnlineModeEP9lua_State @0x99281c
    auto SetServerTags(lua_State*); // _ZN16cNetworkLuaProxy13SetServerTagsEP9lua_State @0x988d98
    auto SystemMessage(lua_State*); // _ZN16cNetworkLuaProxy13SystemMessageEP9lua_State @0x987314
    auto AddToWhiteList(lua_State*); // _ZN16cNetworkLuaProxy14AddToWhiteListEP9lua_State @0x993bcc
    auto DoneLoadingMap(lua_State*); // _ZN16cNetworkLuaProxy14DoneLoadingMapEP9lua_State @0x989774
    auto EncodeUserPath(lua_State*); // _ZN16cNetworkLuaProxy14EncodeUserPathEP9lua_State @0x98dac4
    auto GetAveragePing(lua_State*); // _ZN16cNetworkLuaProxy14GetAveragePingEP9lua_State @0x987818
    auto GetClientTable(lua_State*); // _ZN16cNetworkLuaProxy14GetClientTableEP9lua_State @0x991628
    auto GetCountryCode(lua_State*); // _ZN16cNetworkLuaProxy14GetCountryCodeEP9lua_State @0x993010
    auto GetFriendsList(lua_State*); // _ZN16cNetworkLuaProxy14GetFriendsListEP9lua_State @0x993108
    auto GetIsMigrating(lua_State*); // _ZN16cNetworkLuaProxy14GetIsMigratingEP9lua_State @0x994e10
    auto GetItemsBranch(lua_State*); // _ZN16cNetworkLuaProxy14GetItemsBranchEP9lua_State @0x9946b8
    auto GetPlayerCount(lua_State*); // _ZN16cNetworkLuaProxy14GetPlayerCountEP9lua_State @0x992c84
    auto IsServerPaused(lua_State*); // _ZN16cNetworkLuaProxy14IsServerPausedEP9lua_State @0x994b5c
    auto SendInvitation(lua_State*); // _ZN16cNetworkLuaProxy14SendInvitationEP9lua_State @0x994eb0
    auto SendRPCToShard(lua_State*); // _ZN16cNetworkLuaProxy14SendRPCToShardEP9lua_State @0x986998
    auto ServerModSetup(lua_State*); // _ZN16cNetworkLuaProxy14ServerModSetupEP9lua_State @0x992ff8
    auto SetPartyServer(lua_State*); // _ZN16cNetworkLuaProxy14SetPartyServerEP9lua_State @0x9935e4
    auto SetPlayerMuted(lua_State*); // _ZN16cNetworkLuaProxy14SetPlayerMutedEP9lua_State @0x9886c4
    auto StartWorldSave(lua_State*); // _ZN16cNetworkLuaProxy14StartWorldSaveEP9lua_State @0x989860
    auto ViewNetFriends(lua_State*); // _ZN16cNetworkLuaProxy14ViewNetFriendsEP9lua_State @0x991eac
    auto ViewNetProfile(lua_State*); // _ZN16cNetworkLuaProxy14ViewNetProfileEP9lua_State @0x991e8c
    auto GetLanguageCode(lua_State*); // _ZN16cNetworkLuaProxy15GetLanguageCodeEP9lua_State @0x993048
    auto GetNetIdForUser(lua_State*); // _ZN16cNetworkLuaProxy15GetNetIdForUserEP9lua_State @0x990350
    auto GetServerClanID(lua_State*); // _ZN16cNetworkLuaProxy15GetServerClanIDEP9lua_State @0x992ec4
    auto HasCachedUserID(lua_State*); // _ZN16cNetworkLuaProxy15HasCachedUserIDEP9lua_State @0x9926a4
    auto SendRPCToClient(lua_State*); // _ZN16cNetworkLuaProxy15SendRPCToClientEP9lua_State @0x9868e8
    auto SendRPCToServer(lua_State*); // _ZN16cNetworkLuaProxy15SendRPCToServerEP9lua_State @0x986850
    auto SetServerPaused(lua_State*); // _ZN16cNetworkLuaProxy15SetServerPausedEP9lua_State @0x9947e4
    auto SetWorldGenData(lua_State*); // _ZN16cNetworkLuaProxy15SetWorldGenDataEP9lua_State @0x990d2c
    auto AllowConnections(lua_State*); // _ZN16cNetworkLuaProxy16AllowConnectionsEP9lua_State @0x994458
    auto GetCloudServerId(lua_State*); // _ZN16cNetworkLuaProxy16GetCloudServerIdEP9lua_State @0x99447c
    auto GetDefaultClanID(lua_State*); // _ZN16cNetworkLuaProxy16GetDefaultClanIDEP9lua_State @0x9895c4
    auto GetIsServerAdmin(lua_State*); // _ZN16cNetworkLuaProxy16GetIsServerAdminEP9lua_State @0x992954
    auto GetIsServerOwner(lua_State*); // _ZN16cNetworkLuaProxy16GetIsServerOwnerEP9lua_State @0x985780
    auto GetLocalUserName(lua_State*); // _ZN16cNetworkLuaProxy16GetLocalUserNameEP9lua_State @0x994068
    auto GetServerLANOnly(lua_State*); // _ZN16cNetworkLuaProxy16GetServerLANOnlyEP9lua_State @0x992fb4
    auto GetServerListing(lua_State*); // _ZN16cNetworkLuaProxy16GetServerListingEP9lua_State @0x99053c
    auto SearchLANServers(lua_State*); // _ZN16cNetworkLuaProxy16SearchLANServersEP9lua_State @0x9863e8
    auto SetIsWorldSaving(lua_State*); // _ZN16cNetworkLuaProxy16SetIsWorldSavingEP9lua_State @0x994294
    auto AnnounceResurrect(lua_State*); // _ZN16cNetworkLuaProxy17AnnounceResurrectEP9lua_State @0x987648
    auto AutoJoinLanServer(lua_State*); // _ZN16cNetworkLuaProxy17AutoJoinLanServerEP9lua_State @0x9864b8
    auto CanSendInvitation(lua_State*); // _ZN16cNetworkLuaProxy17CanSendInvitationEP9lua_State @0x994e48
    auto DeleteUserSession(lua_State*); // _ZN16cNetworkLuaProxy17DeleteUserSessionEP9lua_State @0x98d6c4
    auto GetServerClanOnly(lua_State*); // _ZN16cNetworkLuaProxy17GetServerClanOnlyEP9lua_State @0x992f00
    auto GetServerGameMode(lua_State*); // _ZN16cNetworkLuaProxy17GetServerGameModeEP9lua_State @0x992d44
    auto GetServerListings(lua_State*); // _ZN16cNetworkLuaProxy17GetServerListingsEP9lua_State @0x986578
    auto GetServerModNames(lua_State*); // _ZN16cNetworkLuaProxy17GetServerModNamesEP9lua_State @0x990ab0
    auto IncrementSnapshot(lua_State*); // _ZN16cNetworkLuaProxy17IncrementSnapshotEP9lua_State @0x98dc38
    auto IsHostOnBlockList(lua_State*); // _ZN16cNetworkLuaProxy17IsHostOnBlockListEP9lua_State @0x987e6c
    auto SendModRPCToShard(lua_State*); // _ZN16cNetworkLuaProxy17SendModRPCToShardEP9lua_State @0x9869c4
    auto SendRemoteExecute(lua_State*); // _ZN16cNetworkLuaProxy17SendRemoteExecuteEP9lua_State @0x992418
    auto SetLobbyCharacter(lua_State*); // _ZN16cNetworkLuaProxy17SetLobbyCharacterEP9lua_State @0x986c90
    auto SetServerPassword(lua_State*); // _ZN16cNetworkLuaProxy17SetServerPasswordEP9lua_State @0x988c7c
    auto TruncateSnapshots(lua_State*); // _ZN16cNetworkLuaProxy17TruncateSnapshotsEP9lua_State @0x98dc68
    auto AnnounceVoteResult(lua_State*); // _ZN16cNetworkLuaProxy18AnnounceVoteResultEP9lua_State @0x988a34
    auto DownloadServerMods(lua_State*); // _ZN16cNetworkLuaProxy18DownloadServerModsEP9lua_State @0x993008
    auto GetCurrentSnapshot(lua_State*); // _ZN16cNetworkLuaProxy18GetCurrentSnapshotEP9lua_State @0x98db94
    auto GetDefaultClanOnly(lua_State*); // _ZN16cNetworkLuaProxy18GetDefaultClanOnlyEP9lua_State @0x9895ec
    auto GetDefaultGameMode(lua_State*); // _ZN16cNetworkLuaProxy18GetDefaultGameModeEP9lua_State @0x9892f0
    auto GetServerIntention(lua_State*); // _ZN16cNetworkLuaProxy18GetServerIntentionEP9lua_State @0x992d90
    auto GetServerPlaystyle(lua_State*); // _ZN16cNetworkLuaProxy18GetServerPlaystyleEP9lua_State @0x992e3c
    auto GetUserSessionFile(lua_State*); // _ZN16cNetworkLuaProxy18GetUserSessionFileEP9lua_State @0x98ac78
    auto IsSearchingServers(lua_State*); // _ZN16cNetworkLuaProxy18IsSearchingServersEP9lua_State @0x9862a4
    auto JoinServerResponse(lua_State*); // _ZN16cNetworkLuaProxy18JoinServerResponseEP9lua_State @0x986110
    auto NotifyLoadingState(lua_State*); // _ZN16cNetworkLuaProxy18NotifyLoadingStateEP9lua_State @0x992544
    auto OnOnlineIDRecieved(std::__ndk1::vector<char, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN16cNetworkLuaProxy18OnOnlineIDRecievedERKNSt6__ndk16vectorIcNS0_9allocatorIcEEEEbiPv @0x994ffc
    auto SendModRPCToClient(lua_State*); // _ZN16cNetworkLuaProxy18SendModRPCToClientEP9lua_State @0x986914
    auto SendModRPCToServer(lua_State*); // _ZN16cNetworkLuaProxy18SendModRPCToServerEP9lua_State @0x98687c
    auto SetCurrentSnapshot(lua_State*); // _ZN16cNetworkLuaProxy18SetCurrentSnapshotEP9lua_State @0x98dbd4
    auto SetDefaultClanInfo(lua_State*); // _ZN16cNetworkLuaProxy18SetDefaultClanInfoEP9lua_State @0x989538
    auto SetDefaultGameMode(lua_State*); // _ZN16cNetworkLuaProxy18SetDefaultGameModeEP9lua_State @0x9892ac
    auto SetIsClientInWorld(lua_State*); // _ZN16cNetworkLuaProxy18SetIsClientInWorldEP9lua_State @0x994118
    auto SetIsMatchStarting(lua_State*); // _ZN16cNetworkLuaProxy18SetIsMatchStartingEP9lua_State @0x9942d8
    auto SetServerPlaystyle(lua_State*); // _ZN16cNetworkLuaProxy18SetServerPlaystyleEP9lua_State @0x989224
    auto ToggleLANDebugging(lua_State*); // _ZN16cNetworkLuaProxy18ToggleLANDebuggingEP9lua_State @0x994d48
    auto BeginServerModSetup(lua_State*); // _ZN16cNetworkLuaProxy19BeginServerModSetupEP9lua_State @0x992ff0
    auto CleanupSessionCache(lua_State*); // _ZN16cNetworkLuaProxy19CleanupSessionCacheEP9lua_State @0x98c2b0
    auto GetAutosaverEnabled(lua_State*); // _ZN16cNetworkLuaProxy19GetAutosaverEnabledEP9lua_State @0x9904d0
    auto GetPartyChatHistory(lua_State*); // _ZN16cNetworkLuaProxy19GetPartyChatHistoryEP9lua_State @0x993814
    auto GetServerMaxPlayers(lua_State*); // _ZN16cNetworkLuaProxy19GetServerMaxPlayersEP9lua_State @0x992e88
    auto GetWorldSessionFile(lua_State*); // _ZN16cNetworkLuaProxy19GetWorldSessionFileEP9lua_State @0x98a664
    auto IsNetOverlayEnabled(lua_State*); // _ZN16cNetworkLuaProxy19IsNetOverlayEnabledEP9lua_State @0x991e6c
    auto LoadPermissionLists(lua_State*); // _ZN16cNetworkLuaProxy19LoadPermissionListsEP9lua_State @0x994020
    auto RemoveFromWhiteList(lua_State*); // _ZN16cNetworkLuaProxy19RemoveFromWhiteListEP9lua_State @0x993ebc
    auto SetIsWorldResetting(lua_State*); // _ZN16cNetworkLuaProxy19SetIsWorldResettingEP9lua_State @0x994250
    auto GenerateClusterToken(lua_State*); // _ZN16cNetworkLuaProxy20GenerateClusterTokenEP9lua_State @0x9920f0
    auto GetChildProcessError(lua_State*); // _ZN16cNetworkLuaProxy20GetChildProcessErrorEP9lua_State @0x994388
    auto GetDefaultClanAdmins(lua_State*); // _ZN16cNetworkLuaProxy20GetDefaultClanAdminsEP9lua_State @0x98961c
    auto GetDefaultMaxPlayers(lua_State*); // _ZN16cNetworkLuaProxy20GetDefaultMaxPlayersEP9lua_State @0x988b24
    auto GetDefaultPvpSetting(lua_State*); // _ZN16cNetworkLuaProxy20GetDefaultPvpSettingEP9lua_State @0x988fb4
    auto GetDefaultServerName(lua_State*); // _ZN16cNetworkLuaProxy20GetDefaultServerNameEP9lua_State @0x989330
    auto GetNetworkStatistics(lua_State*); // _ZN16cNetworkLuaProxy20GetNetworkStatisticsEP9lua_State @0x994044
    auto GetServerDescription(lua_State*); // _ZN16cNetworkLuaProxy20GetServerDescriptionEP9lua_State @0x9906a0
    auto GetServerFriendsOnly(lua_State*); // _ZN16cNetworkLuaProxy20GetServerFriendsOnlyEP9lua_State @0x992f3c
    auto GetServerHasPassword(lua_State*); // _ZN16cNetworkLuaProxy20GetServerHasPasswordEP9lua_State @0x9905ac
    auto GetServerIsDedicated(lua_State*); // _ZN16cNetworkLuaProxy20GetServerIsDedicatedEP9lua_State @0x990c14
    auto GetServerModsEnabled(lua_State*); // _ZN16cNetworkLuaProxy20GetServerModsEnabledEP9lua_State @0x990a74
    auto GetSessionIdentifier(lua_State*); // _ZN16cNetworkLuaProxy20GetSessionIdentifierEP9lua_State @0x9894f0
    auto HasNetworkConnection(lua_State*); // _ZN16cNetworkLuaProxy20HasNetworkConnectionEP9lua_State @0x994f10
    auto HasNewDynamicContent(lua_State*); // _ZN16cNetworkLuaProxy20HasNewDynamicContentEP9lua_State @0x994538
    auto HasPendingConnection(lua_State*); // _ZN16cNetworkLuaProxy20HasPendingConnectionEP9lua_State @0x986268
    auto IsNetIDPlatformValid(lua_State*); // _ZN16cNetworkLuaProxy20IsNetIDPlatformValidEP9lua_State @0x993af8
    auto PushClientTableToLua(lua_State*, tClientProxy const&); // _ZN16cNetworkLuaProxy20PushClientTableToLuaEP9lua_StateRKNS_12tClientProxyE @0x990e34
    auto SendSlashCmdToServer(lua_State*); // _ZN16cNetworkLuaProxy20SendSlashCmdToServerEP9lua_State @0x9869f0
    auto SerializeUserSession(lua_State*); // _ZN16cNetworkLuaProxy20SerializeUserSessionEP9lua_State @0x98b438
    auto SetDefaultMaxPlayers(lua_State*); // _ZN16cNetworkLuaProxy20SetDefaultMaxPlayersEP9lua_State @0x988ae4
    auto SetDefaultPvpSetting(lua_State*); // _ZN16cNetworkLuaProxy20SetDefaultPvpSettingEP9lua_State @0x988f70
    auto SetDefaultServerName(lua_State*); // _ZN16cNetworkLuaProxy20SetDefaultServerNameEP9lua_State @0x989268
    auto StopSearchingServers(lua_State*); // _ZN16cNetworkLuaProxy20StopSearchingServersEP9lua_State @0x9864dc
    auto DownloadServerDetails(lua_State*); // _ZN16cNetworkLuaProxy21DownloadServerDetailsEP9lua_State @0x986380
    auto GetChildProcessStatus(lua_State*); // _ZN16cNetworkLuaProxy21GetChildProcessStatusEP9lua_State @0x99431c
    auto GetClientTableForUser(lua_State*); // _ZN16cNetworkLuaProxy21GetClientTableForUserEP9lua_State @0x9913cc
    auto GetDefaultVoteEnabled(lua_State*); // _ZN16cNetworkLuaProxy21GetDefaultVoteEnabledEP9lua_State @0x9894c0
    auto GetIsMasterSimulation(lua_State*); // _ZN16cNetworkLuaProxy21GetIsMasterSimulationEP9lua_State @0x985640
    auto GetServerListingError(lua_State*); // _ZN16cNetworkLuaProxy21GetServerListingErrorEP9lua_State @0x9862e0
    auto OnSaveSessionComplete(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN16cNetworkLuaProxy21OnSaveSessionCompleteEbPKcS1_jjPv @0x98a5ec
    auto SerializeWorldSession(lua_State*); // _ZN16cNetworkLuaProxy21SerializeWorldSessionEP9lua_State @0x9899e0
    auto DeserializeUserSession(lua_State*); // _ZN16cNetworkLuaProxy22DeserializeUserSessionEP9lua_State @0x98bd94
    auto GetNumWorldgenAttempts(lua_State*); // _ZN16cNetworkLuaProxy22GetNumWorldgenAttemptsEP9lua_State @0x9943f4
    auto OnPlayerHistoryUpdated(lua_State*); // _ZN16cNetworkLuaProxy22OnPlayerHistoryUpdatedEP9lua_State @0x99383c
    auto SetCheckVersionOnQuery(lua_State*); // _ZN16cNetworkLuaProxy22SetCheckVersionOnQueryEP9lua_State @0x986470
    auto StopBroadcastingServer(lua_State*); // _ZN16cNetworkLuaProxy22StopBroadcastingServerEP9lua_State @0x992cc0
    auto GetClientMetricsForUser(lua_State*); // _ZN16cNetworkLuaProxy23GetClientMetricsForUserEP9lua_State @0x991d00
    auto GetDefaultLANOnlyServer(lua_State*); // _ZN16cNetworkLuaProxy23GetDefaultLANOnlyServerEP9lua_State @0x989148
    auto GetIsLocalServersActive(lua_State*); // _ZN16cNetworkLuaProxy23GetIsLocalServersActiveEP9lua_State @0x9857bc
    auto GetLatestDynamicContent(lua_State*); // _ZN16cNetworkLuaProxy23GetLatestDynamicContentEP9lua_State @0x994530
    auto GetServerIsClientHosted(lua_State*); // _ZN16cNetworkLuaProxy23GetServerIsClientHostedEP9lua_State @0x990c50
    auto OnContentUpdateComplete(bool, unsigned int); // _ZN16cNetworkLuaProxy23OnContentUpdateCompleteEbj @0x9944b8
    auto OnDeleteSessionComplete(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN16cNetworkLuaProxy23OnDeleteSessionCompleteEbPKcS1_jjPv @0x98dac0
    auto SendGroupPlayInvitation(lua_State*); // _ZN16cNetworkLuaProxy23SendGroupPlayInvitationEP9lua_State @0x994ee0
    auto SetDefaultLANOnlyServer(lua_State*); // _ZN16cNetworkLuaProxy23SetDefaultLANOnlyServerEP9lua_State @0x989104
    auto CancelCloudServerRequest(lua_State*); // _ZN16cNetworkLuaProxy24CancelCloudServerRequestEP9lua_State @0x985fac
    auto GetDefaultEncodeUserPath(lua_State*); // _ZN16cNetworkLuaProxy24GetDefaultEncodeUserPathEP9lua_State @0x989048
    auto GetDefaultServerLanguage(lua_State*); // _ZN16cNetworkLuaProxy24GetDefaultServerLanguageEP9lua_State @0x989440
    auto GetDefaultServerPassword(lua_State*); // _ZN16cNetworkLuaProxy24GetDefaultServerPasswordEP9lua_State @0x989480
    auto GetServerHasPresentAdmin(lua_State*); // _ZN16cNetworkLuaProxy24GetServerHasPresentAdminEP9lua_State @0x992a10
    auto GetServerModsDescription(lua_State*); // _ZN16cNetworkLuaProxy24GetServerModsDescriptionEP9lua_State @0x9907d8
    auto SendSpawnRequestToServer(lua_State*); // _ZN16cNetworkLuaProxy24SendSpawnRequestToServerEP9lua_State @0x986a38
    auto ServerModCollectionSetup(lua_State*); // _ZN16cNetworkLuaProxy24ServerModCollectionSetupEP9lua_State @0x993000
    auto SetDefaultServerLanguage(lua_State*); // _ZN16cNetworkLuaProxy24SetDefaultServerLanguageEP9lua_State @0x9893fc
    auto SetDefaultServerPassword(lua_State*); // _ZN16cNetworkLuaProxy24SetDefaultServerPasswordEP9lua_State @0x988b60
    auto TryDefaultEncodeUserPath(lua_State*); // _ZN16cNetworkLuaProxy24TryDefaultEncodeUserPathEP9lua_State @0x988fe4
    auto UpdatePlayingWithFriends(lua_State*); // _ZN16cNetworkLuaProxy24UpdatePlayingWithFriendsEP9lua_State @0x986ee8
    auto GetDefaultServerIntention(lua_State*); // _ZN16cNetworkLuaProxy25GetDefaultServerIntentionEP9lua_State @0x9891d0
    auto GetServerListingReadDirty(lua_State*); // _ZN16cNetworkLuaProxy25GetServerListingReadDirtyEP9lua_State @0x986544
    auto IsDedicatedOfflineCluster(lua_State*); // _ZN16cNetworkLuaProxy25IsDedicatedOfflineClusterEP9lua_State @0x992c48
    auto OnLoadUserSessionComplete(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN16cNetworkLuaProxy25OnLoadUserSessionCompleteEbPKcS1_jjPv @0x98bed8
    auto OnSaveMetaSessionComplete(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN16cNetworkLuaProxy25OnSaveMetaSessionCompleteEbPKcS1_jjPv @0x98a5e8
    auto SendResumeRequestToServer(lua_State*); // _ZN16cNetworkLuaProxy25SendResumeRequestToServerEP9lua_State @0x986f10
    auto SetDefaultServerIntention(lua_State*); // _ZN16cNetworkLuaProxy25SetDefaultServerIntentionEP9lua_State @0x989198
    auto GetCloudServerRequestState(lua_State*); // _ZN16cNetworkLuaProxy26GetCloudServerRequestStateEP9lua_State @0x985f70
    auto ListSnapshotsInClusterSlot(lua_State*); // _ZN16cNetworkLuaProxy26ListSnapshotsInClusterSlotEP9lua_State @0x990060
    auto OnReadSaveLocationComplete(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN16cNetworkLuaProxy26OnReadSaveLocationCompleteEbPKcS1_jjPv @0x98b3b0
    auto GetAllowIncomingConnections(lua_State*); // _ZN16cNetworkLuaProxy27GetAllowIncomingConnectionsEP9lua_State @0x9928a4
    auto GetAllowNewPlayersToConnect(lua_State*); // _ZN16cNetworkLuaProxy27GetAllowNewPlayersToConnectEP9lua_State @0x992918
    auto GetDefaultFriendsOnlyServer(lua_State*); // _ZN16cNetworkLuaProxy27GetDefaultFriendsOnlyServerEP9lua_State @0x9890d4
    auto GetDefaultServerDescription(lua_State*); // _ZN16cNetworkLuaProxy27GetDefaultServerDescriptionEP9lua_State @0x9893bc
    auto IsConsecutiveMatchForPlayer(lua_State*); // _ZN16cNetworkLuaProxy27IsConsecutiveMatchForPlayerEP9lua_State @0x994574
    auto NotifyAuthenticationFailure(lua_State*); // _ZN16cNetworkLuaProxy27NotifyAuthenticationFailureEP9lua_State @0x992c24
    auto OnDeleteMetaSessionComplete(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN16cNetworkLuaProxy27OnDeleteMetaSessionCompleteEbPKcS1_jjPv @0x98ee64
    auto OnWriteSaveLocationComplete(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN16cNetworkLuaProxy27OnWriteSaveLocationCompleteEbPKcS1_jjPv @0x98ee68
    auto ServerModsDownloadCompleted(lua_State*); // _ZN16cNetworkLuaProxy27ServerModsDownloadCompletedEP9lua_State @0x9921c4
    auto SetAllowIncomingConnections(lua_State*); // _ZN16cNetworkLuaProxy27SetAllowIncomingConnectionsEP9lua_State @0x992860
    auto SetAllowNewPlayersToConnect(lua_State*); // _ZN16cNetworkLuaProxy27SetAllowNewPlayersToConnectEP9lua_State @0x9928d4
    auto SetDefaultFriendsOnlyServer(lua_State*); // _ZN16cNetworkLuaProxy27SetDefaultFriendsOnlyServerEP9lua_State @0x989090
    auto SetDefaultServerDescription(lua_State*); // _ZN16cNetworkLuaProxy27SetDefaultServerDescriptionEP9lua_State @0x989378
    auto SetQuietBackendErrorsReason(lua_State*); // _ZN16cNetworkLuaProxy27SetQuietBackendErrorsReasonEP9lua_State @0x994d04
    auto SendWorldSaveRequestToMaster(lua_State*); // _ZN16cNetworkLuaProxy28SendWorldSaveRequestToMasterEP9lua_State @0x987024
    auto GetDefaultLocalWirelessServer(lua_State*); // _ZN16cNetworkLuaProxy29GetDefaultLocalWirelessServerEP9lua_State @0x989178
    auto GetLocalClientUserSessionFile(lua_State*); // _ZN16cNetworkLuaProxy29GetLocalClientUserSessionFileEP9lua_State @0x98a93c
    auto SendWorldResetRequestToServer(lua_State*); // _ZN16cNetworkLuaProxy29SendWorldResetRequestToServerEP9lua_State @0x986f38
    auto SetCloudServerInitiatorUserId(lua_State*); // _ZN16cNetworkLuaProxy29SetCloudServerInitiatorUserIdEP9lua_State @0x9896dc
    auto GetForceServerOnSeparateThread(lua_State*); // _ZN16cNetworkLuaProxy30GetForceServerOnSeparateThreadEP9lua_State @0x994de8
    auto SetForceServerOnSeparateThread(lua_State*); // _ZN16cNetworkLuaProxy30SetForceServerOnSeparateThreadEP9lua_State @0x994db4
    auto SpawnSeamlessPlayerReplacement(lua_State*); // _ZN16cNetworkLuaProxy30SpawnSeamlessPlayerReplacementEP9lua_State @0x986a88
    auto StartCloudServerRequestProcess(lua_State*); // _ZN16cNetworkLuaProxy30StartCloudServerRequestProcessEP9lua_State @0x985fd0
    auto TruncateSnapshotsInClusterSlot(lua_State*); // _ZN16cNetworkLuaProxy30TruncateSnapshotsInClusterSlotEP9lua_State @0x98ee6c
    auto DeserializeAllLocalUserSessions(lua_State*); // _ZN16cNetworkLuaProxy31DeserializeAllLocalUserSessionsEP9lua_State @0x98c8c4
    auto GetServerListingFromActualIndex(lua_State*); // _ZN16cNetworkLuaProxy31GetServerListingFromActualIndexEP9lua_State @0x986724
    auto GetUserSessionFileInClusterSlot(lua_State*); // _ZN16cNetworkLuaProxy31GetUserSessionFileInClusterSlotEP9lua_State @0x98aebc
    auto OnReadSnapshotToRecoverComplete(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN16cNetworkLuaProxy31OnReadSnapshotToRecoverCompleteEbPKcS1_jjPv @0x98eb9c
    auto SetClientCacheSessionIdentifier(lua_State*); // _ZN16cNetworkLuaProxy31SetClientCacheSessionIdentifierEP9lua_State @0x98c848
    auto GetWorldSessionFileInClusterSlot(lua_State*); // _ZN16cNetworkLuaProxy32GetWorldSessionFileInClusterSlotEP9lua_State @0x98a7d0
    auto OnWriteSnapshotToRecoverComplete(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN16cNetworkLuaProxy32OnWriteSnapshotToRecoverCompleteEbPKcS1_jjPv @0x98fbf0
    auto SendWorldRollbackRequestToServer(lua_State*); // _ZN16cNetworkLuaProxy32SendWorldRollbackRequestToServerEP9lua_State @0x986f60
    auto SendLobbyCharacterRequestToServer(lua_State*); // _ZN16cNetworkLuaProxy33SendLobbyCharacterRequestToServerEP9lua_State @0x986a60
    auto GetDeferredServerShutdownRequested(lua_State*); // _ZN16cNetworkLuaProxy34GetDeferredServerShutdownRequestedEP9lua_State @0x992d08
    auto GetPlayerSaveLocationInClusterSlot(lua_State*); // _ZN16cNetworkLuaProxy34GetPlayerSaveLocationInClusterSlotEP9lua_State @0x98b0e0
    auto OnLoadAllLocalUserSessionsComplete(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN16cNetworkLuaProxy34OnLoadAllLocalUserSessionsCompleteEbPKcS1_jjPv @0x98d478
    auto SetDeferredServerShutdownRequested(lua_State*); // _ZN16cNetworkLuaProxy34SetDeferredServerShutdownRequestedEP9lua_State @0x992ce4
    auto DeserializeUserSessionInClusterSlot(lua_State*); // _ZN16cNetworkLuaProxy35DeserializeUserSessionInClusterSlotEP9lua_State @0x98c16c
    auto Ban(lua_State*); // _ZN16cNetworkLuaProxy3BanEP9lua_State @0x987b24
    auto Say(lua_State*); // _ZN16cNetworkLuaProxy3SayEP9lua_State @0x987230
    auto Kick(lua_State*); // _ZN16cNetworkLuaProxy4KickEP9lua_State @0x987974
    auto Vote(lua_State*); // _ZN16cNetworkLuaProxy4VoteEP9lua_State @0x9889f0
    auto Talker(lua_State*); // _ZN16cNetworkLuaProxy6TalkerEP9lua_State @0x987078
    auto CallRPC(lua_State*); // _ZN16cNetworkLuaProxy7CallRPCEP9lua_State @0x9867f8
    auto GetPing(lua_State*); // _ZN16cNetworkLuaProxy7GetPingEP9lua_State @0x9877dc
    auto IsAdmin(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN16cNetworkLuaProxy7IsAdminENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x987908
    auto Announce(lua_State*); // _ZN16cNetworkLuaProxy8AnnounceEP9lua_State @0x987398
    auto DiceRoll(lua_State*); // _ZN16cNetworkLuaProxy8DiceRollEP9lua_State @0x98773c
    auto Register(lua_State*); // _ZN16cNetworkLuaProxy8RegisterEP9lua_State @0x98510c
    auto StopVote(lua_State*); // _ZN16cNetworkLuaProxy8StopVoteEP9lua_State @0x9889c8
    auto GetUserID(lua_State*); // _ZN16cNetworkLuaProxy9GetUserIDEP9lua_State @0x990298
    auto JoinParty(lua_State*); // _ZN16cNetworkLuaProxy9JoinPartyEP9lua_State @0x993564
    auto LeaveRoom(lua_State*); // _ZN16cNetworkLuaProxy9LeaveRoomEP9lua_State @0x98976c
    auto PartyChat(lua_State*); // _ZN16cNetworkLuaProxy9PartyChatEP9lua_State @0x993654
    auto SetSeason(lua_State*); // _ZN16cNetworkLuaProxy9SetSeasonEP9lua_State @0x990dd4
    auto StartVote(lua_State*); // _ZN16cNetworkLuaProxy9StartVoteEP9lua_State @0x98895c
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
struct Process { // polymorphic (vtable _ZTV7Process @0xedaaa0); explicit pVtable dropped — implicit vptr
    cStdString m_strExe; // 0x00a78108: string copy ctor 0x00e92d90(x0=this+8, param_1); dtor 0x00a78278 checks SSO flag @0x8, deletes @0x18
    cStdString m_strWorkingDir; // 0x00a7810c: string copy from param_3; dtor 0x00a78268 flag @0x20, data @0x30
    void* m_args_next; // 0x00a78124: str x23(this+0x38),[x19,#0x38] — intrusive list head (self-referential when empty)
    void* m_args_prev; // 0x00a7811c: stp x23,xzr,[x19,#0x40]
    uint64_t qwArgCount; // 0x00a78160-0x00a7816c: ldr x9,[x19,#0x48]; add; str — size counter incremented per arg node (nodes are new(0x28) {prev@0,next@8,string@0x10})
    bool bRunning; // 0x00a78174: strb wzr,[x19,#0x50]
    uint8_t UNKNOWN_0x51[7]; // pad
    cStdString m_strPID; // ctor 0x00a78180-0x00a78184 zeros 0x58/0x60/0x68 (libc++ empty string); dtor 0x00a78228-0x00a78234 tests flag @0x58, deletes data @0x68
    ProcessId nPID; // 0x00a78184: str wzr,[x19,#0x70] (dword; baseline nPID semantic)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~Process(); // dtor D2 0xa78200 / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto AwaitTermination(); // _ZN7Process16AwaitTerminationEv @0xa78dc8
    auto CheckHasTerminated(); // _ZN7Process18CheckHasTerminatedEv @0xa78ab8
    auto Stop(); // _ZN7Process4StopEv @0xa782fc
    auto Start(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN7Process5StartENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0xa7852c
};

struct Thread { // polymorphic (vtable _ZTV6Thread @0xedaad0); explicit pVtable dropped — implicit vptr
    bool bRunning; // 0x00a78ea4: strb wzr,[x0,#0x8]
    uint8_t UNKNOWN_0x09[3]; // alignment pad, never written
    uint32_t dwPriority; // 0x00a78ea8/0x00a78eb8: ldr w9,[DAT_005a0038 + prio*4]; stp w9,w2,[x0,#0xc]
    uint32_t dwCpuMask; // param_2 (w2) stored via stp @0xc; ctor log "Name:[%s], CpuMask:[0x%08x], Priority:[%d]" 0x00a78ef0 — baseline name dwStackSize is wrong semantics on Android
    uint32_t dwRawPriority; // raw ctor param_3 (w3) saved @0xa7baec, written @0xa7bb2c; Thread::Run 0xa7c184 reads and compares it (was UNKNOWN_0x14; dwPriority@0xc holds the converted value)
    Mutex mMutex; // 0x00a78ec0: bl 0x00e930f0 (Mutex::Mutex) with x0=this+0x18; 48B (also new(0x30)+Mutex ctor for sThreadRegistryMutex 0x00a7900c)
    void* mThread; // 0x00a78ecc: str xzr,[x20,#0x48] — pthread_t handle (bionic: opaque handle, NOT embedded struct)
    uint8_t mAttr[56]; // 0x00a78f64-0x00a78fb8: pthread_attr_init(this+0x50) via 0x00eab4f0, pthread_attr_setstacksize(this+0x50, 0x200000) via 0x00eab510; region 0x50..0x87 = bionic pthread_attr_t (0x38)
    cStdString m_strName; // 0x00a78ec8/0x00a78ed8: basic_string copy ctor 0x00e92d90 with x0=this+0x88; 24B libc++ SSO
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~Thread(); // dtor D2 0xa791d8 / D0 next slot
    // slot 2 __cxa_pure_virtual @0x100000 (pure; name unrecoverable)
    virtual __ret OnStart(); // _ZN6Thread7OnStartEv @0x7139d8
    virtual __ret OnStop(); // _ZN6Thread6OnStopEv @0x7139dc
    virtual __ret OnJoin(); // _ZN6Thread6OnJoinEv @0x7139e0
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto RegisterThread(Thread const*); // _ZN6Thread14RegisterThreadEPKS_ @0xa7907c
    auto WaitForShutdown(); // _ZN6Thread15WaitForShutdownEv @0xa79738
    auto GetCurrentThreadID(); // _ZN6Thread18GetCurrentThreadIDEv @0xa795b0
    auto GetCurrentThreadName(); // _ZN6Thread20GetCurrentThreadNameEv @0x7154f0
    auto Run(void*); // _ZN6Thread3RunEPv @0xa794d8
    auto Join(); // _ZN6Thread4JoinEv @0xa7961c
    auto Stop(); // _ZN6Thread4StopEv @0xa795c4
    auto Sleep(unsigned int); // _ZN6Thread5SleepEj @0xa797b8
    auto Start(); // _ZN6Thread5StartEv @0xa79388
};

struct Heap {
    uint32_t dwM_nHeapID; // Heap::Initialize 0x00a7281c: stp w22(heapIdx),w8,[x19]
    uint32_t dwM_nTotalSize; // 0x00a7281c: second half of stp = size-8 (guard bytes subtracted)
    void* pBase; // 0x00a72830: str x20(memory block),[x19,#0x8]
    void* pFirstBlock; // 0x00a7283c: stp x21,x21,[x19,#0x10] (first=last=base+4)
    void* pLastBlock; // same stp pair 0x00a7283c
    uint32_t dwAllocatedCount; // 0x00a72844: stp xzr,xzr,[x19,#0x20] zeroes counters region (baseline field order); exact 4/8 split not individually observable
    uint32_t dwFreeBlockCount; // same zeroed region 0x20..0x2f, baseline semantics
    uint8_t UNKNOWN_0x28[8]; // zeroed by Initialize, semantics unknown
    Mutex mMutex; // Heap ctor 0x00a72690: bl 0x00e930f0 with x0=this+0x30; 48B -> 0x30..0x5f
    bool bNeedsCoalesce; // ctor 0x00a72698 + Initialize 0x00a72840: strb wzr,[x19,#0x60]
    uint8_t UNKNOWN_0x61[3]; // pad
    uint32_t dwTotalFree; // 0x00a72838-0x00a72848: ldur x8,[x20,#0x1c]; str w8,[x19,#0x64]
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Initialize(unsigned int, unsigned long, void*); // _ZN4Heap10InitializeEjmPv @0xa727cc
    auto FindFreeBlockLow(unsigned long, unsigned long); // _ZN4Heap16FindFreeBlockLowEmm @0xa728a0
    auto SortMemoryBlocks(MemoryBlock*); // _ZN4Heap16SortMemoryBlocksEP11MemoryBlock @0xa73120
    auto FindFreeBlockHigh(unsigned long, unsigned long); // _ZN4Heap17FindFreeBlockHighEmm @0xa72ab8
    auto GetAllocHashTotal(unsigned int); // _ZN4Heap17GetAllocHashTotalEj @0xa73540
    auto Free(MemoryBlock*); // _ZN4Heap4FreeEP11MemoryBlock @0xa72ce4
    auto Destroy(); // _ZN4Heap7DestroyEv @0xa726b0
    auto Coalesce(); // _ZN4Heap8CoalesceEv @0xa72fb0
    auto WriteMem(StreamWriter&); // _ZN4Heap8WriteMemER12StreamWriter @0xa735b8
    auto WriteMem(MemDump&); // _ZN4Heap8WriteMemER7MemDump @0xa735b4
};

struct PersistentStorage : public AsyncCallbackRecipient { // 2.3.1: primary vptr @0x00 (_ZTV17PersistentStorage 0xfd5468, addr point 0xfd5478: D1 0xa86f20 / D0 0xa87000); AsyncCallbackRecipient non-polymorphic base @+0x08 per RTTI (0xfd54a0/0xfd54a8, descriptor 0x802) - its 8B list head is the base's pCallbackListHead, ctor 0xa86640 clears it and dtor 0xa86fc0 walks it
    cStdString UNKNOWN_0x10; // 2.3.1: 24B libc++ SSO string @0x10..0x27 (name undetermined); 0xa8664c zeroes SSO flag, 0xa86fa4/0xa86fa8 check flag, 0xa86fac/0xa86fb0 free long data // 2.3.1: unverified
    void* pUserData; // 2.3.1: ctor 0xa86650 str x1,[x19,#0x28] (param_2)
    bool bFlag; // 2.3.1: ctor 0xa86684 strb w8(1),[x19,#0x30] (ready flag)
    uint8_t UNKNOWN_0x31[7]; // pad
    Timer m_Timer; // 2.3.1: 0xa86658 Timer ctor at this+0x38; 16B (0x38..0x47)
    GameService_PlayerId playerId; // 2.3.1: 0xa86660 GameService::PlayerId ctor at this+0x48; 36B (0x48..0x6b)
    uint8_t UNKNOWN_0x6c[4]; // pad to vector alignment
    NdkVector vecPaths; // 2.3.1: ctor 0xa86668 zeroes begin@0x70/end@0x78/cap@0x80; 0xa8677c push_back updates end@0x78
    cStdString strName; // 2.3.1: 0xa8667c string copy ctor at this+0x88 (param_3); 24B ends exactly at 0xa0
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~PersistentStorage(); // 2.3.1: D1 0xa86f20 / D0 0xa87000 (vtable slots 0xfd5478/0xfd5480)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto DeleteFile(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, char const*); // _ZN17PersistentStorage10DeleteFileENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEPKc @0xa80c68
    auto DiscardZip(zip*); // _ZN17PersistentStorage10DiscardZipEP3zip @0xa82b2c
    auto ComputePath(char const*); // _ZN17PersistentStorage11ComputePathEPKc @0xa819a8
    auto ComputePath(char const*, char const*); // _ZN17PersistentStorage11ComputePathEPKcS1_ @0xa7fc74
    auto SaveChatLog(); // _ZN17PersistentStorage11SaveChatLogEv @0xa82ba4
    auto LoadFileChunk(char const*, void*, int, int, int&); // _ZN17PersistentStorage13LoadFileChunkEPKcPviiRi @0xa82364
    auto IsRelativePath(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN17PersistentStorage14IsRelativePathERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0xa7a7ac
    auto NewSaveForSlot(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, int); // _ZN17PersistentStorage14NewSaveForSlotENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEi @0xa7b468
    auto SaveFileToDisk(char const*, char const*, unsigned int); // _ZN17PersistentStorage14SaveFileToDiskEPKcS1_j @0xa8261c
    auto CloseClusterZip(bool); // _ZN17PersistentStorage15CloseClusterZipEb @0xa828d8
    auto DeleteDirectory(char const*); // _ZN17PersistentStorage15DeleteDirectoryEPKc @0xa822bc
    auto DirectoryExists(char const*); // _ZN17PersistentStorage15DirectoryExistsEPKc @0xa82194
    auto DirectoryExists(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN17PersistentStorage15DirectoryExistsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0xa82294
    auto GetShardZipPath(); // _ZN17PersistentStorage15GetShardZipPathEv @0xa7b8e4
    auto ListTempStorage(); // _ZN17PersistentStorage15ListTempStorageEv @0xa7f39c
    auto DeleteSaveAtSlot(int); // _ZN17PersistentStorage16DeleteSaveAtSlotEi @0xa7b7cc
    auto DirectoryListing(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::list<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::allocator<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > > >&, int); // _ZN17PersistentStorage16DirectoryListingERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERNS0_4listIS6_NS4_IS6_EEEEi @0xa7df8c
    auto EnsurePathExists(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN17PersistentStorage16EnsurePathExistsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_ @0xa822b0
    auto GetFreeDiskSpace(unsigned long&); // _ZN17PersistentStorage16GetFreeDiskSpaceERm @0xa7c3b0
    auto IsDirectoryEmpty(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN17PersistentStorage16IsDirectoryEmptyERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0xa822a8
    auto DiscardClusterZip(); // _ZN17PersistentStorage17DiscardClusterZipEv @0xa82a9c
    auto GetShardDirectory(); // _ZN17PersistentStorage17GetShardDirectoryEv @0xa79eac
    auto IsFilenameAllowed(char const*); // _ZN17PersistentStorage17IsFilenameAllowedEPKc @0xa7fd9c
    auto OnModConfigDelete(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN17PersistentStorage17OnModConfigDeleteEbPKcS1_jjPv @0xa7e340
    auto SetAndroidUserDir(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN17PersistentStorage17SetAndroidUserDirENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0xa79ae8
    auto SetServerDirectory(char const*); // _ZN17PersistentStorage18SetServerDirectoryEPKc @0xa7ba9c
    auto EnsureEndsWithSlash(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN17PersistentStorage19EnsureEndsWithSlashENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0xa7bd90
    auto SetClusterDirectory(char const*); // _ZN17PersistentStorage19SetClusterDirectoryEPKc @0xa7bb44
    auto PopShardZipReference(); // _ZN17PersistentStorage20PopShardZipReferenceEv @0xa82b9c
    auto PushShardZipReference(); // _ZN17PersistentStorage21PushShardZipReferenceEv @0xa82b74
    auto SaveFileToTempStorage(char const*, char const*, unsigned int); // _ZN17PersistentStorage21SaveFileToTempStorageEPKcS1_j @0xa7eb88
    auto OverrideSessionSaveDir(char const*); // _ZN17PersistentStorage22OverrideSessionSaveDirEPKc @0xa7db30
    auto FlushModConfigDirectory(); // _ZN17PersistentStorage23FlushModConfigDirectoryEv @0xa7dfb4
    auto GetTempStorageFileNames(char const*, bool); // _ZN17PersistentStorage23GetTempStorageFileNamesEPKcb @0xa7f8a4
    auto LoadFileFromTempStorage(char const*, char*&, unsigned int&); // _ZN17PersistentStorage23LoadFileFromTempStorageEPKcRPcRj @0xa7ee74
    auto RenameTempStorageFolder(char const*, char const*); // _ZN17PersistentStorage23RenameTempStorageFolderEPKcS1_ @0xa7f3a0
    // [dropped: signature failed clang] auto DetailedDirectoryListing(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::multiset<DirectoryUtils_tFileDetails, std::__ndk1::less<DirectoryUtils_tFileDetails>, std::__ndk1::allocator<DirectoryUtils_tFileDetails> >&, int, bool); // _ZN17PersistentStorage24DetailedDirectoryListingERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERNS0_8multisetIN14DirectoryUtils12tFileDetailsENS0_4lessISB_EENS4_ISB_EEEEib @0xa82354
    auto InitializeLogDirectories(); // _ZN17PersistentStorage24InitializeLogDirectoriesEv @0xa7c508
    auto DeleteFileFromTempStorage(char const*); // _ZN17PersistentStorage25DeleteFileFromTempStorageEPKc @0xa7f0d8
    auto InitializeSaveDirectories(); // _ZN17PersistentStorage25InitializeSaveDirectoriesEv @0xa7c5ac
    auto RecursivelyEmptyDirectory(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN17PersistentStorage25RecursivelyEmptyDirectoryERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0xa80d24
    auto RecursivelyDeleteDirectory(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN17PersistentStorage26RecursivelyDeleteDirectoryERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0xa80d1c
    auto GetClusterIdentifierForSlot(int); // _ZN17PersistentStorage27GetClusterIdentifierForSlotEi @0xa7b3ec
    auto GetSlotForClusterIdentifier(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&); // _ZN17PersistentStorage27GetSlotForClusterIdentifierERNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0xa7b780
    auto GetTempStorageDirectoryNames(char const*, bool); // _ZN17PersistentStorage28GetTempStorageDirectoryNamesEPKcb @0xa7fa8c
    auto CanReadConfigurationDirectory(); // _ZN17PersistentStorage29CanReadConfigurationDirectoryEv @0xa7c2e8
    auto CanWriteConfigurationDirectory(); // _ZN17PersistentStorage30CanWriteConfigurationDirectoryEv @0xa7be10
    auto GenerateClusterCloudIdentifier(); // _ZN17PersistentStorage30GenerateClusterCloudIdentifierEv @0xa7b444
    auto SlotExistsForClusterIdentifier(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&); // _ZN17PersistentStorage30SlotExistsForClusterIdentifierERNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0xa7b748
    auto SetPersistentStorageRootDirectory(char const*); // _ZN17PersistentStorage33SetPersistentStorageRootDirectoryEPKc @0xa7bbec
    auto GetDistributionPlatformUserDirectory(); // _ZN17PersistentStorage36GetDistributionPlatformUserDirectoryEv @0xa7db38
    auto RecursivelyCopyDirectoryInTempStorage(char const*, char const*); // _ZN17PersistentStorage37RecursivelyCopyDirectoryInTempStorageEPKcS1_ @0xa7f55c
    auto GetDistributionPlatformBaseCloudDirectory(); // _ZN17PersistentStorage41GetDistributionPlatformBaseCloudDirectoryEv @0xa7db7c
    auto RecursivelyDeleteDirectoryFromTempStorage(char const*); // _ZN17PersistentStorage41RecursivelyDeleteDirectoryFromTempStorageEPKc @0xa7f2bc
    auto Init(SystemService_Result const&, void*); // _ZN17PersistentStorage4InitERKN13SystemService6ResultEPv @0xa7dfa0
    auto DeInit(); // _ZN17PersistentStorage6DeInitEv @0xa7dfa4
    auto OpenZip(char const*); // _ZN17PersistentStorage7OpenZipEPKc @0xa82680
    auto CloseZip(zip*); // _ZN17PersistentStorage8CloseZipEP3zip @0xa82ae4
    auto LoadFile(char const*, char*&, int&); // _ZN17PersistentStorage8LoadFileEPKcRPcRi @0xa823ec
    auto SaveFile(char const*, char const*, unsigned int); // _ZN17PersistentStorage8SaveFileEPKcS1_j @0xa824e0
    auto CreateDir(char const*); // _ZN17PersistentStorage9CreateDirEPKc @0xa82080
    auto CreateDir(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN17PersistentStorage9CreateDirERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0xa82180
};

// ---------------------------------------------------------------------------
// Net / RakNet
// ---------------------------------------------------------------------------
struct Metrics : public cSingleton<Metrics> {
    cStdString m_strBranchA; // dtor 0x008f0130-0x008f0178: SSO flag @0x8, heap data @0x18; ctor zeroes 0x8..0x1f via stp 0x008f00d0
    uint8_t UNKNOWN_0x20[8]; // gap never written by ctor/dtor — likely bEnabled+pad (baseline bEnabled @0x4) but no store evidence
    cStdString m_strBranchB; // dtor 0x008f0128/0x008f0164: flag @0x28, data @0x38; ctor q0 zero 0x008f00d4
    cStdString m_strBranchC; // dtor 0x008f0120/0x008f0154: flag @0x40, data @0x50
    cStdString m_strGenerator; // dtor 0x008f0110-0x008f0148: flag @0x58, data @0x68; ctor str xzr,[x0,#0x68] closes 24B string 0x58..0x6f
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~Metrics(); // dtor D2 0x8f00f8 / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SendRawMetrics(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN7Metrics14SendRawMetricsENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x8f021c
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
struct PerfIndicator {
    cGame* pGame; // 0x00762cc4 str x1,[x20]; retypeJ-D
    cStdString strName; // 0x00762cbc add x0,x0,#0x8; 0x00762ccc bl 0x00e92d90 (libc++ string assign, 24B)
    float flHistory[256]; // ctor 不写; Startup 0x00710224 add x12,x10,#0x418 + str d0,[x10,#0x418] 写 history[254..255] — 0x20..0x41f 恰为 256 floats
    uint32_t nWriteIndex; // 0x00762cd4 str wzr,[x20,#0x420] (ctor); Startup str w11,[x10,#0x420] 覆盖
    uint32_t dwColour; // 0x00762ce0 str w9(*param_4),[x20,#0x424]
    uint32_t dwUpdateCount; // 0x00762ce4 str d0,[x20,#0x428] 8B (两 dword) 低半
    uint32_t dwSampleDivisor; // 同上高半; InitPerfIndicators *(uint*)(pPingIndicator+0x42c)=3 直证 (decompile)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Render(GraphRenderer*, float, float, float, float, float); // _ZN13PerfIndicator6RenderEP13GraphRendererfffff @0x762d90
    auto Update(float); // _ZN13PerfIndicator6UpdateEf @0x762cf4
    auto Update(int); // _ZN13PerfIndicator6UpdateEi @0x762d40
};

struct PerfPane {
    NdkVector vecIndicators; // 0x00762f04 str q0,[x0] + 0x00762f00 stp q0,q0,[x0,#0x10] — 0x0..0x2f 清零; AddIndicator push 佐证 (InitPerfIndicators)
    NdkVector vecGrids; // 同上 24B 区间; AddGrid push 佐证
    cGame* pGame; // 0x00762ef4 str x1(param_2),[x0,#0x30]; retypeJ-D
    float flPosX; // 0x00762f0c stur q1,[x0,#0x38] 16B 常量 (SetPosition/SetSize 参数语义)
    float flPosY; // 同上
    float flSizeX; // 同上 (AddGrid 0x42480000/0x40000000 量级)
    float flSizeY; // 同上; sizeof 上界=0x48 = new(0x48) @InitPerfIndicators 0x00755cf4 等
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto RenderGrid(GraphRenderer*, PerfGridDef&); // _ZN8PerfPane10RenderGridEP13GraphRendererR11PerfGridDef @0x763380
    auto SetPosition(float, float); // _ZN8PerfPane11SetPositionEff @0x763030
    auto AddIndicator(PerfIndicator*); // _ZN8PerfPane12AddIndicatorEP13PerfIndicator @0x762f10
    auto RenderGraphs(GraphRenderer*); // _ZN8PerfPane12RenderGraphsEP13GraphRenderer @0x76348c
    auto Render(); // _ZN8PerfPane6RenderEv @0x7631f4
    auto AddGrid(float, float, float, Colour); // _ZN8PerfPane7AddGridEfff6Colour @0x7631a0
    auto AddGrid(float, float, float, float, Colour); // _ZN8PerfPane7AddGridEffff6Colour @0x76303c
    auto SetSize(float, float); // _ZN8PerfPane7SetSizeEff @0x763024
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cStringBuilder { // polymorphic (vtable _ZTV14cStringBuilder @0xedb998); explicit pVtable dropped — implicit vptr
    char* pBuffer; // 0x00a9f704 stp x0,x0,[x20,#0x8]
    char* pWritePtr; // 0x00a9f704 stp pair @+0x8 (buffer=writePtr=new(cap+1))
    uint32_t dwCapacity; // 0x00a9f6e0 str w1(param_1),[x20,#0x18]
    uint8_t UNKNOWN_0x1C[4]; // pad to 8-align first string
    cStdString pM_str0; // 0x00a9f6e4 stp q0,q0,[x0,#0x20] zero-init 24B string; dtor 0x00a9f718 SSO-flag test + operator_delete(*(void**)(str+0x14))
    cStdString pM_str1; // 0x00a9f6e8 stp q0,q0,[x0,#0x40]
    cStdString pM_str2; // 0x00a9f6e8 second q of #0x40 pair
    cStdString pM_str3; // 0x00a9f6f0 stp q0,q0,[x0,#0x60] — clears 0x60..0x77
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cStringBuilder(); // dtor D2 0xa9f718 / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Grow(); // _ZN14cStringBuilder4GrowEv @0xa9f85c
    auto Reset(); // _ZN14cStringBuilder5ResetEv @0xa9f7d4
    auto Reserve(unsigned int); // _ZN14cStringBuilder7ReserveEj @0xa9f8d0
};

struct cBaseFactory { // polymorphic (vtable _ZTV12cBaseFactory @0xecd428); explicit pVtable dropped — implicit vptr
    Mutex criticalSection; // same dtor: post-increment makes x0=this+8 then tail-calls ~CriticalSection(this+8); phaseC: cEntityManager ctor stores cBaseFactory vtable @0xf8 and calls CS ctor; derived factory objects new(0x38) (phaseC transform/follower factories)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cBaseFactory(); // dtor D2 0x8727c4 / D0 next slot
    // slot 2 __cxa_pure_virtual @0x100000 (pure; name unrecoverable)
};

// ---------------------------------------------------------------------------
// UI / Widgets / Screens
// ---------------------------------------------------------------------------
struct IPCSignals : public cSingleton<IPCSignals> {
    NdkTreeHead m_handlers; // str(this+0x10),[this+0x8] begin self-ref; str xzr,[this+0x10] root=0; str xzr,[this+0x18] count=0
    bool bEnabled; // strb wzr,[x20,#0x20] => false
    uint8_t UNKNOWN_0x21[7]; // pad
    NdkTreeHead m_signals; // str(this+0x30),[this+0x28] begin self-ref; str xzr,[this+0x30] root=0; str xzr,[this+0x38] count=0
    Mutex mutex; // add x0,x0,#0x40; bl Mutex::Mutex — NEW member absent from baseline, drives size to 0x70
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~IPCSignals(); // dtor D2 0xa74fd4 / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    // [dropped: signature failed clang] auto sendSignal(sem_t*); // _ZN10IPCSignals10sendSignalEP5sem_t @0xa75294
    auto ExecuteCallbacks(); // _ZN10IPCSignals16ExecuteCallbacksEv @0xa75738
    auto getOrCreateSignal(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN10IPCSignals17getOrCreateSignalENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0xa75128
    // [dropped: signature failed clang] auto ClearPendingSignals(sem_t*); // _ZN10IPCSignals19ClearPendingSignalsEP5sem_t @0xa756dc
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct GoogleAnalyticsCookie {
    void* pVtable;
    cStdString pM_strValue; // R3: 4B COW string blob -> cStdString 24B
    cStdString pM_strName; // R3: 4B COW string blob -> cStdString 24B
    cStdString* pM_args_begin; // retypeK-B
    cStdString* pM_args_end; // retypeK-B
    cStdString* pM_args_cap; // retypeK-B
};

// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct GoogleAnalyticsGenerator {
    uint32_t dwField_0;
    cStdString pM_strReportName; // R3: 4B COW string blob -> cStdString 24B
    NdkTreeHead nM_settings_ndkTree; // R5: 6-field _Rb_tree header -> NdkTreeHead 24B {begin,root,count}
};

struct MemoryCache {
    NdkTreeHead nM_cache_ndkTree; // 0x00769250: beginNode=&root self-ref, root=0, count=0 (24B libc++ __tree head)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetSynchronized(bool); // _ZN11MemoryCache15SetSynchronizedEb @0x769894
    auto SetSynchronized(char const*, bool); // _ZN11MemoryCache15SetSynchronizedEPKcb @0x7697e0
    auto Cache(char const*, unsigned int, char const*, bool); // _ZN11MemoryCache5CacheEPKcjS1_b @0x769300
    auto Remove(char const*); // _ZN11MemoryCache6RemoveEPKc @0x769618
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct VertexDescription : public BaseVertexDescription { // own field wPad@0xa inside base BaseVertexDescription region (tail-pad reuse; compiler relocates); own field attributes@0x10 inside base BaseVertexDescription region (tail-pad reuse; compiler relocates); VertexDescription: collapsed HWVertexDescription chain; all flat fields are inherited from BaseVertexDescription
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~VertexDescription(); // dtor D2 0x7e2e50 / D0 next slot
};

struct AtlasManager : public cResourceManager {
    // 2.3.1: sizeof fixed per adjudicate-size-G2 — the 0x08..0x37 CriticalSection is cResourceManager's; derived region starts at 0x38.
    NdkVector UNKNOWN_0x38; // ctor: str xzr,[x20,#0x38] + str wzr,[x20,#0x40] + stp xzr,xzr,[x20,#0x48] -> 24B vector head (records vector per cResourceManager pattern)
    uint8_t UNKNOWN_0x50[8]; // ctor zero; no further access
    NdkTreeHead UNKNOWN_0x58; // ctor: str xzr,[x8,#0x68]!; stp xzr,x8,[x20,#0x58] -> 24B tree head with self-ref [&0x68]
    uint8_t UNKNOWN_0x70[8]; // ctor: str xzr,[x20,#0x70]; no further access
    uint8_t UNKNOWN_0x78[48]; // ctor: stur q0 @0x78/@0x88/@0x98 (48B ctor-zeroed; derived fields, likely name string + container by AnimManager pattern - no direct store)
    Renderer* pRenderer; // ctor: str x19,[x20,#0xa8]; DoLoad 0x00835140 reads *(param_1+0xa8); retypeJ-D
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret DoLoad(char const*, bool, bool, float); // _ZN12AtlasManager6DoLoadEPKcbbf @0x835140
    virtual __ret DoUnload(unsigned int); // _ZN12AtlasManager8DoUnloadEj @0x835274
    virtual ~AtlasManager(); // dtor D2 0x835118 / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto AtlasContains(cHashedString const&, cHashedString const&); // _ZN12AtlasManager13AtlasContainsERK13cHashedStringS2_ @0x8354bc
};

struct Shader { // polymorphic (vtable _ZTV6Shader @0xed2200); explicit pVtable dropped — implicit vptr
    uint32_t nHandle; // ~VertexShader @0x009e9f5c: glDeleteShader(*(u32*)(this+8)); InitShader @0x009e9dc4: this->nHandle = glCreateShader(...)
    uint8_t UNKNOWN_0x0C[4]; // alignment gap
    cStdString strName; // ~VertexShader: if (this[0x10]&1) operator_delete(*(void**)(this+0x20)) = libc++ SSO string {cap/flag@0x10, size@0x18, data*@0x20}; InitShader logs via same string; HWEffect::InitVertexShaders assigns string at Shader+0x10
    NdkVector parameters; // ~VertexShader: pvVar1=*(void**)(this+0x28); if(pvVar1){*(void**)(this+0x30)=pvVar1; delete} = vector begin/end reset; InitParameters @0x009e91cc manipulates vector<ShaderParameter> begin/end/cap at Shader+0x28..0x38
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~Shader(); // dtor D2 0x9e7fbc / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto InitShader(unsigned int, unsigned int, void const*); // _ZN6Shader10InitShaderEjjPKv @0x9e9dc4
    // [dropped: signature failed clang] auto InitParameters(unsigned int, cReader&, std::__ndk1::vector<ShaderParameterData, std::__ndk1::allocator<ShaderParameterData> >&, std::__ndk1::vector<ShaderParameterInfo, std::__ndk1::allocator<ShaderParameterInfo> >&); // _ZN6Shader14InitParametersEjR7cReaderRNSt6__ndk16vectorI19ShaderParameterDataNS2_9allocatorIS4_EEEERNS3_I19ShaderParameterInfoNS5_IS9_EEEE @0x9e91cc
};

struct EffectManager : public FrameDelayedResourceManager {
    // 2.3.1: sizeof fixed per adjudicate-size-G2 — no derived members; FDRM ctor 0x9d4d80 ends at 0x118 (pRenderer),
    // FDRM extent 0x120 half-open; TextureManager ctor 0x9d4d68 str x9,[x19,#0x120] proves the base stops at 0x120.
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret GetResourceNameType() const; // _ZNK13EffectManager19GetResourceNameTypeEv @0x9e75a4
    virtual __ret DoLoad(char const*, bool, bool, float); // _ZN13EffectManager6DoLoadEPKcbbf @0x9e7470
    virtual ~EffectManager(); // dtor D2 0x9e75b0 / D0 next slot
};

struct RenderTarget : public HWRenderTarget {
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~RenderTarget(); // dtor D2 0x9e6478 / D0 next slot
};

struct RenderTargetManager : public FrameDelayedResourceManager {
    // 2.3.1: sizeof fixed per adjudicate-size-G2 — no derived members; FDRM ctor 0x9d4d80 ends at 0x118,
    // own dtor 0x9e5628 only chains to FDRM dtor, DoLoad has no access above 0x118 => extent 0x120.
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret GetResourceNameType() const; // _ZNK19RenderTargetManager19GetResourceNameTypeEv @0x9e2eec
    virtual __ret DoLoad(char const*, bool, bool, float); // _ZN19RenderTargetManager6DoLoadEPKcbbf @0x9e2ef8
    virtual ~RenderTargetManager(); // dtor D2 0x9e3208 / D0 next slot
};

struct BitmapFont {
    cStdString name; // LoadFontDescription 0x008395e0: string::assign(this, param_3); dtor 0x0083956c SSO check pName[0]&1 + delete flScaleH-mech(data ptr)
    uint16_t wLineHeight; // LoadFontDescription: GetAttrShort("lineHeight", &this->dwPages-mech=+0x18)
    uint16_t wBase; // LoadFontDescription: GetAttrShort("base", &dwPages-mech+2 = +0x1a)
    float flOutline; // LoadFontDescription: GetAttrFloat("outline", pGlyphMap-mech = +0x1c)
    float flScaleW; // LoadFontDescription: GetAttrFloat("scaleW", +0x20); ctor str xzr,[x0,#0x20]
    float flScaleH; // LoadFontDescription: GetAttrFloat("scaleH", +0x24)
    uint32_t UNKNOWN_0x28; // LoadFontDescription zero stores (pKerningMap-mech 0x28..0x2b = 0)
    uint32_t UNKNOWN_0x2c; // LoadFontDescription: pKerningMap-mech[4]=1
    uint32_t dwChannels; // LoadFontDescription: *(uint*)(pKerningMap-mech+8)=uVar16 (redChnl/packed derived)
    uint32_t UNKNOWN_0x34; // alignment gap, no access
    NdkVector pGlyphMap; // LoadFontDescription: vector<pair<uint,BitmapFont::Glyph>>::insert(this->pFallbackFonts-mech=+0x38); 0x24-byte pairs; dtor delete begin@0x38
    NdkVector pKerningMap; // LoadFontDescription: linear_map<KerningPair,float>::operator[](&this[1].flScaleW-mech = +0x50); dtor delete [0x50]
    uint32_t dwTextureHandle; // LoadFontDescription: *(u32*)(this[1].pGlyphMap-mech+8 = +0x68) = Renderer::CreateTexture result
    uint32_t UNKNOWN_0x6c; // no observed access (baseline dwPages not written on android)
    NdkVector pFallbackFonts; // dtor 0x0083956c: delete *(void**)this[?] fallback vector begin @0x70; ctor stp xzr,xzr,[x0,#0x78] covers 0x70..0x87
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto AppendFallbackFont(unsigned int, BitmapFont const*); // _ZN10BitmapFont18AppendFallbackFontEjPKS_ @0x8380cc
    auto LoadFontDescription(GameRenderer*, char const*); // _ZN10BitmapFont19LoadFontDescriptionEP12GameRendererPKc @0x8395e0
    auto Release(GameRenderer*); // _ZN10BitmapFont7ReleaseEP12GameRenderer @0x8395d0
};

struct cResourceManagerBitmapFont : public cResourceManager { // cResourceManager<BitmapFont,...> specialization shared base region (2.3.1); inherited vptr@0x00 + criticalSection@0x08..0x37
    NdkVector UNKNOWN_0x38; // @0x38: 2.3.1 0x828dc0 str xzr @0x38, 0x828dc4 str wzr @0x40, 0x828ddc stp xzr,xzr @0x48 (24B records vector)
    uint8_t UNKNOWN_0x50[8]; // @0x50: within 2.3.1 0x828ddc clear of 0x48..0x57; no further access
    NdkTreeHead UNKNOWN_0x58; // @0x58: 2.3.1 0x828dcc str xzr,[x8,#0x68]! + 0x828dd0 stp xzr,x8,[x20,#0x58] (24B self-ref tree head)
    uint8_t UNKNOWN_0x70[8]; // @0x70: 2.3.1 0x828de0 str xzr
    uint8_t UNKNOWN_0x78[48]; // @0x78: 2.3.1 0x828de4/0x828dec/0x828df0 stur q0 @0x78/@0x88/@0x98
}; // extent 0xa8

struct BitmapFontManager : public cResourceManagerBitmapFont { // 2.3.1 vtable 0xfc65c8 (13 slots), full object size 0xd0
    NdkTreeHead pRegisteredFonts; // @0xa8: 2.3.1 0x828e04 str xzr,[x8,#0xb0]! + 0x828e08 str x8,[x20,#0xa8] (empty tree: [0xa8]=&0xb0, [0xb0]=0, [0xb8]=0); dtor 0x828e3c ldr x22,[x20,#0xa8]! walks tree
    GameRenderer* pRenderer; // @0xc0: 2.3.1 0x828df4 stp xzr,x19,[x20,#0xb8] (0xb8=0, 0xc0=param2); DoLoad 0x829710 ldr x1,[x21,#0xc0]; retypeJ-B
    void* pDynamicGlyphAtlas; // @0xc8: 2.3.1 ctor 0x828e00 clears; InitDynamicGlyphAtlas 0x829178 constructs atlas, 0x829258 stores here; dtor 0x828eb4 reads and 0x828ec0 calls atlas dtor (alloc 0xd0)
    // --- virtuals (vtable slot order; Phase H; 13 slots inherited from the specialization) ---
    virtual __ret GetResourceNameType() const override; // slot0 0x82a2bc (vtable 0xfc65c8)
    virtual __ret DoLoad(char const*, bool, bool, float) override; // slot1 0x8296e8
    virtual __ret DoUnload(unsigned int) override; // slot2 0x829760
    virtual ~BitmapFontManager() override; // slots6/7 2.3.1 dtor D2 0x828e18
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto RegisterFont(char const*, cHashedString); // _ZN17BitmapFontManager12RegisterFontEPKc13cHashedString @0x837c18 (1.1.28)
    auto UnregisterFont(cHashedString); // _ZN17BitmapFontManager14UnregisterFontE13cHashedString @0x837de8 (1.1.28)
    auto AdjustFontAdvance(cHashedString, float); // _ZN17BitmapFontManager17AdjustFontAdvanceE13cHashedStringf @0x83822c (1.1.28)
    auto AppendFallbackFont(cHashedString, cHashedString); // _ZN17BitmapFontManager18AppendFallbackFontE13cHashedStringS0_ @0x837f08 (1.1.28)
    auto UnregisterFontByHandle(unsigned int); // _ZN17BitmapFontManager22UnregisterFontByHandleEj @0x8378c0 (1.1.28)
};

struct VFXEffect : public cEntityComponent { // own field pUnknown_0x10@0x10 inside base cEntityComponent region (tail-pad reuse; compiler relocates)
    void* pUnknown_0x10; // cEntityComponent base (phase C)
    uint32_t dwEmitterCount; // dtor 0x00819284 ldr w9,[x0,#0x20] (loop bound); ctor 0x0081924c str wzr
    uint8_t UNKNOWN_0x24[4]; // alignment padding
    uint32_t* pEmitterIds; // dtor 0x008192b4 ldr w1,[x8,x20,LSL#2] (uint32 heap array); ctor 0x00819250 str xzr,[x19,#0x28]; retypeJ-B: dtor 0x008192b4 ldr w1,[x8,x20,LSL#2] (uint32 heap array); ctor 0x00819250 str xzr,[x19,#0x28]
    uint16_t wField_0x30; // ctor 0x00819254 strh wzr,[x19,#0x30]
    uint8_t UNKNOWN_0x32[6]; // padding
    VFXEmitterManager* pVFXEmitterManager; // dtor 0x008192b0 ldr x0,[x19,#0x38] passed to VFXEmitterManager::StopEmitter/GetEmitter/KillEmitter; retypeJ-D
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~VFXEffect(); // dtor D2 0x81926c / D0 next slot
    virtual __ret Update(float); // _ZN9VFXEffect6UpdateEf @0x819554
    virtual __ret GetComponentID() const; // _ZNK9VFXEffect14GetComponentIDEv @0x81a144
    virtual __ret OnPrefabConstructorComplete(); // _ZN9VFXEffect27OnPrefabConstructorCompleteEv @0x819420
    virtual __ret GetComponentName() const; // _ZNK9VFXEffect16GetComponentNameEv @0x81a150
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto AddParticle(unsigned int, float, KleiMath::Vector3<float>, KleiMath::Vector3<float> const&); // _ZN9VFXEffect11AddParticleEjfN8KleiMath7Vector3IfEERKS2_ @0x819e5c
    auto ComponentID(); // _ZN9VFXEffect11ComponentIDEv @0x819224
    auto FastForward(unsigned int, float); // _ZN9VFXEffect11FastForwardEjf @0x819638
    auto RegisterLua(lua_State*); // _ZN9VFXEffect11RegisterLuaEP9lua_State @0x81b3f4
    auto SetSleeping(bool); // _ZN9VFXEffect11SetSleepingEb @0x8195cc
    auto InitEmitters(unsigned int); // _ZN9VFXEffect12InitEmittersEj @0x819348
    // [dropped: signature failed clang] auto SetBlendMode(unsigned int, BlendMode_Type); // _ZN9VFXEffect12SetBlendModeEjN9BlendMode4TypeE @0x8199f8
    auto SetSortOrder(unsigned int, signed char); // _ZN9VFXEffect12SetSortOrderEja @0x819b6c
    auto AddParticleUV(unsigned int, float, KleiMath::Vector3<float>, KleiMath::Vector3<float> const&, KleiMath::Vector2<float> const&); // _ZN9VFXEffect13AddParticleUVEjfN8KleiMath7Vector3IfEERKS2_RKNS0_7Vector2IfEE @0x819f04
    auto SetSortOffset(unsigned int, signed char); // _ZN9VFXEffect13SetSortOffsetEja @0x819ba0
    auto SetMaxLifetime(unsigned int, float); // _ZN9VFXEffect14SetMaxLifetimeEjf @0x819978
    auto SetUVFrameSize(unsigned int, KleiMath::Vector2<float> const&); // _ZN9VFXEffect14SetUVFrameSizeEjRKN8KleiMath7Vector2IfEE @0x8199b8
    auto EnableBloomPass(unsigned int, bool); // _ZN9VFXEffect15EnableBloomPassEjb @0x819c14
    auto EnableDepthTest(unsigned int, bool); // _ZN9VFXEffect15EnableDepthTestEjb @0x819c4c
    auto SetAcceleration(unsigned int, KleiMath::Vector3<float> const&); // _ZN9VFXEffect15SetAccelerationEjRKN8KleiMath7Vector3IfEE @0x819cf0
    auto SetSpawnVectors(unsigned int, KleiMath::Vector3<float>, KleiMath::Vector3<float>); // _ZN9VFXEffect15SetSpawnVectorsEjN8KleiMath7Vector3IfEES2_ @0x819ad4
    auto EnableDepthWrite(unsigned int, bool); // _ZN9VFXEffect16EnableDepthWriteEjb @0x819c84
    auto SetFollowEmitter(unsigned int, bool); // _ZN9VFXEffect16SetFollowEmitterEjb @0x819838
    auto SetGroundPhysics(unsigned int, bool); // _ZN9VFXEffect16SetGroundPhysicsEjb @0x819938
    auto SetScaleEnvelope(unsigned int, char const*); // _ZN9VFXEffect16SetScaleEnvelopeEjPKc @0x819a80
    auto ClearAllParticles(unsigned int); // _ZN9VFXEffect17ClearAllParticlesEj @0x819738
    auto SetColourEnvelope(unsigned int, char const*); // _ZN9VFXEffect17SetColourEnvelopeEjPKc @0x819a2c
    auto SetIsTrailEmitter(unsigned int); // _ZN9VFXEffect17SetIsTrailEmitterEj @0x819e30
    auto SetRotationStatus(unsigned int, bool); // _ZN9VFXEffect17SetRotationStatusEjb @0x8198b8
    auto SetDragCoefficient(unsigned int, float); // _ZN9VFXEffect18SetDragCoefficientEjf @0x819d30
    auto SetMaxNumParticles(unsigned int, unsigned int); // _ZN9VFXEffect18SetMaxNumParticlesEjj @0x819764
    auto SetRenderResources(unsigned int, char const*, char const*); // _ZN9VFXEffect18SetRenderResourcesEjPKcS1_ @0x8197d0
    auto AddRotatingParticle(unsigned int, float, KleiMath::Vector3<float>, KleiMath::Vector3<float> const&, float, float); // _ZN9VFXEffect19AddRotatingParticleEjfN8KleiMath7Vector3IfEERKS2_ff @0x819fb4
    auto SetRotateOnVelocity(unsigned int, bool); // _ZN9VFXEffect19SetRotateOnVelocityEjb @0x8198f8
    auto SetKillOnEntityDeath(unsigned int, bool); // _ZN9VFXEffect20SetKillOnEntityDeathEjb @0x819df0
    auto SetWorldSpaceEmitter(unsigned int, bool); // _ZN9VFXEffect20SetWorldSpaceEmitterEjb @0x819878
    auto AddRotatingParticleUV(unsigned int, float, KleiMath::Vector3<float>, KleiMath::Vector3<float> const&, float, float, KleiMath::Vector2<float> const&); // _ZN9VFXEffect21AddRotatingParticleUVEjfN8KleiMath7Vector3IfEERKS2_ffRKNS0_7Vector2IfEE @0x81a078
    auto SetAngularAcceleration(unsigned int, float); // _ZN9VFXEffect22SetAngularAccelerationEjf @0x819d70
    auto SetAngularDragCoefficient(unsigned int, float); // _ZN9VFXEffect25SetAngularDragCoefficientEjf @0x819db0
    // [dropped: signature failed clang] auto SetLayer(unsigned int, RenderLayer_Type); // _ZN9VFXEffect8SetLayerEjN11RenderLayer4TypeE @0x819bd4
    auto SetHidden(bool); // _ZN9VFXEffect9SetHiddenEb @0x819698
    auto SetRadius(unsigned int, float); // _ZN9VFXEffect9SetRadiusEjf @0x819cbc
};

struct ParticleEmitter : public cEntityComponent { // own field pUnknown_0x10@0x10 inside base cEntityComponent region (tail-pad reuse; compiler relocates)
    void* pUnknown_0x10; // cEntityComponent base (phase C: qword@0x10 semantics unknown)
    float flMaxAge; // ctor 0x007e805c str w9(0x3f800000=1.0),[x19,#0x20]
    uint8_t bField_0x24; // ctor 0x007e8050 strb wzr,[x19,#0x24]
    uint8_t UNKNOWN_0x25[3]; // not written by ctor
    float pAcceleration[3]; // ctor 0x007e8084 str d0(Zero),[x19,#0x28]; 0x007e8054 str wzr,[x19,#0x30]
    float pUVFrameSize[2]; // ctor 0x007e8090 stur x9(KleiMath::Vector2::One),[x19,#0x34]
    float flField_0x3c; // ctor 0x007e8094 str w10([x10+8]=1.0),[x19,#0x3c]
    bool bRotation; // ctor 0x007e8074 strb w9(1),[x19,#0x40]
    uint8_t UNKNOWN_0x41[4]; // ctor 0x007e807c stur wzr,[x19,#0x41] (flags, incl. fParticleBufferFlag region)
    uint8_t bHasRotationComponents; // ctor 0x007e80a0 strb wzr,[x19,#0x45] (=0)
    uint8_t UNKNOWN_0x46[26]; // not written by ctor
    float flUVHeight; // ctor 0x007e80a4 str d1,[x19,#0x60]
    float flUVWidth; // ctor 0x007e80a4 str d1,[x19,#0x60] (pair)
    uint32_t dwBlendMode; // ctor 0x007e8098 str w8(3),[x19,#0x68]
    uint8_t UNKNOWN_0x6c[4]; // not written by ctor
    uint8_t UNKNOWN_0x70[8]; // ctor 0x007e80b4 stp xzr,xzr,[x19,#0x70]
    uint8_t UNKNOWN_0x78[8]; // ctor 0x007e80b4 stp xzr,xzr,[x19,#0x70] (second qword)
    uint8_t UNKNOWN_0x80[4]; // not written by ctor
    uint8_t UNKNOWN_0x84[8]; // ctor 0x007e80b0 stur d0,[x19,#0x84]
    uint8_t UNKNOWN_0x8c[4]; // alignment/implicit padding
    uint32_t dwField_0x90; // ctor 0x007e80a8 stp wzr,w8,[x19,#0x90]
    uint32_t dwRenderLayer; // ctor 0x007e80a8 (w8=6); read by ParticleBufferRenderer ctor 0x007e7fa0 ldr w8,[x19,#0x94] -> SGNode dwRenderFlags@0x4c
    void* pUnknown_0x98; // dtor 0x007e80e4 ldr x0,[x0,#0x98]; 0x007e80f8 ldr x8,[x8,#0x30]; blr (virtual call, polymorphic ptr)
    ParticleBuffer* pParticleBuffer; // dtor 0x007e8100 ldr x20,[x19,#0xa0]; bl ParticleBuffer dtor 0x00e9c300 + operator_delete; retypeJ-D
    uint32_t dwMaxParticles; // ctor 0x007e80bc str w8(0x20=32),[x19,#0xa8]
    uint8_t UNKNOWN_0xac[4]; // tail padding
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~ParticleEmitter(); // dtor D2 0x7e80cc / D0 next slot
    virtual __ret Update(float); // _ZN15ParticleEmitter6UpdateEf @0x7e84a0
    virtual __ret GetComponentID() const; // _ZNK15ParticleEmitter14GetComponentIDEv @0x7e9dfc
    virtual __ret OnPrefabConstructorComplete(); // _ZN15ParticleEmitter27OnPrefabConstructorCompleteEv @0x7e819c
    virtual __ret GetComponentName() const; // _ZNK15ParticleEmitter16GetComponentNameEv @0x7e9e08
    virtual __ret OnSetEntity(); // _ZN15ParticleEmitter11OnSetEntityEv @0x7e834c
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto AddParticle(float, KleiMath::Vector3<float>, KleiMath::Vector3<float> const&); // _ZN15ParticleEmitter11AddParticleEfN8KleiMath7Vector3IfEERKS2_ @0x7e86bc
    auto ComponentID(); // _ZN15ParticleEmitter11ComponentIDEv @0x7e801c
    auto RegisterLua(lua_State*); // _ZN15ParticleEmitter11RegisterLuaEP9lua_State @0x7ea97c
    auto AddParticleUV(float, KleiMath::Vector3<float>, KleiMath::Vector3<float> const&, KleiMath::Vector2<float> const&); // _ZN15ParticleEmitter13AddParticleUVEfN8KleiMath7Vector3IfEERKS2_RKNS0_7Vector2IfEE @0x7e8780
    auto SetMaxLifetime(float); // _ZN15ParticleEmitter14SetMaxLifetimeEf @0x7e84d0
    auto SetUVFrameSize(KleiMath::Vector2<float> const&); // _ZN15ParticleEmitter14SetUVFrameSizeERKN8KleiMath7Vector2IfEE @0x7e8b94
    auto SetAcceleration(KleiMath::Vector3<float> const&); // _ZN15ParticleEmitter15SetAccelerationERKN8KleiMath7Vector3IfEE @0x7e8ba8
    auto SetScaleEnvelope(char const*); // _ZN15ParticleEmitter16SetScaleEnvelopeEPKc @0x7e8adc
    auto ClearAllParticles(); // _ZN15ParticleEmitter17ClearAllParticlesEv @0x7e86a8
    auto SetColourEnvelope(char const*); // _ZN15ParticleEmitter17SetColourEnvelopeEPKc @0x7e8a24
    auto SetRotationStatus(bool); // _ZN15ParticleEmitter17SetRotationStatusEb @0x7e83e8
    auto SetDragCoefficient(float); // _ZN15ParticleEmitter18SetDragCoefficientEf @0x7e8bbc
    auto SetMaxNumParticles(unsigned int); // _ZN15ParticleEmitter18SetMaxNumParticlesEj @0x7e8404
    auto SetRenderResources(char const*, char const*); // _ZN15ParticleEmitter18SetRenderResourcesEPKcS1_ @0x7e84d8
    auto AddRotatingParticle(float, KleiMath::Vector3<float>, KleiMath::Vector3<float> const&, float, float); // _ZN15ParticleEmitter19AddRotatingParticleEfN8KleiMath7Vector3IfEERKS2_ff @0x7e8870
    auto AddRotatingParticleUV(float, KleiMath::Vector3<float>, KleiMath::Vector3<float> const&, float, float, KleiMath::Vector2<float> const&); // _ZN15ParticleEmitter21AddRotatingParticleUVEfN8KleiMath7Vector3IfEERKS2_ffRKNS0_7Vector2IfEE @0x7e8934
    // [dropped: signature failed clang] auto SetLayer(RenderLayer_Type); // _ZN15ParticleEmitter8SetLayerEN11RenderLayer4TypeE @0x7e8bd4
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct PostProcessor {
    cEventDispatcher* pUnknown_0x00; // ctor 0x0084754 str x2(param_2),[x0] - plain pointer, NOT a vtable (no adrp/ldr vtable store; dtor never sets vptr); retypeJ-A: PostProcessor::PostProcessor(GameRenderer*, cEventDispatcher<SystemEvent>*) @0x747404; ctor 0x0084754 str x2(p
    uint8_t bField_0x08; // ctor 0x00847464 strb w9(1),[x0,#0x8]
    uint8_t UNKNOWN_0x09[7]; // padding
    GameRenderer* pGameRenderer; // ctor 0x00847468 str x1(param_1),[x0,#0x10]; dtor 0x00847b3c ldr x8,[x0,#0x10] then +0x1b0/+0x1b8/+0x1c8 managers (GameRenderer pattern); retypeJ-D
    uint32_t dwVertDescHandle; // ctor 0x00847568 str w0(ResourceManager::Add @gr+0x1b0),[x19,#0x18]; dtor 0x00847b44 ldr w1,[x19,#0x18] released via [gr+0x1b0]
    uint32_t dwVBHandle; // ctor 0x008475e0 str w0,[x19,#0x1c]; dtor 0x00847b50 released via FrameDelayedResourceManager<VertexBuffer> [gr+0x1b8]
    uint32_t dwTextureHandle; // ctor 0x0084760c str w0(shader-load vcall result),[x19,#0x20]; dtor 0x00847b60 released via [gr+0x1c8], then set to -1
    uint8_t UNKNOWN_0x24[16]; // not written by ctor
    uint8_t bField_0x34; // ctor 0x0084746c strb wzr,[x0,#0x34]
    uint8_t UNKNOWN_0x35[3]; // padding
    uint32_t dwField_0x38; // ctor 0x00847470 str wzr,[x0,#0x38]
    float pField_0x3c[2]; // ctor 0x0084744c stur d0(0.25,0.25),[x0,#0x3c]
    uint32_t dwField_0x44; // ctor 0x00847474 str w9(1),[x0,#0x44]
    uint8_t UNKNOWN_0x48[8]; // ctor 0x00847478 str xzr,[x0,#0x48]
    uint8_t bField_0x50; // ctor 0x00847630 strb w10(1),[x19,#0x50]
    uint8_t UNKNOWN_0x51[15]; // not written
    void* pArray_0x60; // ctor 0x0084748c stp x8,x9,[x0,#0x60]; dtor 0x00847dac iterates [x19,#0x60] x count deleting linked lists via [p+0x10]
    uint32_t dwCount_0x68; // dtor 0x00847da0 ldr w20,[x19,#0x68] (array element count)
    uint8_t UNKNOWN_0x6c[4]; // padding
    float pField_0x70[2]; // ctor 0x00847480 str d0,[x0,#0x70]
    uint32_t dwField_0x78; // ctor 0x00847484 str wzr,[x0,#0x78]
    uint8_t UNKNOWN_0x7c[4]; // padding
    void* pUnknown_0x80; // ctor 0x00847488 str xzr,[x23,#0x80]!; dtor 0x00847d90 deletes ptr@0x80 after copying to 0x88
    void* pMirror_0x88; // dtor 0x00847d98 str x0,[x19,#0x88] (copy target before delete)
    uint8_t UNKNOWN_0x90[8]; // not written by ctor
    void* pSampler_0x98; // ctor 0x00847628 str x0(new(0x18) PostProcessorSampler-like obj),[x19,#0x98]; dtor 0x00847b70 ldr x0,[x19,#0x98] vcall [vtable+8]
    uint8_t UNKNOWN_0xa0[16]; // ctor 0x008474a8 stp xzr,xzr,[x0,#0xa0]
    uint32_t dwField_0xb0; // ctor 0x008474c0 str wzr,[x0,#0xb0]
    uint8_t UNKNOWN_0xb4[12]; // not written
    void* pArray_0xc0; // ctor 0x00847490 stp x8,x9,[x0,#0xc0]; dtor 0x00847d40/0x00847d74 linked-list delete with count@0xc8
    uint32_t dwCount_0xc8; // dtor 0x00847d34 ldr w20,[x19,#0xc8]
    uint8_t UNKNOWN_0xcc[4]; // padding
    float pField_0xd0[2]; // ctor 0x008474c4 str d0,[x0,#0xd0]
    uint32_t dwField_0xd8; // ctor 0x008474c8 str wzr,[x0,#0xd8]
    uint8_t UNKNOWN_0xdc[4]; // alignment/implicit padding
    uint32_t dwField_0xe0; // ctor 0x008474cc str wzr,[x0,#0xe0]
    uint8_t UNKNOWN_0xe4[12]; // padding
    void* pArray_0xf0; // ctor 0x00847494 stp x8,x9,[x0,#0xf0]; dtor 0x00847ce4 linked-list delete with count@0xf8
    uint32_t dwCount_0xf8; // dtor 0x00847cd8 ldr w20,[x19,#0xf8]
    uint8_t UNKNOWN_0xfc[4]; // padding
    float pField_0x100[2]; // ctor 0x008474d0 str d0,[x0,#0x100]
    uint32_t dwField_0x108; // ctor 0x008474d4 str wzr,[x0,#0x108]
    uint8_t UNKNOWN_0x10c[4]; // padding
    void* pUnknown_0x110; // dtor 0x00847cc8 ldr x0,[x19,#0x110] delete after copy to 0x118
    void* pMirror_0x118; // dtor 0x00847cd0 str x0,[x19,#0x118]
    uint8_t UNKNOWN_0x120[16]; // ctor 0x008474d8 stp q1,q1,[x0,#0x110] (32B zero covers 0x110-0x12f: pUnknown_0x110/pMirror_0x118 plus this 16B)
    uint32_t dwField_0x130; // ctor 0x008474dc str wzr,[x0,#0x130]
    uint8_t UNKNOWN_0x134[12]; // padding
    void* pArray_0x140; // ctor 0x00847498 stp x8,x9,[x0,#0x140]; dtor 0x00847c78 linked-list delete with count@0x148
    uint32_t dwCount_0x148; // dtor 0x00847c6c ldr w20,[x19,#0x148]
    uint8_t UNKNOWN_0x14c[4]; // padding
    float pField_0x150[2]; // ctor 0x008474e0 str d0,[x0,#0x150]
    uint32_t dwField_0x158; // ctor 0x008474e4 str wzr,[x0,#0x158]
    uint8_t UNKNOWN_0x15c[4]; // padding
    uint8_t UNKNOWN_0x160[8]; // not written
    void* pArray_0x168; // ctor 0x0084749c stp x8,x9,[x0,#0x168]; dtor 0x00847c1c linked-list delete with count@0x170
    uint32_t dwCount_0x170; // dtor 0x00847c10 ldr w20,[x19,#0x170]
    uint32_t dwField_0x174; // dtor 0x00847e0c str wzr,[x19,#0x174]
    float pField_0x178[2]; // ctor 0x008474e8 str d0,[x0,#0x178]
    uint32_t dwField_0x180; // ctor 0x008474ec str wzr,[x0,#0x180]
    uint8_t UNKNOWN_0x184[4]; // padding
    NdkTreeHead pTree_0x188; // ctor 0x008474f4 stp x21,x21,[x0,#0x188] (self-ref this+0x188/this+0x190 = std::__ndk1::__tree/map); dtor 0x00847bd4-0x00847c0c unlink-loop over nodes @0x188/0x190 with count@0x198; node-count qword at +0x10 (0x198) read in dtor 0x00847bcc (libc++ __tree size member); 24B head spans 0x188-0x19f
    void* pUnknown_0x1a0; // ctor 0x008474f8 str q1,[x8=x0+0x1a8]; dtor 0x00847bbc ldr x0,[x19,#0x1a0] delete after copy to 0x1a8
    void* pMirror_0x1a8; // dtor 0x00847bc4 str x0,[x19,#0x1a8]
    uint8_t UNKNOWN_0x1b0[8]; // ctor 0x008474f0 str q1,[x10=x0+0x1d8]/str q1,[x9=x0+0x1b8] zero regions
    void* pUnknown_0x1b8; // dtor 0x00847bac ldr x0,[x19,#0x1b8] delete after copy to 0x1c0
    void* pMirror_0x1c0; // dtor 0x00847bb4 str x0,[x19,#0x1c0]
    uint8_t UNKNOWN_0x1c8[8]; // ctor 0x008474b0 str q1,[x8=x0+0x1c8] zero
    void* pUnknown_0x1d0; // dtor 0x00847b9c ldr x0,[x19,#0x1d0] delete after copy to 0x1d8
    void* pMirror_0x1d8; // dtor 0x00847ba4 str x0,[x19,#0x1d8]
    uint8_t UNKNOWN_0x1e0[8]; // ctor 0x008474f0 str q1,[x10=x0+0x1d8] covers 0x1d8-0x1e7
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    // [dropped: signature failed clang] auto AddSampler(unsigned int, SamplerEffectBase_Type, lua_State*); // _ZN13PostProcessor10AddSamplerEjN17SamplerEffectBase4TypeEP9lua_State @0x849f44
    // [dropped: signature failed clang] auto GetSampler(SamplerEffectBase_Type, lua_State*); // _ZN13PostProcessor10GetSamplerEN17SamplerEffectBase4TypeEP9lua_State @0x849600
    auto CreateBuffers(); // _ZN13PostProcessor13CreateBuffersEv @0x847780
    auto CacheForRender(TDataCachePostProcessor*); // _ZN13PostProcessor14CacheForRenderEP23TDataCachePostProcessor @0x848558
    // [dropped: signature failed clang] auto AddSamplerEffect(char const*, SamplerSizes_Type, float, float, SamplerColourMode_Type, SamplerEffectBase_Type, lua_State*); // _ZN13PostProcessor16AddSamplerEffectEPKcN12SamplerSizes4TypeEffN17SamplerColourMode4TypeEN17SamplerEffectBase4TypeEP9lua_State @0x8499b0
    auto AddTextureSampler(unsigned int); // _ZN13PostProcessor17AddTextureSamplerEj @0x84910c
    auto SetTextureSampler(unsigned int, unsigned int); // _ZN13PostProcessor17SetTextureSamplerEjj @0x849268
    // [dropped: signature failed clang] auto AddUniformVariable(cHashedStringL, unsigned int); // _ZN13PostProcessor18AddUniformVariableE14cHashedStringLj @0x8493bc
    auto SetUniformVariable(unsigned int, lua_State*); // _ZN13PostProcessor18SetUniformVariableEjP9lua_State @0x8495ac
    auto AddPostProcessEffect(char const*); // _ZN13PostProcessor20AddPostProcessEffectEPKc @0x849bac
    // [dropped: signature failed clang] auto SetBloomSamplerParams(SamplerSizes_Type, float, float, SamplerColourMode_Type); // _ZN13PostProcessor21SetBloomSamplerParamsEN12SamplerSizes4TypeEffN17SamplerColourMode4TypeE @0x84aff4
    auto SortPostProcessEffect(unsigned int, unsigned int, bool); // _ZN13PostProcessor21SortPostProcessEffectEjjb @0x84aae8
    // [dropped: signature failed clang] auto SetSamplerEffectFilter(unsigned int, FilterMode_Type, FilterMode_Type, MipFilterMode_Type); // _ZN13PostProcessor22SetSamplerEffectFilterEjN10FilterMode4TypeES1_N13MipFilterMode4TypeE @0x849b60
    auto EnablePostProcessEffect(unsigned int, bool); // _ZN13PostProcessor23EnablePostProcessEffectEjb @0x84a06c
    // [dropped: signature failed clang] auto SetTextureSamplerFilter(unsigned int, FilterMode_Type, FilterMode_Type, MipFilterMode_Type); // _ZN13PostProcessor23SetTextureSamplerFilterEjN10FilterMode4TypeES1_N13MipFilterMode4TypeE @0x849370
    auto SetBasePostProcessEffect(unsigned int); // _ZN13PostProcessor24SetBasePostProcessEffectEj @0x84a950
    auto SetEffectUniformVariables(unsigned int, lua_State*); // _ZN13PostProcessor25SetEffectUniformVariablesEjP9lua_State @0x849d04
    auto SetColourCubeSamplerEffect(unsigned int); // _ZN13PostProcessor26SetColourCubeSamplerEffectEj @0x84afac
    auto Reset(); // _ZN13PostProcessor5ResetEv @0x847f68
};

struct VideoNode : public SceneGraphNode {
    uint8_t pSizeXY[8]; // 0x0085fa74 stur d0(-1),[x19,#0xb4]; game 分支 0x0085faac stp w10,w9,[x19,#0xb4] 覆盖
    uint32_t dwField_0xBC; // 0x0085fa68 str w9(-1),[x19,#0xbc]; game 分支 str w8 覆盖
    uint64_t qwField_0xC0; // 0x0085fad8 stp x8,xzr,[x19,#0xc0] (x8=*0xf172b0)
    uint64_t qwField_0xC8; // 同上 stp 高半
    uint8_t dwTintAndField[8]; // 0x0085fa84 str w8(0xff000000),[x19,#0xd0] + 0x0085fae0 stp w8,wzr,[x19,#0xd0] 覆盖
    uint64_t qwField_0xD8; // 0x0085fa6c str xzr,[x22,#0xd8]! (x22=x19)
    uint64_t qwField_0xE0; // 0x0085fa78 stp xzr,xzr,[x19,#0xe0]
    uint64_t qwField_0xE8; // 同上 stp 高半
    uint8_t UNKNOWN_0xF0[8]; // ctor 未写
    uint8_t timer[16]; // 0x0085fa5c add x0,x19,#0xf8; 0x0085fa88 bl 0x00e93440 (Timer 子对象 ctor @0xf8)
    uint8_t pFuncPtr_0x108[16]; // ctor 未写 (0x118 前)
    void* pCallback_0x118; // 0x0085faf8 str x8(&FUN_0085fb58),[x19,#0x118]
    uint8_t UNKNOWN_0x120[16]; // ctor 未写
    void* pCallback_0x130; // 0x0085fb08 str x8(&FUN_0085fbb4),[x19,#0x130]
    uint8_t UNKNOWN_0x138[24]; // ctor 未写
    uint64_t qwField_0x150; // 0x0085fad4 str d0(-1),[x19,#0x150]
    uint32_t dwPlayState_0x158; // 0x0085fae8 str w8(-1),[x19,#0x158]
    uint8_t bField_0x15C; // 0x0085faf0 strb w8(1),[x19,#0x15c]
    uint8_t UNKNOWN_0x15D[11]; // ctor 未写
    uint64_t qwField_0x168; // 0x0085fa8c str xzr,[x19,#0x168]
    uint32_t dwField_0x170; // 0x0085fa90 str wzr,[x19,#0x170]
    uint32_t qwField_0x174; // ctor 未写
    uint64_t qwField_0x178; // 0x0085fac8 stp xzr,xzr,[x19,#0x178]
    uint8_t pad_0x180[8]; // merge gap-fill
    uint32_t dwField_0x188; // 0x0085facc str wzr,[x19,#0x188]; sizeof 上界=0x190 = new(0x190) @Startup 0x0070f6a0
    uint8_t pad_0x18C[4]; // 尾部对齐填充
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret RendersAlpha() const; // _ZNK9VideoNode12RendersAlphaEv @0x861088
    virtual ~VideoNode(); // dtor D2 0x85fbc8 / D0 next slot
    virtual __ret GetPrototype() const; // _ZNK9VideoNode12GetPrototypeEv @0x861090
    // [dropped: signature failed clang] virtual __ret DoCacheForRender(KleiMath::Matrix4<float> const&, std::__ndk1::vector<TDataCacheSceneNode*, std::__ndk1::allocator<TDataCacheSceneNode*> >&) const; // _ZNK9VideoNode16DoCacheForRenderERKN8KleiMath7Matrix4IfEERNSt6__ndk16vectorIPN14SceneGraphNode19TDataCacheSceneNodeENS5_9allocatorIS9_EEEE @0x86007c
    virtual __ret DrawCacheRender(GameRenderer*, TDataCacheBase const*, Camera const&, TRenderCache*, bool) const; // _ZNK9VideoNode15DrawCacheRenderEP12GameRendererPKN14SceneGraphNode14TDataCacheBaseERK6CameraP12TRenderCacheb @0x8602c4
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto StartPlaying(); // _ZN9VideoNode12StartPlayingEv @0x860fbc
    auto AudioStreamRead(void*, unsigned int); // _ZN9VideoNode15AudioStreamReadEPvj @0x8607a0
    auto AudioStreamSeek(unsigned int, unsigned int); // _ZN9VideoNode15AudioStreamSeekEjj @0x860900
    auto CacheVideoFrame(); // _ZN9VideoNode15CacheVideoFrameEv @0x85fde4
    auto CleanupBuffersAndStop(); // _ZN9VideoNode21CleanupBuffersAndStopEv @0x85ffe0
    auto Load(char const*); // _ZN9VideoNode4LoadEPKc @0x860904
    auto Play(); // _ZN9VideoNode4PlayEv @0x860f44
    auto Stop(bool); // _ZN9VideoNode4StopEb @0x85fc2c
    auto Pause(); // _ZN9VideoNode5PauseEv @0x861008
    auto IsDone(); // _ZN9VideoNode6IsDoneEv @0x860ff8
    auto SetSize(float, float); // _ZN9VideoNode7SetSizeEff @0x85fbbc
    auto SetTint(Colour const&); // _ZN9VideoNode7SetTintERK6Colour @0x85fdd8
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct EnvelopeManager {
    NdkVector vecNames; // ctor: 16B zero @0 + str q0; vector<cHashedString>::__append((vector*)this,count) via 0x00e95250 (4B elements); dtor 0x00762850 frees [this+0] buffer
    NdkVector vecEnvelopes; // ctor: vector<Envelope_const*>::__append(this+0x18,...,NULL) via 0x00e95260; dtor iterates [0x18]/[0x20] calling virtual dtor [vtable+8] per element; StartGameInstance writes envelope ptr via (begin@0x18)+(idx*8)
    uint32_t dwNumEnvelopes; // ctor: str w1,[x19,#0x30] (param=0x100 at StartGameInstance)
    uint8_t pad_0x34[4]; // merge gap-fill
    int32_t* pFreeIndexArray; // ctor: new(count*4) reverse-index int array, str x0,[x19,#0x38]; dtor deletes [this+0x38]; StartGameInstance reads free index from (plVar27[7]=@0x38)+idx*4; retypeK-B
    uint32_t dwFreeIndex; // ctor: str w8,[x19,#0x40] (param-1); assert 'mFreeIndex > 0' cites util/indexmanager.h @StartGameInstance 0x00754724/0x007547f4; decremented on alloc
    uint8_t pad_0x44[4]; // tail pad to 0x48
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
struct cLoggerImplementation { // polymorphic (vtable _ZTV21cLoggerImplementation 0xfd4e58, address point 0xfd4e68); explicit pVtable dropped -- implicit vptr
    FILE* pLogFile; // 2.3.1: ctor 0xa6a8cc zeroes @0x08; SetLogFile 0xa6bca0: ldr x0,[x19,#0x8] -> fclose, str x0,[x19,#0x8] stores fopen result
    cStdString strFileName; // 2.3.1: ctor 0xa6a8b0 strh wzr,[x0,#0x10]; SetLogFile string-assign bytes @0x10..0x27 (cap@0x10,size@0x18,data@0x20)
    FILE* pSecondaryLogFile; // 2.3.1: added @0x28 (0xa6bf7c reads +0x28 -> fclose; 0xa6c040 str x0,[x19,#0x28] stores secondary fopen result)
    cStdString strBackupName; // 2.3.1: shifted +0x30 (SetSecondaryLogFile 0xa6bf40 checks +0x30 SSO flag, writes +0x30/+0x38/+0x40; dtor 0xa6c278/0xa6c280/0xa6c284 releases long data)
    struct { // 2.3.1: 48B inline file mutex region 0x48..0x77
        uint8_t bFlag_0x48; // 0x48: ctor 0xa6a8c0 strb w8=1
        uint8_t UNKNOWN_0x49[3]; // 0x49..0x4b: undetermined
        uint8_t mMutex[40]; // 0x4c..0x73: libc++ mutex storage; ctor 0xa6a8c4/0xa6a8c8/0xa6a8d0 clears, dtor 0xa6c240/0xa6c244 calls ~mutex @+0x4c
        uint8_t UNKNOWN_0x74[4]; // 0x74..0x77: undetermined
    } fileMutex;
    cStdString strLogLine; // 2.3.1: full 24B string @0x78..0x8f (was wField_0x78 + UNKNOWN_0x7A; name undetermined); EndLog 0xa6c790 SSO check 0xa6c7d0, moves 16+8B @0xa6c7e8/0xa6c7f0; dtor 0xa6c238/0xa6c268 read +0x88 long data // 2.3.1: unverified
    Mutex criticalSection; // 2.3.1: ctor 0xa6a8a8 add x21,x0,#0x90 + 0xa6a8dc bl 0xf8afa0 (CriticalSection ctor)
    uint8_t UNKNOWN_0xC0[4104]; // 2.3.1: ctor 0xa6a8e4 zeroes first 8B; 0xa6c6bc/0xa6c6c8 read +0xc0/+0xc4 as dwords; internal boundaries unverified // 2.3.1: unverified
    uint32_t nField_0x10C8; // 2.3.1: ctor 0xa6a8e8 str w8=-1,[x19,#0x10c8]
    uint8_t UNKNOWN_0x10CC[4]; // alignment gap
    uint64_t nStartTime; // 2.3.1: ctor 0xa6a900 bl 0xf8ad00 (time) fills x0=this+0x10d0 -- 8B time_t
    uint64_t nMonoStartTime; // 2.3.1: added @0x10d8 -- steady_clock::now() (0xa6a8ec -> 0xf98dc0 -> 0xf2f114, CLOCK_MONOTONIC ns), stored by 0xa6a8f4 str x0,[x19,#0x10d8]
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cLoggerImplementation(); // 2.3.1: D1 0xa6c1e0 / D0 0xa6c2d8 (vtable slots 0xfd4e68/0xfd4e70)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto BackupFile(char const*, char const*, unsigned int, bool); // _ZN21cLoggerImplementation10BackupFileEPKcS1_jb @0xa68248
    auto SaveZipLog(zip*); // _ZN21cLoggerImplementation10SaveZipLogEP3zip @0xa6b02c
    auto SetLogFile(char const*); // _ZN21cLoggerImplementation10SetLogFileEPKc @0xa692dc
    auto GetRecentLog(unsigned int, bool); // _ZN21cLoggerImplementation12GetRecentLogEjb @0xa6a04c
    auto BuildLogPrefix(char*, unsigned long); // _ZN21cLoggerImplementation14BuildLogPrefixEPcm @0xa69b84
    auto GetRecentLogLines(unsigned int, bool); // _ZN21cLoggerImplementation17GetRecentLogLinesEjb @0xa6a260
    auto SetSecondaryLogFile(char const*); // _ZN21cLoggerImplementation19SetSecondaryLogFileEPKc @0xa6957c
};

struct cLogger : public cSingleton<cLogger>, public cLoggerImplementation { // secondary base cLoggerImplementation @+0x8 (thunks in its vtable group); full object 0x10e8 by allocation 0x7061b0
    // (secondary base subobject at +0x8 per RTTI typeinfo)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cLogger(); // 2.3.1: vtable _ZTV7cLogger 0xfbe118; primary D1 0x70f9b0 / D0 0x70f9b8 (0xfbe128/0xfbe130); secondary thunks 0x70f9e0/0x70f9e4 (0xfbe148/0xfbe150, offset-to-top -8 @0xfbe138)
    // secondary vtable group v0g1 @0xfbe148 (offset-to-top -8, 2 slots -- thunks; inherited)
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cInventoryManager {
    void* pListenerListHead; // 2.3.1 ctor 0x90f244: stp q0,q0,[x0] zeroes list head; dtor walks list deleting nodes
    uint8_t UNKNOWN_0x08[8]; // 2.3.1 ctor 0x90f244 zero region; dtor 0x910904-0x910948 destroys container from 0x08
    uint8_t UNKNOWN_0x10[24]; // 2.3.1 ctor 0x90f24c/0x90f250 self-ref base @0xd8; dtor 0x910904-0x910948 range begin/end; 2.3.1: unverified
    NdkTreeHead tree_0x28; // 2.3.1 ctor 0x90f268: str q0,[x0,#0x20] clears through 0x2f; 2.3.1: unverified
    NdkTreeHead tree_0x40; // 2.3.1 ctor 0x90f32c independent byte @0x40; 0x90f1e8 list init @0x48; 2.3.1: unverified
    NdkTreeHead tree_0x58; // 2.3.1 ctor 0x90f330 clears count @0x58; 2.3.1: unverified
    uint8_t UNKNOWN_0x70[8]; // 2.3.1 ctor 0x90f1fc: stp xzr,x10,[x0,#0x70]
    NdkTreeHead tree_0x78; // 2.3.1 ctor 0x90f1fc: stp xzr,x10,[x0,#0x70] high half
    NdkTreeHead tree_0x90; // 2.3.1 ctor 0x90f228: stp x9,x9,[x0,#0x90]
    uint8_t UNKNOWN_0xA8[184]; // 2.3.1 zero/init region 0xa8-0x15f; 2.3.1: unverified (ends before restricted-prefab tree @0x160)
    NdkTreeHead mapRestrictedPrefabs; // 2.3.1 AddRestrictedPrefab 0x90fbcc reads root @0x168, 0x90fc78-0x90fc80 count @0x170; same head @0x160 in 1.1.28 0x914f08 (old 0x278 key was wrong)
    NdkTreeHead tree_0x178; // 2.3.1 ctor 0x90f2a4: stp xzr,x10,[x20,#0x98]
    cStdString str_0x190; // 2.3.1 ctor 0x90f29c: stp x8,xzr,[x20,#0xb8]
    cStdString str_0x1A8; // 2.3.1 ctor 0x90f2e8: stp xzr,xzr,[x20,#0xc8]
    cStdString str_0x1C0; // 2.3.1 ctor 0x90f2b0: str x8,[x28,#0xe8]!
    NdkTreeHead tree_0x1D8; // 2.3.1 ctor 0x90f318: stp x8,x8,[x28,#0x18]
    cStdString str_0x1F0; // 2.3.1 ctor 0x90f340: str x9,[x8,#0x30]!
    cStdString str_0x208; // 2.3.1 ctor 0x90f344: str x10,[x11,#0x48]!
    cStdString str_0x220; // 2.3.1 ctor 0x90f350: str x12,[x13,#0x60]!
    cStdString str_0x238; // 2.3.1 ctor 0x90f30c: str q0,[x14,#0x78]!
    cStdString str_0x250; // 2.3.1 ctor 0x90f310: stur q0,[x28,#0x88]
    void* pSubObjA_0x268; // 2.3.1 ctor 0x90f368: str x0,[x19,#0x268]
    void* pSubObjB_0x270; // 2.3.1 ctor 0x90f37c: str x0,[x19,#0x270]
    uint8_t cEmojiTranslator_0x278[64]; // 2.3.1: cEmojiTranslator constructed 0x90f378-0x90f38c @0x278; internal layout unverified
    uint8_t UNKNOWN_0x2B8[24]; // 2.3.1 ctor 0x90f394-0x90f3b0 zeroes 24B @0x2b8; 2.3.1: unverified
    void* pSubObj_0x2d0; // 2.3.1 ctor 0x90f72c-0x90f754: allocates 0x58 bytes, stores pointer @0x2d0
    uint8_t bField_0x2d8; // 2.3.1 ctor 0x90f3d8: strb wzr,[x19,#0x2d8]
    uint8_t pad_0x2d9[7];
    uint8_t bField_0x2e0; // 2.3.1 ctor 0x90f3fc: strb wzr,[x19,#0x2e0]
    uint8_t pad_0x2e1[7];
    NdkTreeHead vec_0x2E8; // 2.3.1 ctor 0x90f3b8: [0x2e8]=this+0x2f0; dtor 0x9106d8-0x9106e0 uses same __tree::destroy specialisation as 1.1.28 0xea3ef0 (was vec_0x2D8)
    uint8_t UNKNOWN_0x300[8]; // 2.3.1: pad before mapBlock01 (was UNKNOWN_0x2F0); 2.3.1: unverified
    NdkTreeHead mapBlock01; // 2.3.1 ctor 0x90f3d0: [0x308]=this+0x310 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x320[64]; // 2.3.1: region between tree heads 0x320-0x35f; 2.3.1: unverified
    NdkTreeHead mapBlock02; // 2.3.1 ctor 0x90f3f4: [0x360]=this+0x368 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x378[64]; // 2.3.1: region between tree heads 0x378-0x3b7; 2.3.1: unverified
    NdkTreeHead mapBlock03; // 2.3.1 ctor 0x90f404: [0x3b8]=this+0x3c0 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x3D0[64]; // 2.3.1: region between tree heads 0x3d0-0x40f; 2.3.1: unverified
    NdkTreeHead mapBlock04; // 2.3.1 ctor 0x90f40c: [0x410]=this+0x418 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x428[64]; // 2.3.1: region between tree heads 0x428-0x467; 2.3.1: unverified
    NdkTreeHead mapBlock05; // 2.3.1 ctor 0x90f438: [0x468]=this+0x470 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x480[64]; // 2.3.1: region between tree heads 0x480-0x4bf; 2.3.1: unverified
    NdkTreeHead mapBlock06; // 2.3.1 ctor 0x90f430: [0x4c0]=this+0x4c8 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x4D8[64]; // 2.3.1: region between tree heads 0x4d8-0x517; 2.3.1: unverified
    NdkTreeHead mapBlock07; // 2.3.1 ctor 0x90f46c: [0x518]=this+0x520 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x530[64]; // 2.3.1: region between tree heads 0x530-0x56f; 2.3.1: unverified
    NdkTreeHead mapBlock08; // 2.3.1 ctor 0x90f574: [0x570]=this+0x578 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x588[64]; // 2.3.1: region between tree heads 0x588-0x5c7; 2.3.1: unverified
    NdkTreeHead mapBlock09; // 2.3.1 ctor 0x90f49c: [0x5c8]=this+0x5d0 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x5E0[64]; // 2.3.1: region between tree heads 0x5e0-0x61f; 2.3.1: unverified
    NdkTreeHead mapBlock10; // 2.3.1 ctor 0x90f4b0: [0x620]=this+0x628 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x638[64]; // 2.3.1: region between tree heads 0x638-0x677; 2.3.1: unverified
    NdkTreeHead mapBlock11; // 2.3.1 ctor 0x90f4c4: [0x678]=this+0x680 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x690[64]; // 2.3.1: region between tree heads 0x690-0x6cf; 2.3.1: unverified
    NdkTreeHead mapBlock12; // 2.3.1 ctor 0x90f4d8: [0x6d0]=this+0x6d8 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x6E8[64]; // 2.3.1: region between tree heads 0x6e8-0x727; 2.3.1: unverified
    NdkTreeHead mapBlock13; // 2.3.1 ctor 0x90f4ec: [0x728]=this+0x730 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x740[64]; // 2.3.1: region between tree heads 0x740-0x77f; 2.3.1: unverified
    NdkTreeHead mapBlock14; // 2.3.1 ctor 0x90f500: [0x780]=this+0x788 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x798[64]; // 2.3.1: region between tree heads 0x798-0x7d7; 2.3.1: unverified
    NdkTreeHead mapBlock15; // 2.3.1 ctor 0x90f514: [0x7d8]=this+0x7e0 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x7F0[64]; // 2.3.1: region between tree heads 0x7f0-0x82f; 2.3.1: unverified
    NdkTreeHead mapBlock16; // 2.3.1 ctor 0x90f528: [0x830]=this+0x838 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x848[64]; // 2.3.1: region between tree heads 0x848-0x887; 2.3.1: unverified
    NdkTreeHead mapBlock17; // 2.3.1 ctor 0x90f53c: [0x888]=this+0x890 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x8A0[64]; // 2.3.1: region between tree heads 0x8a0-0x8df; 2.3.1: unverified
    NdkTreeHead mapBlock18; // 2.3.1 ctor 0x90f550: [0x8e0]=this+0x8e8 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x8F8[64]; // 2.3.1: region between tree heads 0x8f8-0x937; 2.3.1: unverified
    NdkTreeHead mapBlock19; // 2.3.1 ctor 0x90f564: [0x938]=this+0x940 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x950[64]; // 2.3.1: region between tree heads 0x950-0x98f; 2.3.1: unverified
    NdkTreeHead mapBlock20; // 2.3.1 ctor 0x90f6b4: [0x990]=this+0x998 (tree head +0x10 vs 1.1.28)
    uint8_t UNKNOWN_0x9A8[8]; // 2.3.1: pad after mapBlock20 (was UNKNOWN_0x998); 2.3.1: unverified
    uint8_t UNKNOWN_0x9B0[56]; // 2.3.1 region 0x9b0-0x9e7; dtor 0x90feb8-0x90ff10; 2.3.1: unverified
    cGame* pGame; // 2.3.1 ctor 0x90f3c0: str x23,[x19,#0x9e8] (x23 = ctor cGame* param)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto AddSkinDLC(char const*, int, int); // _ZN17cInventoryManager10AddSkinDLCEPKcii @0x916140
    auto OnLoadFile(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN17cInventoryManager10OnLoadFileEbPKcS1_jjPv @0x92210c
    auto OnSaveFile(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN17cInventoryManager10OnSaveFileEbPKcS1_jjPv @0x917b34
    auto DoDailyGift(); // _ZN17cInventoryManager11DoDailyGiftEv @0x918e84
    auto GetAllItems(); // _ZN17cInventoryManager11GetAllItemsEv @0x916d14
    auto OnLoadCache(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN17cInventoryManager11OnLoadCacheEbPKcS1_jjPv @0x92096c
    auto OnDeleteFile(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN17cInventoryManager12OnDeleteFileEbPKcS1_jjPv @0x921758
    auto AddAllowedKey(char const*); // _ZN17cInventoryManager13AddAllowedKeyEPKc @0x9166ac
    auto SetItemOpened(unsigned long const&, bool); // _ZN17cInventoryManager13SetItemOpenedERKmb @0x9222b0
    auto AddAllowedItem(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, cHashedString const&); // _ZN17cInventoryManager14AddAllowedItemERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERK13cHashedString @0x924388
    auto AddAllowedItem(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, cHashedString const&, std::__ndk1::list<cHashedString, std::__ndk1::allocator<cHashedString> >*); // _ZN17cInventoryManager14AddAllowedItemERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERK13cHashedStringPNS0_4listIS9_NS4_IS9_EEEE @0x922228
    auto ClearInventory(); // _ZN17cInventoryManager14ClearInventoryEv @0x916e50
    auto GetVanityItems(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN17cInventoryManager14GetVanityItemsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x9246a8
    auto RemoveSkinItem(unsigned long const&); // _ZN17cInventoryManager14RemoveSkinItemERKm @0x929988
    auto CancelCallbacks(); // _ZN17cInventoryManager15CancelCallbacksEv @0x917fb4
    auto GetAllowedItems(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN17cInventoryManager15GetAllowedItemsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x92214c
    auto LoadEventStatus(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN17cInventoryManager15LoadEventStatusERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x917b6c
    auto AddItemIDPairing(unsigned short, char const*); // _ZN17cInventoryManager16AddItemIDPairingEtPKc @0x916b5c
    auto AddLinkInputItem(char const*, char const*); // _ZN17cInventoryManager16AddLinkInputItemEPKcS1_ @0x916a10
    auto ClearVanityItems(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN17cInventoryManager16ClearVanityItemsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x9245d0
    auto ClearVanityItems(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::list<cHashedString, std::__ndk1::allocator<cHashedString> >*); // _ZN17cInventoryManager16ClearVanityItemsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEPNS0_4listI13cHashedStringNS4_ISA_EEEE @0x924648
    auto SetCookBookValue(char const*, char const*); // _ZN17cInventoryManager16SetCookBookValueEPKcS1_ @0x91e284
    auto AddBonusInputItem(char const*, int, char const*); // _ZN17cInventoryManager17AddBonusInputItemEPKciS1_ @0x9167d8
    auto AddItemToFlatList(char const*); // _ZN17cInventoryManager17AddItemToFlatListEPKc @0x916508
    auto CancelGetAllItems(); // _ZN17cInventoryManager17CancelGetAllItemsEv @0x917fc8
    auto CheckEntitlements(GameService_PlayerId const&); // _ZN17cInventoryManager17CheckEntitlementsERKN11GameService8PlayerIdE @0x928800
    auto ClearAllowedItems(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN17cInventoryManager17ClearAllowedItemsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x92442c
    auto ClearAllowedItems(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::list<cHashedString, std::__ndk1::allocator<cHashedString> >*); // _ZN17cInventoryManager17ClearAllowedItemsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEPNS0_4listI13cHashedStringNS4_ISA_EEEE @0x922180
    auto ClearSkinsDataset(); // _ZN17cInventoryManager17ClearSkinsDatasetEv @0x915f44
    auto GetKeyValueStores(); // _ZN17cInventoryManager17GetKeyValueStoresEv @0x9193ac
    // [dropped: signature failed clang] auto GetValueMultiJSON(std::__ndk1::map<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::map<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::less<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > >, std::__ndk1::allocator<std::__ndk1::pair<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > > > >, std::__ndk1::less<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > >, std::__ndk1::allocator<std::__ndk1::pair<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const, std::__ndk1::map<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::less<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > >, std::__ndk1::allocator<std::__ndk1::pair<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > > > > > > >*); // _ZN17cInventoryManager17GetValueMultiJSONEPNSt6__ndk13mapINS0_12basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEENS1_IS7_S7_NS0_4lessIS7_EENS5_INS0_4pairIKS7_S7_EEEEEES9_NS5_INSA_ISB_SE_EEEEEE @0x91d4cc
    auto SetCurrencyAmount(unsigned int); // _ZN17cInventoryManager17SetCurrencyAmountEj @0x923668
    auto SetGenericKVValue(char const*, char const*); // _ZN17cInventoryManager17SetGenericKVValueEPKcS1_ @0x91e4d4
    auto SetSkillTreeValue(char const*, char const*); // _ZN17cInventoryManager17SetSkillTreeValueEPKcS1_ @0x91e5fc
    auto TrySendValueMulti(); // _ZN17cInventoryManager17TrySendValueMultiEv @0x915c44
    auto AddItemToInventory(KleiInventory_cInventoryItem const&); // _ZN17cInventoryManager18AddItemToInventoryERKN13KleiInventory14cInventoryItemE @0x9221e0
    auto AddRestrictedBuild(char const*, char const*); // _ZN17cInventoryManager18AddRestrictedBuildEPKcS1_ @0x916324
    auto GetUnlockableItems(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN17cInventoryManager18GetUnlockableItemsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x924568
    auto InternalGetStorage(); // _ZN17cInventoryManager18InternalGetStorageEv @0x91a8f4
    auto ProcessPricingData(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned int*); // _ZN17cInventoryManager18ProcessPricingDataERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEPj @0x91722c
    // [dropped: signature failed clang] auto ProcessStorageData(char const*, char const*, int&, std::__ndk1::map<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::less<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > >, std::__ndk1::allocator<std::__ndk1::pair<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > > > >&); // _ZN17cInventoryManager18ProcessStorageDataEPKcS1_RiRNSt6__ndk13mapINS3_12basic_stringIcNS3_11char_traitsIcEENS3_9allocatorIcEEEESA_NS3_4lessISA_EENS8_INS3_4pairIKSA_SA_EEEEEE @0x91a620
    auto SetScrapbook0Value(char const*, char const*); // _ZN17cInventoryManager18SetScrapbook0ValueEPKcS1_ @0x91e724
    auto SetScrapbook1Value(char const*, char const*); // _ZN17cInventoryManager18SetScrapbook1ValueEPKcS1_ @0x91e84c
    auto SetScrapbook2Value(char const*, char const*); // _ZN17cInventoryManager18SetScrapbook2ValueEPKcS1_ @0x91e974
    auto SetScrapbook3Value(char const*, char const*); // _ZN17cInventoryManager18SetScrapbook3ValueEPKcS1_ @0x91ea9c
    auto SetScrapbook4Value(char const*, char const*); // _ZN17cInventoryManager18SetScrapbook4ValueEPKcS1_ @0x91ebc4
    auto SetScrapbook5Value(char const*, char const*); // _ZN17cInventoryManager18SetScrapbook5ValueEPKcS1_ @0x91ecec
    auto SetScrapbook6Value(char const*, char const*); // _ZN17cInventoryManager18SetScrapbook6ValueEPKcS1_ @0x91ee14
    auto SetScrapbook7Value(char const*, char const*); // _ZN17cInventoryManager18SetScrapbook7ValueEPKcS1_ @0x91ef3c
    auto SetScrapbook8Value(char const*, char const*); // _ZN17cInventoryManager18SetScrapbook8ValueEPKcS1_ @0x91f064
    auto SetScrapbook9Value(char const*, char const*); // _ZN17cInventoryManager18SetScrapbook9ValueEPKcS1_ @0x91f18c
    auto AddEntitlementItems(lua_State*); // _ZN17cInventoryManager19AddEntitlementItemsEP9lua_State @0x92a0a0
    auto AddRestrictedPrefab(char const*, char const*); // _ZN17cInventoryManager19AddRestrictedPrefabEPKcS1_ @0x914e4c
    auto GetIAPInfo_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager19GetIAPInfo_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x917964
    auto InternalGetAllItems(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN17cInventoryManager19InternalGetAllItemsENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES6_ @0x91feec
    auto SetKleiPointsAmount(unsigned int); // _ZN17cInventoryManager19SetKleiPointsAmountEj @0x923678
    auto SetLocalVanityItems(std::__ndk1::list<cHashedString, std::__ndk1::allocator<cHashedString> >&); // _ZN17cInventoryManager19SetLocalVanityItemsERNSt6__ndk14listI13cHashedStringNS0_9allocatorIS2_EEEE @0x929800
    auto SetScrapbook10Value(char const*, char const*); // _ZN17cInventoryManager19SetScrapbook10ValueEPKcS1_ @0x91f2b4
    auto SetScrapbook11Value(char const*, char const*); // _ZN17cInventoryManager19SetScrapbook11ValueEPKcS1_ @0x91f3dc
    auto SetScrapbook12Value(char const*, char const*); // _ZN17cInventoryManager19SetScrapbook12ValueEPKcS1_ @0x91f504
    auto SetScrapbook13Value(char const*, char const*); // _ZN17cInventoryManager19SetScrapbook13ValueEPKcS1_ @0x91f62c
    auto SetScrapbook14Value(char const*, char const*); // _ZN17cInventoryManager19SetScrapbook14ValueEPKcS1_ @0x91f754
    auto SetScrapbook15Value(char const*, char const*); // _ZN17cInventoryManager19SetScrapbook15ValueEPKcS1_ @0x91f87c
    auto ValidateEventStatus(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >*); // _ZN17cInventoryManager19ValidateEventStatusEPNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x927cbc
    auto ValidateItemsOnline(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::vector<unsigned long, std::__ndk1::allocator<unsigned long> > const&); // _ZN17cInventoryManager19ValidateItemsOnlineERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERKNS0_6vectorImNS4_ImEEEE @0x925d2c
    auto ClearUnlockableItems(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN17cInventoryManager20ClearUnlockableItemsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x9244d8
    // [dropped: signature failed clang] auto ClearUnlockableItems(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::map<cHashedString, KleiInventory_cInventoryUnlockableItem, std::__ndk1::less<cHashedString>, std::__ndk1::allocator<std::__ndk1::pair<cHashedString const, KleiInventory_cInventoryUnlockableItem> > >*); // _ZN17cInventoryManager20ClearUnlockableItemsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEPNS0_3mapI13cHashedStringN13KleiInventory24cInventoryUnlockableItemENS0_4lessISA_EENS4_INS0_4pairIKSA_SC_EEEEEE @0x92452c
    auto DoDailyGift_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager20DoDailyGift_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x919108
    auto GetAllItems_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager20GetAllItems_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x9201d8
    auto LoadPendingKeyValues(); // _ZN17cInventoryManager20LoadPendingKeyValuesEv @0x9192a4
    auto RemoveTempLocalItems(); // _ZN17cInventoryManager20RemoveTempLocalItemsEv @0x923858
    auto SavePendingKeyValues(); // _ZN17cInventoryManager20SavePendingKeyValuesEv @0x91cf2c
    auto ValidateItemsOffline(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::vector<cHashedString, std::__ndk1::allocator<cHashedString> > const&); // _ZN17cInventoryManager20ValidateItemsOfflineERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERKNS0_6vectorI13cHashedStringNS4_ISA_EEEE @0x925ddc
    auto ForceLoadOfflineCache(); // _ZN17cInventoryManager21ForceLoadOfflineCacheEv @0x927308
    // [dropped: signature failed clang] auto OnEntitlementsChecked(bool, std::__ndk1::list<EntitlementDef, std::__ndk1::allocator<EntitlementDef> > const*); // _ZN17cInventoryManager21OnEntitlementsCheckedEbPKNSt6__ndk14listI14EntitlementDefNS0_9allocatorIS2_EEEE @0x928868
    auto ReportUnknownItemType(char const*); // _ZN17cInventoryManager21ReportUnknownItemTypeEPKc @0x9225c8
    auto SetPlantRegistryValue(char const*, char const*); // _ZN17cInventoryManager21SetPlantRegistryValueEPKcS1_ @0x91e3ac
    auto ValidateWithSignature(char const*); // _ZN17cInventoryManager21ValidateWithSignatureEPKc @0x916100
    auto AddFreeItemForEveryone(char const*); // _ZN17cInventoryManager22AddFreeItemForEveryoneEPKc @0x916c88
    auto DeserializeAppendItems(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, BitStream&); // _ZN17cInventoryManager22DeserializeAppendItemsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERN6RakNet9BitStreamE @0x9263c4
    auto OnEventStatusCompleted(bool, cHashedString, int, unsigned int); // _ZN17cInventoryManager22OnEventStatusCompletedEb13cHashedStringij @0x9180a8
    auto SetItemOpened_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager22SetItemOpened_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x92900c
    auto ValidateItems_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager22ValidateItems_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x927724
    auto CompleteSetsBonusesHost(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const*, std::__ndk1::list<cHashedString, std::__ndk1::allocator<cHashedString> >*); // _ZN17cInventoryManager23CompleteSetsBonusesHostEPKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEPNS0_4listI13cHashedStringNS4_ISA_EEEE @0x923110
    auto DeserializeAllowedItems(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, BitStream&); // _ZN17cInventoryManager23DeserializeAllowedItemsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERN6RakNet9BitStreamE @0x926d3c
    auto GetEventStatus_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager23GetEventStatus_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x918360
    auto OnForceLoadOfflineCache(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN17cInventoryManager23OnForceLoadOfflineCacheEbPKcS1_jjPv @0x921ff0
    auto SetSignatureKeyOverride(char const*); // _ZN17cInventoryManager23SetSignatureKeyOverrideEPKc @0x928f94
    auto CompleteSetsBonusesLocal(); // _ZN17cInventoryManager24CompleteSetsBonusesLocalEv @0x922aa8
    auto StopTrackingAllowedItems(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN17cInventoryManager24StopTrackingAllowedItemsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x9242e0
    auto AddRestrictedBuildFromLua(char const*, char const*, bool); // _ZN17cInventoryManager25AddRestrictedBuildFromLuaEPKcS1_b @0x916278
    auto ClearSignatureKeyOverride(); // _ZN17cInventoryManager25ClearSignatureKeyOverrideEv @0x928f9c
    auto OnClientInventoryAppended(bool); // _ZN17cInventoryManager25OnClientInventoryAppendedEb @0x927a28
    auto SetCookBookValue_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager25SetCookBookValue_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91e348
    auto StartTrackingAllowedItems(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool); // _ZN17cInventoryManager25StartTrackingAllowedItemsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEb @0x923fd4
    auto ValidateAppendItemsOnline(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::vector<unsigned long, std::__ndk1::allocator<unsigned long> > const&); // _ZN17cInventoryManager25ValidateAppendItemsOnlineERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERKNS0_6vectorImNS4_ImEEEE @0x926824
    auto AddCurrencyItemToInventory(KleiInventory_cInventoryCurrencyItem const&); // _ZN17cInventoryManager26AddCurrencyItemToInventoryERKN13KleiInventory22cInventoryCurrencyItemE @0x9229f8
    auto ProcessCurrencyMapForLocal(json_t_TYPE*); // _ZN17cInventoryManager26ProcessCurrencyMapForLocalEP11json_t_TYPE @0x9234f0
    auto SetAchievementTempUnlocked(cHashedString, char const*); // _ZN17cInventoryManager26SetAchievementTempUnlockedE13cHashedStringPKc @0x923db0
    auto SetGenericKVValue_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager26SetGenericKVValue_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91e598
    auto SetSkillTreeValue_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager26SetSkillTreeValue_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91e6c0
    auto TrySendValueMulti_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager26TrySendValueMulti_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91dcd8
    auto InternalGetAllItemsWithAuth(); // _ZN17cInventoryManager27InternalGetAllItemsWithAuthEv @0x920848
    auto InternalGetStorage_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager27InternalGetStorage_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91b380
    auto SetScrapbook0Value_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager27SetScrapbook0Value_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91e7e8
    auto SetScrapbook1Value_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager27SetScrapbook1Value_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91e910
    auto SetScrapbook2Value_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager27SetScrapbook2Value_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91ea38
    auto SetScrapbook3Value_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager27SetScrapbook3Value_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91eb60
    auto SetScrapbook4Value_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager27SetScrapbook4Value_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91ec88
    auto SetScrapbook5Value_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager27SetScrapbook5Value_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91edb0
    auto SetScrapbook6Value_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager27SetScrapbook6Value_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91eed8
    auto SetScrapbook7Value_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager27SetScrapbook7Value_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91f000
    auto SetScrapbook8Value_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager27SetScrapbook8Value_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91f128
    auto SetScrapbook9Value_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager27SetScrapbook9Value_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91f250
    auto SetVirtualIAPCurrencyAmount(unsigned int); // _ZN17cInventoryManager27SetVirtualIAPCurrencyAmountEj @0x923670
    auto AddUnlockableItemToInventory(KleiInventory_cInventoryUnlockableItem const&); // _ZN17cInventoryManager28AddUnlockableItemToInventoryERKN13KleiInventory24cInventoryUnlockableItemE @0x9228bc
    auto CheckSkinPackDLCEntitlements(); // _ZN17cInventoryManager28CheckSkinPackDLCEntitlementsEv @0x9188ac
    auto OnInventoryLuaProxyDestroyed(); // _ZN17cInventoryManager28OnInventoryLuaProxyDestroyedEv @0x915ee4
    auto ProcessVerifiedItemsResponse(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const*, bool); // _ZN17cInventoryManager28ProcessVerifiedItemsResponseERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPS7_b @0x920ad4
    auto RequestAppendItemsValidation(std::__ndk1::list<KleiInventory_cInventoryItem, std::__ndk1::allocator<KleiInventory_cInventoryItem> > const&); // _ZN17cInventoryManager28RequestAppendItemsValidationERKNSt6__ndk14listIN13KleiInventory14cInventoryItemENS0_9allocatorIS3_EEEE @0x9277c8
    auto SetScrapbook10Value_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager28SetScrapbook10Value_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91f378
    auto SetScrapbook11Value_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager28SetScrapbook11Value_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91f4a0
    auto SetScrapbook12Value_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager28SetScrapbook12Value_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91f5c8
    auto SetScrapbook13Value_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager28SetScrapbook13Value_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91f6f0
    auto SetScrapbook14Value_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager28SetScrapbook14Value_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91f818
    auto SetScrapbook15Value_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager28SetScrapbook15Value_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91f940
    auto ValidateAppendItems_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager28ValidateAppendItems_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x92777c
    auto ValidateEventStatus_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager28ValidateEventStatus_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x9280f8
    auto AddItemStrippedFromValidation(char const*); // _ZN17cInventoryManager29AddItemStrippedFromValidationEPKc @0x916484
    auto GetKeyValueStoresFromCache_CB(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN17cInventoryManager29GetKeyValueStoresFromCache_CBEbPKcS1_jjPv @0x91967c
    auto NotifyClientInventoryAppended(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool); // _ZN17cInventoryManager29NotifyClientInventoryAppendedERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEb @0x926684
    auto SetStorageValueMulti_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager29SetStorageValueMulti_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91ddd8
    auto DeserializeUnverifiedInventory(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, BitStream&); // _ZN17cInventoryManager30DeserializeUnverifiedInventoryERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERN6RakNet9BitStreamE @0x925324
    auto LoadPricingInfoFromCache_Step1(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN17cInventoryManager30LoadPricingInfoFromCache_Step1EbPKcS1_jjPv @0x916f04
    auto ReportUnknownItemType_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager30ReportUnknownItemType_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x928fbc
    auto SetPlantRegistryValue_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager30SetPlantRegistryValue_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x91e470
    auto GetInventoryStateTokenFromCache(); // _ZN17cInventoryManager31GetInventoryStateTokenFromCacheEv @0x91c594
    auto CalculateInventoryCacheSignature(char const*); // _ZN17cInventoryManager32CalculateInventoryCacheSignatureEPKc @0x91fe98
    auto GrantSkinDLCEntitlement_Complete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN17cInventoryManager32GrantSkinDLCEntitlement_CompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x918c0c
    auto AddUnlockableItemToClientInventory(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, KleiInventory_cInventoryUnlockableItem const&); // _ZN17cInventoryManager34AddUnlockableItemToClientInventoryERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERKN13KleiInventory24cInventoryUnlockableItemE @0x92294c
    auto CalculatePendingKeyValuesSignature(char const*); // _ZN17cInventoryManager34CalculatePendingKeyValuesSignatureEPKc @0x9218a8
    auto InternalLoadPendingKeyValues_Step1(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN17cInventoryManager34InternalLoadPendingKeyValues_Step1EbPKcS1_jjPv @0x921790
    auto InternalLoadPendingKeyValues_Step2(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN17cInventoryManager34InternalLoadPendingKeyValues_Step2EbPKcS1_jjPv @0x921990
    auto InternalGetInventoryStateTokenFromCache_Step1(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN17cInventoryManager45InternalGetInventoryStateTokenFromCache_Step1EbPKcS1_jjPv @0x91f9a4
    auto InternalGetInventoryStateTokenFromCache_Step2(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN17cInventoryManager45InternalGetInventoryStateTokenFromCache_Step2EbPKcS1_jjPv @0x91fae8
    auto Update(float); // _ZN17cInventoryManager6UpdateEf @0x915c40
    auto AddEmoji(char const*, char const*, char const*); // _ZN17cInventoryManager8AddEmojiEPKcS1_S1_ @0x916b48
};

struct cSoundSystem {
    void* pEventSystem; // 2.3.1 ctor 0x8e194c/0x8e1950: this passed to FMOD_EventSystem_Create; dtor 0x8e0c04-0x8e0c14 reads @0x00
    NdkTreeHead map1; // 2.3.1 ctor 0x8e0b68: stp xzr,x8,[x0] (x8=this+0x10) -> begin=0, root=&count; count @0x10
    NdkTreeHead map2; // 2.3.1 ctor 0x8e0b5c: stp xzr,x9,[x0,#0x18] (x9=this+0x28); count @0x28
    NdkTreeHead map3; // 2.3.1 ctor 0x8e0b60/0x8e0b64: empty self-ref container @0x38/0x40; count @0x48 (0x8e0b4c str xzr,[x0,#0x48])
    char soundPath_0x50[64]; // 2.3.1 Init 0x8e1880-0x8e188c: strncpy(this+0x50, path, 0x40); ctor 0x8e0b50 clears first byte (was bField_0x50 + UNKNOWN_0x51[39]); Startup 0x708e48-0x708e54 allocates 0x90 -> sizeof 0x90
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto RemapEvent(char const*, char const*); // _ZN12cSoundSystem10RemapEventEPKcS1_ @0x8ec588
    auto SetLowPass(char const*, float); // _ZN12cSoundSystem10SetLowPassEPKcf @0x8e9c4c
    auto ClearAllDSP(); // _ZN12cSoundSystem11ClearAllDSPEv @0x8ea334
    auto SetHighPass(char const*, float); // _ZN12cSoundSystem11SetHighPassEPKcf @0x8ea00c
    auto SetListener(KleiMath::Vector3<float>, KleiMath::Vector3<float>, KleiMath::Vector3<float>); // _ZN12cSoundSystem11SetListenerEN8KleiMath7Vector3IfEES2_S2_ @0x8eb70c
    auto StopAllSounds(); // _ZN12cSoundSystem13StopAllSoundsEv @0x8eb880
    auto TurnOffReverb(); // _ZN12cSoundSystem13TurnOffReverbEv @0x8eb978
    auto ClearSingleDSP(cHashedString&); // _ZN12cSoundSystem14ClearSingleDSPER13cHashedString @0x8ea410
    auto ClearRemapEvent(char const*); // _ZN12cSoundSystem15ClearRemapEventEPKc @0x8ec750
    auto SetReverbPreset(char const*); // _ZN12cSoundSystem15SetReverbPresetEPKc @0x8eba28
    auto ResolveEventName(char const*); // _ZN12cSoundSystem16ResolveEventNameEPKc @0x8ec42c
    auto GetCategoryVolume(char const*, float&); // _ZN12cSoundSystem17GetCategoryVolumeEPKcRf @0x8ec0b4
    auto SetCategoryVolume(char const*, float); // _ZN12cSoundSystem17SetCategoryVolumeEPKcf @0x8ebadc
    auto ClearAllRemapEvents(); // _ZN12cSoundSystem19ClearAllRemapEventsEv @0x8ec86c
    auto UpdateCategoryMapping(); // _ZN12cSoundSystem21UpdateCategoryMappingEv @0x8eb13c
    auto GetApplicationCategoryVolume(char const*, float&); // _ZN12cSoundSystem28GetApplicationCategoryVolumeEPKcRf @0x8ec33c
    auto SetApplicationCategoryVolume(char const*, float); // _ZN12cSoundSystem28SetApplicationCategoryVolumeEPKcf @0x8ebcd0
    auto GetRequestedCategoryVolumeByName(char const*, int, float&); // _ZN12cSoundSystem32GetRequestedCategoryVolumeByNameEPKciRf @0x8ec23c
    auto Init(char const*, void*); // _ZN12cSoundSystem4InitEPKcPv @0x8ea828
    auto Update(); // _ZN12cSoundSystem6UpdateEv @0x8eb820
    auto LoadFEV(char const*); // _ZN12cSoundSystem7LoadFEVEPKc @0x8eb1e0
    auto ClearDSP(char const*); // _ZN12cSoundSystem8ClearDSPEPKc @0x8ea520
    auto StartFMOD(char const*, void*); // _ZN12cSoundSystem9StartFMODEPKcPv @0x8ea8cc
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cMasterServer {
    void* pList_next; // 2.3.1 ctor 0x9624f0: stp x19,x19,[x19] (next=prev=self)
    void* pList_prev; // 2.3.1 ctor 0x9624f0: stp x19,x19,[x19] high half
    uint8_t UNKNOWN_0x10[8]; // 2.3.1 ctor 0x9624f4: str xzr,[x19,#0x10]
    Timer timer_0x18; // 2.3.1 ctor 0x9624ec/0x9624f8: Timer::Timer @0x18, 16B (was 8B, absorbed UNKNOWN_0x20; renamed timer_0x08 -> timer_0x18)
    uint8_t deque[48]; // 2.3.1 ctor 0x962504: str q0,[x20,#0x28]! + 0x96250c stp q0,q0,[x20,#0x10] (0x28-0x57 cleared)
    Timer timer_0x58; // 2.3.1 ctor 0x962508/0x962510: Timer::Timer @0x58, 16B (was 8B, absorbed UNKNOWN_0x60; renamed timer_0x38 -> timer_0x58)
    cMasterServerRequest* pRequest; // 2.3.1 ctor 0x96254c-0x962560: new(0x68), stored @0x68
    cMasterServerBroadcast* pBroadcast; // 2.3.1 ctor 0x962578: str x23,[x19,#0x70] (new(0x80))
    Mutex mutex; // 2.3.1 ctor 0x962524/0x962528: Mutex::Mutex @0x78
    uint64_t qwField_0xa8; // 2.3.1 ctor 0x962538: stp xzr,xzr,[x22,#0xa8]!
    uint64_t qwField_0xb0; // 2.3.1 ctor 0x962538: stp xzr,xzr,[x22,#0xa8]! high half
    uint64_t qwField_0xb8; // 2.3.1 ctor 0x96253c: str xzr,[x22,#0x10]
    uint8_t bEnabled; // 2.3.1 ctor 0x962540: strb w8(=1),[x22,#0x18] (@0xc0)
    uint8_t UNKNOWN_0xc1[9]; // 2.3.1 ctor 0x962544: stur x9,[x22,#0x1c] covers only 0xc4-0xc9; the same store's high two bytes belong to bFlag_0xca/0xcb; 0xc1-0xc3 no independent store; 2.3.1: unverified
    uint8_t bFlag_0xca; // 2.3.1 ctor 0x962544: x9=0x0101000000000000 -> 0xca=1
    uint8_t bFlag_0xcb; // 2.3.1 ctor 0x962544: 0xcb=1
    uint8_t UNKNOWN_0xcc[4]; // 2.3.1: no store; 2.3.1: unverified
    cCachedPingResults* pPing; // 2.3.1 ctor 0x962590: str x23,[x19,#0xd0] (new(0x48))
    cNetworkManager* pNetworkManager; // 2.3.1 ctor 0x962548: str x23,[x22,#0x30] (x22=this+0xa8 -> 0xd8)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto AddListing(tServerListing const&); // _ZN13cMasterServer10AddListingERK14tServerListing @0x963718
    auto StopSearch(); // _ZN13cMasterServer10StopSearchEv @0x9628e4
    auto FindListing(RakNetGUID const&, tServerListing&); // _ZN13cMasterServer11FindListingERKN6RakNet10RakNetGUIDER14tServerListing @0x963cc4
    auto GetListings(std::__ndk1::vector<tServerListing, std::__ndk1::allocator<tServerListing> >&); // _ZN13cMasterServer11GetListingsERNSt6__ndk16vectorI14tServerListingNS0_9allocatorIS2_EEEE @0x96383c
    auto StartSearch(); // _ZN13cMasterServer11StartSearchEv @0x9626d8
    auto ClearListings(); // _ZN13cMasterServer13ClearListingsEv @0x962744
    auto RemoveListing(); // _ZN13cMasterServer13RemoveListingEv @0x963b80
    auto SortPingQueue(); // _ZN13cMasterServer13SortPingQueueEv @0x964998
    auto UpdateListing(tServerListing const&, bool); // _ZN13cMasterServer13UpdateListingERK14tServerListingb @0x963e00
    auto UpdatePingQueue(); // _ZN13cMasterServer15UpdatePingQueueEv @0x9646c8
    auto UpdateServerPing(unsigned long, int); // _ZN13cMasterServer16UpdateServerPingEmi @0x963c38
    auto UpdateServerPing(RakNetGUID const&, int); // _ZN13cMasterServer16UpdateServerPingERKN6RakNet10RakNetGUIDEi @0x963b88
    auto UpdateServerRequests(); // _ZN13cMasterServer20UpdateServerRequestsEv @0x964990
    auto DownloadServerDetails(char const*); // _ZN13cMasterServer21DownloadServerDetailsEPKc @0x962a3c
    auto GenerateRandomPassword(); // _ZN13cMasterServer22GenerateRandomPasswordEv @0x962b88
    auto OnReceiveServerListing(tServerListing const&); // _ZN13cMasterServer22OnReceiveServerListingERK14tServerListing @0x962f18
    auto StopBroadcastingServer(); // _ZN13cMasterServer22StopBroadcastingServerEv @0x962b80
    auto StartBroadcastingServer(); // _ZN13cMasterServer23StartBroadcastingServerEv @0x962b58
    auto UpdateListingMinimalDetails(tServerListing const&); // _ZN13cMasterServer27UpdateListingMinimalDetailsERK14tServerListing @0x9642c0
    auto SetInternetBroadcastingEnabled(bool); // _ZN13cMasterServer30SetInternetBroadcastingEnabledEb @0x963de8
    auto GetServerListingFromActualIndex(unsigned int, tServerListing&); // _ZN13cMasterServer31GetServerListingFromActualIndexEjR14tServerListing @0x963af8
    auto Ping(tServerListing const&); // _ZN13cMasterServer4PingERK14tServerListing @0x964a68
    auto Update(float); // _ZN13cMasterServer6UpdateEf @0x9646a0
};

struct WaveComponent : public cEntityComponent {
    uint8_t UNKNOWN_0x20[128]; // ctor 0x0081d4ec-0x0081d4fc stp q0,q0 @0x20/0x40/0x60/0x80 (4x32B zero; baseline nField_0x10..nField_0x5C wave params region)
    uint32_t nTime; // ctor 0x0081d4d8 str wzr,[x19,#0xa0] (baseline nTime last of param block; LOW attribution)
    uint8_t UNKNOWN_0xa4[16]; // ctor 0x0081d4c8 stur q0,[x19,#0xa4] (16B from rodata 0xf1702b0-splat; likely flWidth/flHeight/nNumWaves block)
    uint8_t UNKNOWN_0xb4[12]; // not written by ctor
    uint32_t dwHandle_0xc0; // ctor 0x0081d4c0 stp x8(-1),x8,[x19,#0xc0] -> 0xc0=0xffffffff
    uint8_t UNKNOWN_0xc4[4]; // upper half of -1 qword store
    uint32_t nVertexBufferHandle; // dtor 0x0081d528 ldr w1,[x0,#0xc8]; cmn w1,#1; released via FrameDelayedResourceManager<VertexBuffer> [pGameRenderer+0x1b8]
    uint8_t UNKNOWN_0xcc[4]; // upper half of -1 qword store
    bool bEnabled; // ctor 0x0081d4d0 strb wzr,[x19,#0xd0]
    uint8_t UNKNOWN_0xd1[3]; // padding
    uint8_t UNKNOWN_0xd4[20]; // ctor 0x0081d4dc-0x0081d4e4 stur xzr @0xd4/0xdc/0xe4 (0xd4-0xe7)
    GameRenderer* pGameRenderer; // dtor 0x0081d53c ldr x8,[x19,#0xe8]; ldr x0,[x8,#0x1b8] (GameRenderer: FrameDelayedResourceManager accessor); retypeJ-D
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~WaveComponent(); // dtor D2 0x81d510 / D0 next slot
    virtual __ret Update(float); // _ZN13WaveComponent6UpdateEf @0x81d8a4
    virtual __ret GetComponentID() const; // _ZNK13WaveComponent14GetComponentIDEv @0x81e350
    virtual __ret GetComponentName() const; // _ZNK13WaveComponent16GetComponentNameEv @0x81e35c
    virtual __ret OnSetEntity(); // _ZN13WaveComponent11OnSetEntityEv @0x81e338
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Initialize(KleiMath::Vector2<float>); // _ZN13WaveComponent10InitializeEN8KleiMath7Vector2IfEE @0x81d5d0
    auto ComponentID(); // _ZN13WaveComponent11ComponentIDEv @0x81d48c
    auto RegisterLua(lua_State*); // _ZN13WaveComponent11RegisterLuaEP9lua_State @0x81e280
    auto SetWaveEffect(char const*); // _ZN13WaveComponent13SetWaveEffectEPKc @0x81ddac
    auto SetWaveTexture(char const*); // _ZN13WaveComponent14SetWaveTextureEPKc @0x81dcac
};

struct FollowerComponent : public cEntityComponent {
    uint32_t nSymbolHash; // ctor `str wzr,[x19,#0x20]`; Update virtual 0x007b31a0 `add x1,x19,#0x20` passes &hash to AnimNode lookup
    float flOffsetX; // ctor 12B copy of KleiMath::Vector3<float>::Zero @0x24-0x2f (`ldr x8,[x9];ldr w9,[x9,#8];str x8,[x19,#0x24];str w9,[x19,#0x2c]`); Update `add x2,x19,#0x24`
    float flOffsetY; // same Vector3 Zero copy (ctor)
    float flOffsetZ; // same Vector3 Zero copy (ctor)
    float flOffsetNetX; // ctor second Vector3 Zero copy `str x8,[x19,#0x30];str w9,[x19,#0x38]`
    float flOffsetNetY; // ctor second Vector3 Zero copy
    float flOffsetNetZ; // ctor second Vector3 Zero copy
    uint8_t bFlags; // ctor `strh wzr,[x19,#0x3c]`; Update 0x007b31a0 `ldrb w4,[x19,#0x3c]`
    uint8_t bFlag_0x3d; // Update 0x007b31a0 `ldrb w5,[x19,#0x3d]` (arg to symbol-follower calc 0x00e994c0)
    uint8_t pad_0x3e[2]; // merge gap-fill
    uint32_t nLeaderGuid; // ctor `str wzr,[x19,#0x40]`
    uint8_t UNKNOWN_0x44[4]; // not written by ctor; no member fn evidence
    cEntity* pLeader; // dtor 0x007b2a80 `ldr x0,[x0,#0x48]` -> cEntity (checks ->bFlag_0x1b4, RemoveFollower, +0x188 anim slot); Update `ldr x8,[x19,#0x48]`; retypeJ-A: hpp_dynsig: FollowerComponent::SetLeaderCached(cEntity*) + hint dtor 0x007b2a80 ldr x0,[x0,#0x48] derefs cEnti
    uint8_t bField_0x50; // Update 0x007b31a0 `ldrb/strb w1,[x19,#0x50]` (state flag, also written 1 @0x007b32c4); ctor zeroed via `stur wzr,[x19,#0x4f]` (covers 0x4f-0x52)
    uint8_t UNKNOWN_0x51[7]; // ctor zeroes only; no member fn evidence
    void* pNode; // Update 0x007b31a0 `ldr x8,[x19,#0x58]` gate + `ldr x21,[x19,#0x58]` used with 4x4 matrix math (scene/graph node); ctor `stp xzr,xzr,[x19,#0x58]`
    void* pCallback; // Update `ldr x0,[x19,#0x60]` + bl 0x00e99da0/0x00e99e40; ctor zero
    uint16_t wFlags; // ctor `strh wzr,[x19,#0x68]`
    uint8_t UNKNOWN_0x6a[6]; // tail pad to pool stride 0x70
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~FollowerComponent(); // dtor D2 0x7b2a80 / D0 next slot
    virtual __ret PostUpdate(); // _ZN17FollowerComponent10PostUpdateEv @0x7b31a0
    virtual __ret GetComponentID() const; // _ZNK17FollowerComponent14GetComponentIDEv @0x7b3c68
    virtual __ret GetComponentName() const; // _ZNK17FollowerComponent16GetComponentNameEv @0x7b3c74
    virtual __ret OnSetEntity(); // _ZN17FollowerComponent11OnSetEntityEv @0x7b2b88
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN17FollowerComponent11ComponentIDEv @0x7b2a08
    auto Deserialize(BitStream&); // _ZN17FollowerComponent11DeserializeERN6RakNet9BitStreamE @0x7b3548
    auto RegisterLua(lua_State*); // _ZN17FollowerComponent11RegisterLuaEP9lua_State @0x7b3f98
    auto SetPristine(); // _ZN17FollowerComponent11SetPristineEv @0x7b3a9c
    auto FollowSymbol(unsigned int, cHashedString const&, KleiMath::Vector3<float> const&, bool, bool, unsigned short); // _ZN17FollowerComponent12FollowSymbolEjRK13cHashedStringRKN8KleiMath7Vector3IfEEbbt @0x7b2ca4
    auto SetFromProxy(FollowerComponent*); // _ZN17FollowerComponent12SetFromProxyEPS_ @0x7b3aa4
    auto SetVFXEffect(VFXEffect*); // _ZN17FollowerComponent12SetVFXEffectEP9VFXEffect @0x7b2c9c
    auto UpdateLeader(); // _ZN17FollowerComponent12UpdateLeaderEv @0x7b2fc4
    auto SetLeaderGUID(unsigned int); // _ZN17FollowerComponent13SetLeaderGUIDEj @0x7b2ea8
    auto OnPostSerialize(); // _ZN17FollowerComponent15OnPostSerializeEv @0x7b3a84
    auto SetLeaderCached(cEntity*); // _ZN17FollowerComponent15SetLeaderCachedEP7cEntity @0x7b2fa8
    auto SetLeaderHidden(bool); // _ZN17FollowerComponent15SetLeaderHiddenEb @0x7b2f58
    auto SetFlags(unsigned char); // _ZN17FollowerComponent8SetFlagsEh @0x7b2e84
    auto Serialize(BitStream&, bool); // _ZN17FollowerComponent9SerializeERN6RakNet9BitStreamEb @0x7b3344
    auto SetOffset(KleiMath::Vector3<float> const&); // _ZN17FollowerComponent9SetOffsetERKN8KleiMath7Vector3IfEE @0x7b2ed4
};

struct cLabelComponent : public cEntityComponent {
    TextNode* pTextNode; // ctor `str xzr` qword @0x20; OnSetEntity 0x007be0b8 `operator_new(0x1c0)` TextNode stored `*(TextNode**)&this->nField_0x10` (=+0x20 in 0x20-base struct); SetFont 0x007be210/SetColour 0x007be0a0/SetFontSize 0x007be1b8/SetUIOffset 0x007be1dc all deref this+0x20 (TextNode: colour@+0xdc, fontSize@+0xbc, uiOffset@+0x148); retypeJ-D
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cLabelComponent(); // dtor D2 0x7be010 / D0 next slot
    virtual __ret GetComponentID() const; // _ZNK15cLabelComponent14GetComponentIDEv @0x7be264
    virtual __ret GetComponentName() const; // _ZNK15cLabelComponent16GetComponentNameEv @0x7be270
    virtual __ret OnNewEntityParent(cEntity*); // _ZN15cLabelComponent17OnNewEntityParentEP7cEntity @0x7be18c
    virtual __ret OnSetEntity(); // _ZN15cLabelComponent11OnSetEntityEv @0x7be0b8
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN15cLabelComponent11ComponentIDEv @0x7bdfd0
    auto RegisterLua(lua_State*); // _ZN15cLabelComponent11RegisterLuaEP9lua_State @0x7be684
    auto SetFontSize(float); // _ZN15cLabelComponent11SetFontSizeEf @0x7be1b8
    auto SetUIOffset(KleiMath::Vector3<float> const&); // _ZN15cLabelComponent11SetUIOffsetERKN8KleiMath7Vector3IfEE @0x7be1dc
    auto SetWorldOffset(KleiMath::Vector3<float> const&); // _ZN15cLabelComponent14SetWorldOffsetERKN8KleiMath7Vector3IfEE @0x7be1f4
    auto Enable(bool); // _ZN15cLabelComponent6EnableEb @0x7be1cc
    auto SetFont(cHashedString); // _ZN15cLabelComponent7SetFontE13cHashedString @0x7be210
    auto SetLabel(char const*); // _ZN15cLabelComponent8SetLabelEPKc @0x7be1b0
    auto SetColour(Colour const&); // _ZN15cLabelComponent9SetColourERK6Colour @0x7be0a0
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct MiniMapComponent : public cEntityComponent, public cEventListener<SystemEvent> { // secondary base cEventListener<SystemEvent> @+0x20 (thunks in its vtable group)
    // (secondary base subobject at +0x20 per RTTI typeinfo)
    NdkVector vec_0x40; // 0x40-0x57 ctor 0x7caadc stp q0,q0,[x19,#0x40] (0x40-0x5f zero); dtor 0x7cabdc ldr x0,[x19,#0x40] + 0x7cabe4 str x0,[x19,#0x48] + bl 0xf8a790 (begin@0x40/end@0x48/cap@0x50)
    uint8_t UNKNOWN_0x58[8]; // 0x58-0x5f high half of 0x7caadc stp q0,q0,[x19,#0x40] (zero); 0x7cabbc adjacent
    void* pMiniMapRenderer; // 0x60 ctor 0x7caae0 stp q0,q0,[x19,#0x60] (zero); dtor 0x7cab90 ldr x21,[x19,#0x60] + bl 0xf92a10 + 0x7cabb0 str xzr,[x19,#0x60]
    NdkVector vecLayerHandles; // 0x68-0x7f dtor 0x7cab60 ldp x22,x8,[x19,#0x68] (uint32 elems: 0x7cab70 ldr w1,[x22] + add x22,x22,#0x4); 0x7cabcc ldr x0,[x19,#0x68] + 0x7cabd4 str x0,[x19,#0x70] (begin@0x68/end@0x70/cap@0x78)
    NdkTreeHead tree_0x80; // 0x80-0x97 ctor 0x7cab00 str xzr,[x9,#0x88]! + 0x7cab04 str x9,[x19,#0x80] ([0x80]=this+0x88); 0x7caad0 str xzr,[x19,#0x90]; dtor 0x7cabc0 add x0,x19,#0x80 + 0x7cabc4 ldr x1,[x19,#0x88] + bl 0xf91d60
    uint8_t wFlags; // 0x98 ctor 0x7caaf8 strh w8(0x0001),[x19,#0x98] (halfword write covers 0x98-0x99 low byte); 2.3.1: split from uint16 to bytes to expose the separate 0x99 access
    uint8_t bEventPending; // 0x99 HandleEvent 0x7cb4dc strb w8,[x0,#0x99] (set on event 1); 0x7cb4d8 b.ne skips other events; construction-time halfword write clears it
    uint8_t UNKNOWN_0x9a[6]; // 0x9a-0x9f bounded by 0x7caaf8 strh tail byte and 0x7cab08 str xzr,[x19,#0xa0]
    NdkVector vec_0xa0; // 0xa0-0xb7 ctor 0x7cab08 str xzr,[x19,#0xa0] + 0x7caaf4 stp xzr,xzr,[x19,#0xa8]; dtor 0x7cabac ldr x0,[x19,#0xa0] + 0x7cabb8 str x0,[x19,#0xa8] + bl 0xf8a790 (begin@0xa0/end@0xa8/cap@0xb0)
    uint32_t nField_0xb8; // 0xb8 ctor 0x7cab0c str w8(0xff),[x19,#0xb8]; WallUpdate 0x7cb3fc ldrb w10,[x19,#0xb8] / 0x7cb410 strb w10,[x19,#0xb8] access low byte
    uint8_t UNKNOWN_0xbc[4]; // 0xbc no own access; bounded by 0xb8 (4B) and class size 0xc0
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~MiniMapComponent(); // 2.3.1: D2 0x7cab1c / D0 0x7cad08 (vtable 0xfc3908, slot @1/2)
    virtual __ret WallUpdate(float); // _ZN16MiniMapComponent10WallUpdateEf @0x7d9e94
    virtual __ret GetComponentID() const; // _ZNK16MiniMapComponent14GetComponentIDEv @0x7daa5c
    virtual __ret OnInitializationComplete(); // _ZN16MiniMapComponent24OnInitializationCompleteEv @0x7d9b2c
    virtual __ret GetComponentName() const; // _ZNK16MiniMapComponent16GetComponentNameEv @0x7daa68
    virtual __ret OnSetEntity(); // _ZN16MiniMapComponent11OnSetEntityEv @0x7d9e78
    virtual __ret HandleEvent(SystemEvent const&); // _ZN16MiniMapComponent11HandleEventERK11SystemEvent @0x7cb4d0 (2.3.1, slot @21)
    // secondary vtable group v0g1 @0xec9638 (offset-to-top -32, 3 slots - thunks; inherited)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetEffects(char const*); // _ZN16MiniMapComponent10SetEffectsEPKc @0x7d9a68
    auto ComponentID(); // _ZN16MiniMapComponent11ComponentIDEv @0x7d95bc
    auto RegisterLua(lua_State*); // _ZN16MiniMapComponent11RegisterLuaEP9lua_State @0x7db1f0
    auto ResetOffset(); // _ZN16MiniMapComponent11ResetOffsetEv @0x7da058
    auto RebuildLayer(int, int, unsigned short, GameRenderer*); // _ZN16MiniMapComponent12RebuildLayerEiitP12GameRenderer @0x7da1e4
    auto RebuildLayers(unsigned short, unsigned short, KleiMath::Vector2<int> const&); // _ZN16MiniMapComponent13RebuildLayersEttRKN8KleiMath7Vector2IiEE @0x7da3ec
    auto AddRenderLayer(unsigned int); // _ZN16MiniMapComponent14AddRenderLayerEj @0x7da060
    // [dropped: signature failed clang] auto CacheForRender(KleiMath::Matrix4<float> const&, Camera const&); // _ZN16MiniMapComponent14CacheForRenderERKN8KleiMath7Matrix4IfEERK6Camera @0x7da66c
    auto EnableFogOfWar(bool); // _ZN16MiniMapComponent14EnableFogOfWarEb @0x7da5d4
    auto DrawCacheRender(TDataCacheMiniMapComponent*); // _ZN16MiniMapComponent15DrawCacheRenderEP26TDataCacheMiniMapComponent @0x7da5e8
    auto ToggleVisibility(); // _ZN16MiniMapComponent16ToggleVisibilityEv @0x7d9e5c
    auto DrawForgottenFogOfWar(bool); // _ZN16MiniMapComponent21DrawForgottenFogOfWarEb @0x7da5dc
    auto GetMapLayerRenderDataForTile(unsigned short); // _ZN16MiniMapComponent28GetMapLayerRenderDataForTileEt @0x7da384
    auto Zoom(float); // _ZN16MiniMapComponent4ZoomEf @0x7da038
    auto Offset(KleiMath::Vector2<float> const&); // _ZN16MiniMapComponent6OffsetERKN8KleiMath7Vector2IfEE @0x7da040
    auto Rebuild(); // _ZN16MiniMapComponent7RebuildEv @0x7da048
    auto AddAtlas(char const*); // _ZN16MiniMapComponent8AddAtlasEPKc @0x7d9878
    auto ShowArea(KleiMath::Vector2<float> const&, float); // _ZN16MiniMapComponent8ShowAreaERKN8KleiMath7Vector2IfEEf @0x7d9e70
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct DebugRenderComponent : public cEntityComponent, public SceneGraphNode { // secondary base SceneGraphNode @+0x20 (thunks in its vtable group) // own field flY@0xd4 inside base SceneGraphNode region (tail-pad reuse; compiler relocates)
    // (secondary base subobject at +0x20 per RTTI typeinfo)
    float flY; // ctor 0x007ae4c4 str wzr,[x19,#0xd4]; SetY(float) 0x007ae70c; String 0x007ae714 ldr s11,[x0,#0xd4] — SGN tail-pad reuse (first member after dsize 0xd4)
    uint8_t bFlag_0xd8; // ctor 0x007ae4c8 strb wzr,[x19,#0xd8]
    uint8_t UNKNOWN_0xd9[7]; // pad to vector alignment 0xe0
    NdkVector vecStrings; // String 0x007ae714 push: begin/end pair ldp x8,x9,[x19,#0xe8]; vector header @0xe0, elem size 0x30 (string+pos)
    NdkVector vecLines; // Line 0x007ae890: begin/end @0xf8/0x100, cap @0x108, elem size 0x1c (sDebugLineInfo)
    NdkVector vecCircles; // ctor 0x007ae4cc/0x007ae4d8 24B zero blocks 0xe0-0x157; Circle 0x007aea58 (order per baseline)
    NdkVector vecBoxes; // ctor zero block; Box 0x007aeccc (order per baseline)
    NdkVector vecTriangles; // ctor 0x007ae4e8 str q0,[x19,#0x140]; 0x007ae4ec str xzr,[x19,#0x150]; Triangle 0x007aee98; phaseO pool stride 0x158 (Pool<DebugRenderComponent> grow 0x0077acf0: mov w8,#0x158)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~DebugRenderComponent(); // dtor D2 0x7ae510 / D0 next slot
    virtual __ret UpdateDebug(float); // _ZN20DebugRenderComponent11UpdateDebugEf @0x7ae640
    virtual __ret GetComponentID() const; // _ZNK20DebugRenderComponent14GetComponentIDEv @0x7af39c
    virtual __ret GetComponentName() const; // _ZNK20DebugRenderComponent16GetComponentNameEv @0x7af3a8
    virtual __ret DebugRender(DebugRenderer*, DebugRenderer*) const; // _ZNK20DebugRenderComponent11DebugRenderEP13DebugRendererS1_ @0x7aef80
    // secondary vtable group v0g1 @0xec7a48 (offset-to-top -32, 16 slots — thunks; inherited)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN20DebugRenderComponent11ComponentIDEv @0x7ae490
    auto RegisterLua(lua_State*); // _ZN20DebugRenderComponent11RegisterLuaEP9lua_State @0x7b054c
    auto Box(float, float, float, float, Colour); // _ZN20DebugRenderComponent3BoxEffff6Colour @0x7aeccc
    auto Line(float, float, float, float, Colour); // _ZN20DebugRenderComponent4LineEffff6Colour @0x7ae890
    auto SetY(float); // _ZN20DebugRenderComponent4SetYEf @0x7ae70c
    auto Flush(); // _ZN20DebugRenderComponent5FlushEv @0x7ae690
    auto Circle(float, float, float, Colour); // _ZN20DebugRenderComponent6CircleEfff6Colour @0x7aea58
    auto String(float, float, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, float); // _ZN20DebugRenderComponent6StringEffNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEf @0x7ae714
    auto Triangle(float, float, float, float, float, float, Colour); // _ZN20DebugRenderComponent8TriangleEffffff6Colour @0x7aee98
};

// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct StaticShadowComponent { // MISSING_ON_ANDROID: never instantiated in this build; flat C form kept
    uint8_t base_0x00[0x20]; // cEntityComponent flat 0x20 (abstract base cannot be embedded by value); no standalone ctor - low confidence; phaseO: StaticShadowComponentLuaProxy::SetSize 0x00801fdc dispatches ShadowEntityComponent::SetSize — chain StaticShadow : ShadowEntityComponent : cSerializableEntityComponent : cEntityComponent, but NO _ZTI/_ZTV/pool on Android (never instantiated; flat form kept)
    float flSizeX; // phaseO: ShadowEntityComponent::SetSize 0x00801920 str s0,[x0,#0x20] via LuaProxy::SetSize dispatch (mirror of ShadowEntityComponent layout, low confidence)
    float flSizeY; // SetSize str s1,[x0,#0x24]
    uint8_t UNKNOWN_0x28[8]; // ShadowEntityComponent flags region (Serialize 0x00801980 [0x28]/[0x29]/[0x2a]) + pad to 0x30
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN21StaticShadowComponent11ComponentIDEv @0x8018dc
    auto RegisterLua(lua_State*); // _ZN21StaticShadowComponent11RegisterLuaEP9lua_State @0x802034
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct ShadowManagerComponent : public cEntityComponent {
    ShadowRenderer* pShadowRenderer; // OnSetEntity 0x00801480: str x20(operator_new(0xd0)+ShadowRenderer ctor 0x00801734),[x19,#0x20]; dtor 0x00800ebc vtable_ShadowRenderer(0x00ecaab0)+0x30 deleting dtor; retypeJ-A
    Renderer* pRenderer; // OnSetEntity 0x0080145c: str x22(=cGame+0x188 GameRenderer singleton),[x0,#0x28]; GenerateVB 0x0080124c Renderer::CreateVB(this) derefs +0x1b0/+0x1b8; dtor 0x00800e88/0x00800ea8 FDRM<VertexBuffer>::Release via +0x1b8 (borrowed); retypeJ-A
    uint32_t dwVBHandleA; // ctor -1
    uint32_t dwVBHandleB; // dtor Releases both
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~ShadowManagerComponent(); // dtor D2 0x800e5c / D0 next slot
    virtual __ret GetComponentID() const; // _ZNK22ShadowManagerComponent14GetComponentIDEv @0x801e5c
    virtual __ret GetComponentName() const; // _ZNK22ShadowManagerComponent16GetComponentNameEv @0x801e68
    virtual __ret OnSetEntity(); // _ZN22ShadowManagerComponent11OnSetEntityEv @0x801438
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto GenerateVB(std::__ndk1::vector<cEntityComponent*, std::__ndk1::allocator<cEntityComponent*> > const*); // _ZN22ShadowManagerComponent10GenerateVBEPKNSt6__ndk16vectorIP16cEntityComponentNS0_9allocatorIS3_EEEE @0x800fcc
    auto SetTexture(char const*); // _ZN22ShadowManagerComponent10SetTextureEPKc @0x8014bc
    auto ComponentID(); // _ZN22ShadowManagerComponent11ComponentIDEv @0x800e50
    auto RegisterLua(lua_State*); // _ZN22ShadowManagerComponent11RegisterLuaEP9lua_State @0x801f24
    auto GenerateStaticVB(); // _ZN22ShadowManagerComponent16GenerateStaticVBEv @0x800f1c
    auto ReleaseDynamicVB(); // _ZN22ShadowManagerComponent16ReleaseDynamicVBEv @0x801888
    auto GenerateDynamicVB(); // _ZN22ShadowManagerComponent17GenerateDynamicVBEv @0x801298
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct GraphicsOptionsComponent : public cEntityComponent {
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~GraphicsOptionsComponent(); // dtor D2 0x7b5780 / D0 next slot
    virtual __ret GetComponentID() const; // _ZNK24GraphicsOptionsComponent14GetComponentIDEv @0x7b6200
    virtual __ret GetComponentName() const; // _ZNK24GraphicsOptionsComponent16GetComponentNameEv @0x7b620c
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN24GraphicsOptionsComponent11ComponentIDEv @0x7b5744
    auto RegisterLua(lua_State*); // _ZN24GraphicsOptionsComponent11RegisterLuaEP9lua_State @0x7b6148
};

struct PostProcessorComponent : public cEntityComponent {
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~PostProcessorComponent(); // dtor D2 0x7f9300 / D0 next slot
    virtual __ret GetComponentID() const; // _ZNK22PostProcessorComponent14GetComponentIDEv @0x7f96f0
    virtual __ret GetComponentName() const; // _ZNK22PostProcessorComponent16GetComponentNameEv @0x7f96fc
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    // [dropped: signature failed clang] auto AddSampler(unsigned int, SamplerEffectBase_Type, lua_State*); // _ZN22PostProcessorComponent10AddSamplerEjN17SamplerEffectBase4TypeEP9lua_State @0x7f9678
    auto ComponentID(); // _ZN22PostProcessorComponent11ComponentIDEv @0x7f92c4
    auto RegisterLua(lua_State*); // _ZN22PostProcessorComponent11RegisterLuaEP9lua_State @0x7f9fe0
    // [dropped: signature failed clang] auto AddSamplerEffect(char const*, SamplerSizes_Type, float, float, SamplerColourMode_Type, SamplerEffectBase_Type, lua_State*); // _ZN22PostProcessorComponent16AddSamplerEffectEPKcN12SamplerSizes4TypeEffN17SamplerColourMode4TypeEN17SamplerEffectBase4TypeEP9lua_State @0x7f9614
    auto AddTextureSampler(char const*); // _ZN22PostProcessorComponent17AddTextureSamplerEPKc @0x7f93d8
    auto SetTextureSampler(unsigned int, char const*); // _ZN22PostProcessorComponent17SetTextureSamplerEjPKc @0x7f94a0
    auto AddUniformVariable(char const*, unsigned int); // _ZN22PostProcessorComponent18AddUniformVariableEPKcj @0x7f9588
    auto SetUniformVariable(unsigned int, lua_State*); // _ZN22PostProcessorComponent18SetUniformVariableEjP9lua_State @0x7f9600
    auto AddPostProcessEffect(char const*); // _ZN22PostProcessorComponent20AddPostProcessEffectEPKc @0x7f9650
    // [dropped: signature failed clang] auto SetBloomSamplerParams(SamplerSizes_Type, float, float, SamplerColourMode_Type); // _ZN22PostProcessorComponent21SetBloomSamplerParamsEN12SamplerSizes4TypeEffN17SamplerColourMode4TypeE @0x7f96dc
    auto SortPostProcessEffect(unsigned int, unsigned int, bool); // _ZN22PostProcessorComponent21SortPostProcessEffectEjjb @0x7f96b4
    // [dropped: signature failed clang] auto SetSamplerEffectFilter(unsigned int, FilterMode_Type, FilterMode_Type, MipFilterMode_Type); // _ZN22PostProcessorComponent22SetSamplerEffectFilterEjN10FilterMode4TypeES1_N13MipFilterMode4TypeE @0x7f963c
    auto EnablePostProcessEffect(unsigned int, bool); // _ZN22PostProcessorComponent23EnablePostProcessEffectEjb @0x7f968c
    // [dropped: signature failed clang] auto SetTextureSamplerFilter(unsigned int, FilterMode_Type, FilterMode_Type, MipFilterMode_Type); // _ZN22PostProcessorComponent23SetTextureSamplerFilterEjN10FilterMode4TypeES1_N13MipFilterMode4TypeE @0x7f9574
    auto SetBasePostProcessEffect(unsigned int); // _ZN22PostProcessorComponent24SetBasePostProcessEffectEj @0x7f96a0
    auto SetPostProcessingEnabled(bool); // _ZN22PostProcessorComponent24SetPostProcessingEnabledEb @0x7f93c0
    auto SetEffectUniformVariables(unsigned int, lua_State*); // _ZN22PostProcessorComponent25SetEffectUniformVariablesEjP9lua_State @0x7f9664
    auto SetColourCubeSamplerEffect(unsigned int); // _ZN22PostProcessorComponent26SetColourCubeSamplerEffectEj @0x7f96c8
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct TwitchComponent {
    uint8_t base_0x00[0x20]; // cEntityComponent flat 0x20 (abstract base cannot be embedded by value)
    void* pVtable2;
    uint8_t p_gap_0x14[4];
    NdkTreeHead nMap_ndkTree; // R5: 6-field _Rb_tree header -> NdkTreeHead 24B {begin,root,count}
};

// ---------------------------------------------------------------------------
// UI / Widgets / Screens
// ---------------------------------------------------------------------------
struct cUITransformComponent : public cEntityComponent, public cTransformProvider, public cEventListener<cGameEvent>, public cEventListener<SystemEvent> { // secondary base cTransformProvider @+0x20 (thunks in its vtable group) // secondary base cEventListener<cGameEvent> @+0x28 (thunks in its vtable group) // secondary base cEventListener<SystemEvent> @+0x48 (thunks in its vtable group) -- 2.3.1 __vmi_class_type_info 0xfc5f98 confirms +0/+0x20/+0x28/+0x48
    // (secondary base subobject at +0x20 per RTTI typeinfo)
    // (secondary base subobject at +0x28 per RTTI typeinfo)
    // (secondary base subobject at +0x48 per RTTI typeinfo)
    uint32_t nHAnchor; // 0x68: ctor 0x808a14 str d0,[x19,#0x68] (d0 = movi v0.2S,#0x3) -> 3,3 anchor pair
    uint32_t nVAnchor; // 0x6c: same d0 store high half
    uint8_t UNKNOWN_0x70[28]; // 0x70..0x8b: 0x808a18 str wzr,[x19,#0x70] + 0x8089e8 / 0x808a04 / 0x8089f8 stur xzr @0x74 / 0x7c / 0x84 (zeroed only)
    float flScaleX; // 0x8c: 0x8089c8 stur d0,[x19,#0x8c] (d0 = {1.0,1.0} from 0x8089b0 fmov v0.2S,#0x3f800000)
    float flScaleY; // 0x90: same d0 high half
    float flScaleZ; // 0x94: 0x8089fc str w8,[x19,#0x94] (w8 = 0x3f800000)
    float flField_0x98; // 0x98: 0x808a08 stp xzr,xzr,[x19,#0x98] zeroes +0x98..+0xa7, last lane = 0.0
    uint8_t UNKNOWN_0x9C[12]; // 0x9c..0xa7: 2.3.1 added 12B cleared by 0x808a08 stp xzr,xzr,[x19,#0x98]; member division undetermined
    uint32_t nField_0xA8; // 0xa8: 2.3.1 shifted +0x0c from baseline 0x9c; 0x808a28 writes default 8 (baseline ctor 0x816f7c)
    uint8_t UNKNOWN_0xAC[256]; // 0xac..0x1ab: 2.3.1 shifted +0x0c; UpdateTransform 0x808fd0 str s2,[x20,#0xac]! and 0x8091b4 ldur q24,[x19,#0xac] only anchor the start
    float flMaxScale; // 0x1ac: 2.3.1 shifted +0x0c; 0x808a0c writes 3.0; SetMaxPropUpscale 0x8099b0 str s0,[x0,#0x1ac]
    uint8_t UNKNOWN_0x1B0[16]; // 0x1b0..0x1bf: 2.3.1 shifted +0x08; SetScissor 0x8099f8/0x809a04 reads +0x1b0/+0x1b8, 0x809a44/0x809a60 writes the allocated pointer
    ScissorData* pTransformedScissorData; // 0x1c0: 2.3.1 added; SetTransformedScissorData 0x809940/0x809954 read/write +0x1c0 (8B alloc at 0x809948/0x80994c), ClearScissor 0x809a8c clears it, D1 0x808ab0 frees it
    bool bFlag_0x1C8; // 0x1c8: 2.3.1 shifted +0x10; 0x808a24 strb wzr,[x19,#0x1c8], 0x8097ac ldrb w8,[x0,#0x1c8]
    uint8_t UNKNOWN_0x1C9[7]; // 0x1c9..0x1cf: untouched // 2.3.1: unverified
    uint8_t UNKNOWN_0x1D0[8]; // 0x1d0: 2.3.1 shifted +0x10; D1 0x808a64/0x808a70 reads the pointer at +0x1d0 then its +0xb8; pool stride 0x1d8 (0x773908 add x8,x0,#0x1d8)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cUITransformComponent(); // dtor D1 0x808a3c / D0 0x808c58 next slot
    virtual __ret GetComponentID() const override; // _ZNK21cUITransformComponent14GetComponentIDEv @0x817f24 (slot 8)
    virtual __ret GetComponentName() const override; // _ZNK21cUITransformComponent16GetComponentNameEv @0x817f30 (slot 11)
    virtual __ret BuildDebugString(cStringBuilder&) const; // _ZNK21cUITransformComponent16BuildDebugStringER14cStringBuilder @0x817ae8
    virtual __ret DebugRender(DebugRenderer*, DebugRenderer*) const; // _ZNK21cUITransformComponent11DebugRenderEP13DebugRendererS1_ @0x817bc4
    virtual __ret OnNewEntityParent(cEntity*); // _ZN21cUITransformComponent17OnNewEntityParentEP7cEntity @0x817bd8
    virtual __ret OnSetEntity(); // _ZN21cUITransformComponent11OnSetEntityEv @0x8179f8
    virtual __ret HandleEvent(cGameEvent const&); // _ZN21cUITransformComponent11HandleEventERK10cGameEvent @0x81723c
    virtual __ret GetLocalTransform() const; // _ZNK21cUITransformComponent17GetLocalTransformEv @0x817f3c
    virtual __ret GetLocalTransformInverse() const; // _ZNK21cUITransformComponent24GetLocalTransformInverseEv @0x817f44
    virtual __ret GetWorldTransform() const; // _ZNK21cUITransformComponent17GetWorldTransformEv @0x817f4c
    virtual __ret GetWorldTransformInverse() const; // _ZNK21cUITransformComponent24GetWorldTransformInverseEv @0x817f54
    virtual __ret GetMaxScale() const; // _ZNK21cUITransformComponent11GetMaxScaleEv @0x817f5c
    virtual __ret GetLocalPosition() const; // _ZNK21cUITransformComponent16GetLocalPositionEv @0x817f68
    virtual __ret GetWorldPosition() const; // _ZNK21cUITransformComponent17GetWorldPositionEv @0x817f70
    virtual __ret IsInHud() const; // _ZNK21cUITransformComponent7IsInHudEv @0x817f78
    virtual __ret IsInWorld() const; // _ZNK21cUITransformComponent9IsInWorldEv @0x817f80
    virtual __ret HandleEvent(SystemEvent const&); // _ZN21cUITransformComponent11HandleEventERK11SystemEvent @0x817d00
    // secondary vtable group v0g1 @0xfc5ee0 (offset-to-top -32, 11 slots -- thunks; inherited)
    // secondary vtable group v0g2 @0xfc5f48 (offset-to-top -40, 3 slots -- thunks; inherited)
    // secondary vtable group v0g3 @0xfc5f70 (offset-to-top -72, 3 slots -- thunks; inherited)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetScissor(short, short, short, short); // _ZN21cUITransformComponent10SetScissorEssss @0x817d78
    auto ComponentID(); // _ZN21cUITransformComponent11ComponentIDEv @0x816ee4
    auto RegisterLua(lua_State*); // _ZN21cUITransformComponent11RegisterLuaEP9lua_State @0x818688
    auto SetPosition(KleiMath::Vector3<float> const&); // _ZN21cUITransformComponent11SetPositionERKN8KleiMath7Vector3IfEE @0x817a78
    auto SetRotation(float); // _ZN21cUITransformComponent11SetRotationEf @0x817aa0
    auto ClearScissor(); // _ZN21cUITransformComponent12ClearScissorEv @0x817e10
    auto UpdateTransform(); // _ZN21cUITransformComponent15UpdateTransformEv @0x81727c
    auto SetMaxPropUpscale(float); // _ZN21cUITransformComponent17SetMaxPropUpscaleEf @0x817d54
    auto SetSafeAreaAdjustment(float, float); // _ZN21cUITransformComponent21SetSafeAreaAdjustmentEff @0x817d5c
    auto SetTransformedScissorData(ScissorData const*); // _ZN21cUITransformComponent25SetTransformedScissorDataEPK11ScissorData @0x817bdc
    auto SetScale(KleiMath::Vector3<float> const&); // _ZN21cUITransformComponent8SetScaleERKN8KleiMath7Vector3IfEE @0x817a8c
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct cShardNetworkComponent : public cEntityComponent {
    uint32_t nLastSerializedState; // inline ctor 0x00805fe4: str wzr,[x19,#0x20] (baseline field 1)
    bool bSerializeRetry; // inline ctor 0x00805fe8: strb wzr,[x19,#0x24] (baseline field 2)
    uint8_t UNKNOWN_0x25[3]; // padding
    uint8_t UNKNOWN_0x28[8]; // inline ctor 0x00805fec: str xzr,[x19,#0x28] — ADDED 8B field vs baseline 0x15; zeroed only, semantics unknown
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cShardNetworkComponent(); // dtor D2 0x806004 / D0 next slot
    virtual __ret PostConstruction(); // _ZN22cShardNetworkComponent16PostConstructionEv @0x8060dc
    virtual __ret WallUpdate(float); // _ZN22cShardNetworkComponent10WallUpdateEf @0x806160
    virtual __ret GetComponentID() const; // _ZNK22cShardNetworkComponent14GetComponentIDEv @0x80629c
    virtual __ret GetComponentName() const; // _ZNK22cShardNetworkComponent16GetComponentNameEv @0x8062a8
    virtual __ret OnSetEntity(); // _ZN22cShardNetworkComponent11OnSetEntityEv @0x8060cc
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN22cShardNetworkComponent11ComponentIDEv @0x805fbc
    auto Deserialize(BitStream&); // _ZN22cShardNetworkComponent11DeserializeERN6RakNet9BitStreamE @0x806294
    auto RegisterLua(lua_State*); // _ZN22cShardNetworkComponent11RegisterLuaEP9lua_State @0x8062ec
    auto OnPostSerialize(); // _ZN22cShardNetworkComponent15OnPostSerializeEv @0x806284
    auto ForceDirtyConstruction(); // _ZN22cShardNetworkComponent22ForceDirtyConstructionEv @0x80628c
    auto Serialize(BitStream&, bool); // _ZN22cShardNetworkComponent9SerializeERN6RakNet9BitStreamEb @0x80627c
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cSerializableEntityComponent : public cEntityComponent {
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret IsBigData() const; // slot 20; inherited binary _ZNK28cSerializableEntityComponent9IsBigDataEv @0x7782f8 (2.3.1)
    virtual __ret Serialize(BitStream&, bool); // slot 21
    virtual __ret Deserialize(BitStream&); // slot 22
    virtual __ret OnPostSerialize(); // slot 23
    virtual __ret SetPristine_Server(); // slot 24
    virtual __ret SetPristine_Client(); // slot 25 _ZN28cSerializableEntityComponent18SetPristine_ClientEv @0x779c0c
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    // [dropped: signature failed clang] auto GetSerializable(); // _ZN28cSerializableEntityComponent15GetSerializableEv @0x779bfc
};

struct cPendingConnection {
    uint32_t nEState; // Reset 0x00997468: str wzr,[x19]; str w22(1),[x19] alt path
    uint8_t bIsDedicated; // Reset 0x00997468: strb wzr,[x19,#0x4]
    uint8_t UNKNOWN_0x5[3]; // alignment pad, no store
    cStdString str_0x8; // ctor: str xzr,[x21,#0x8]!+stp xzr,xzr,[x21,#0x8]; dtor 0x0099765c: ldrb w8,[x19,#0x8] tbnz -> ldr x0,[x19,#0x18] delete; Reset: assign via 0x00e934c0
    uint16_t wPort; // Reset 0x00997468: str wzr,[x19,#0x20]
    uint8_t UNKNOWN_0x22[6]; // pad/SystemAddress remnants, no store
    uint8_t rakNetGUID_0x28[16]; // ctor 0x00997294: 16B zero at 0x28-0x37 then bl 0x00ea48d0 = RakNet::RakNetGUID::RakNetGUID(this+0x28)
    cStdString str_0x38; // ctor: str xzr,[x22,#0x38]!; dtor: ldrb [x19,#0x38] tbnz -> delete [x19,#0x48]; Reset: assign via 0x00e934c0
    cNetID2 m_netId; // ctor: stp xzr,xzr,[x22,#0x48]+str xzr,[x23,#0x40]! (0x50-0x57) then bl 0x00e96150 = cNetID2 ctor; dtor flag@0x78=0x50+0x28, delete@0x88
    uint8_t UNKNOWN_0x90[16]; // Reset: str xzr,[x19,#0x90]; strb wzr,[x19,#0x98]
    cStdString str_0xa0; // ctor: str q0,[x24,#0xa0]!; dtor: ldrb [x19,#0xa0] tbnz -> delete [x19,#0xb0]; Reset: strh wzr,[x19,#0xa0], strb wzr,[x8],[x19,#0xb0] ptr, str xzr,[x19,#0xa8]
    cStdString str_0xb8; // dtor: ldrb [x19,#0xb8] tbnz -> delete [x19,#0xc8]; Reset: strh wzr,[x19,#0xb8], strb wzr,[x19,#0xc8]
    uint8_t UNKNOWN_0xd0[8]; // Reset: strb wzr,[x19,#0xd0]; str wzr,[x19,#0xd4]
    Timer Timer_0xd8; // ctor 0x009972f8: bl 0x00e93440 (Timer::Timer) at x0=x19+0xd8; Timer 0x10B (b11) ends 0xe8 at next Reset store strb wzr,[x19,#0xe8]
    uint8_t UNKNOWN_0xe8[8]; // Reset: strb wzr,[x19,#0xe8]
    tServerListing* pServerListing; // ctor 0x009972fc-0x00997310: operator_new(0x2d0)+tServerListing::tServerListing(0x00ea5010), str x20,[x19,#0xf0]; dtor deletes via 0x00ea4ce0; retypeJ-B
    cStdString str_0xf8; // ctor: str xzr,[x25,#0xf8]!+stp xzr,xzr,[x19,#0x100]; dtor: ldrb [x19,#0xf8] tbnz -> delete [x19,#0x108]; Reset: assign via 0x00e934c0
    uint8_t UNKNOWN_0x110[56]; // Reset: strh wzr,[x19,#0x110]; ctor: stp q0,q0,[x8](x19+0x114)+str q0,[x8,#0x20] zero 0x114-0x143; no semantic evidence
    cStdString str_0x148; // ctor: str xzr,[x19,#0x148]+stp xzr,xzr,[x19,#0x150]; dtor: ldrb [x19,#0x148] tbnz -> delete [x19,#0x158]; Reset: assign via 0x00e934c0
    uint8_t UNKNOWN_0x160[8]; // no store
    uint8_t UNKNOWN_0x168[16]; // ctor: stp xzr,xzr,[x19,#0x168]; Reset: ldr x0,[x19,#0x168] vtable dispatch [x8,#0x568] then str xzr,[x19,#0x168]
    uint8_t UNKNOWN_0x178[8]; // ctor: strb wzr,[x19,#0x178]; Reset: strb wzr,[x19,#0x178]
    uint8_t UNKNOWN_0x180[8]; // ctor: str xzr,[x19,#0x180]; Reset: str xzr,[x19,#0x180]
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto UpdatePing(RakPeerInterface*, cPunchthrough*); // _ZN18cPendingConnection10UpdatePingEPN6RakNet16RakPeerInterfaceEP13cPunchthrough @0x9982bc
    auto ReceivePong(BitStream&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned short, unsigned short, RakNetGUID); // _ZN18cPendingConnection11ReceivePongERN6RakNet9BitStreamERKNSt6__ndk112basic_stringIcNS3_11char_traitsIcEENS3_9allocatorIcEEEEttNS0_10RakNetGUIDE @0x9988bc
    auto SetHasToken(); // _ZN18cPendingConnection11SetHasTokenEv @0x9980c4
    auto SetConnecting(cPunchthrough*); // _ZN18cPendingConnection13SetConnectingEP13cPunchthrough @0x997f20
    auto GotLuaResponse(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN18cPendingConnection14GotLuaResponseERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x998014
    auto ResolveConnectIP(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned short); // _ZN18cPendingConnection16ResolveConnectIPERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEt @0x99773c
    auto SetServerListing(tServerListing const&); // _ZN18cPendingConnection16SetServerListingERK14tServerListing @0x997df4
    auto SetWaitingForLua(); // _ZN18cPendingConnection16SetWaitingForLuaEv @0x997fcc
    auto IsAwaitingTokenFor(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN18cPendingConnection18IsAwaitingTokenForENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x997b24
    auto SetWaitingForToken(); // _ZN18cPendingConnection18SetWaitingForTokenEv @0x997f84
    auto UpdatePunchthrough(cPunchthrough*); // _ZN18cPendingConnection18UpdatePunchthroughEP13cPunchthrough @0x998d60
    auto NewConnectionRequest(bool, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned short, RakNetGUID, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, cNetID2 const&, unsigned long, unsigned short); // _ZN18cPendingConnection20NewConnectionRequestEbRKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEtN6RakNet10RakNetGUIDES8_RK7cNetID2mt @0x997860
    auto SetConnectionComplete(); // _ZN18cPendingConnection21SetConnectionCompleteEv @0x998b18
    auto NewEosConnectionRequest(bool, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned short, RakNetGUID, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, cNetID2 const&, unsigned long, unsigned short); // _ZN18cPendingConnection23NewEosConnectionRequestEbRKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEtN6RakNet10RakNetGUIDES8_RK7cNetID2mt @0x9979a8
    auto StartEosSocketConnection(RakPeerInterface*, EOS_ProductUserIdDetails*); // _ZN18cPendingConnection24StartEosSocketConnectionEPN6RakNet16RakPeerInterfaceEP24EOS_ProductUserIdDetails @0x9981d0
    auto NewSteamConnectionRequest(bool, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned short, RakNetGUID, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, cNetID2 const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN18cPendingConnection25NewSteamConnectionRequestEbRKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEtN6RakNet10RakNetGUIDES8_RK7cNetID2S8_S8_ @0x997984
    auto IsAwaitingPingResponseFrom(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned short); // _ZN18cPendingConnection26IsAwaitingPingResponseFromERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEt @0x997bf0
    auto IsWaitingForEosSocketConnection(); // _ZN18cPendingConnection31IsWaitingForEosSocketConnectionEv @0x9981c0
    auto GetMostPubliclyKnownServerAddress(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&, unsigned short&, bool, bool); // _ZN18cPendingConnection33GetMostPubliclyKnownServerAddressERNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERtbb @0x998b60
    auto Reset(bool); // _ZN18cPendingConnection5ResetEb @0x997468
    auto StartPing(RakPeerInterface*, cPunchthrough*); // _ZN18cPendingConnection9StartPingEPN6RakNet16RakPeerInterfaceEP13cPunchthrough @0x998234
};

struct cNetworkManager {
    void* pVtable; // 2.3.1 ctor 0x93bf28: stp xzr,x8,[x0] zeroes slot @0x0; 2.3.1: unverified
    void* vtable_0x8; // 2.3.1 ctor 0x93bf28: stp xzr,x8,[x0] (embedded vtable pointer @0x8; 1.1.28: _ZTV22cNetworkFileTransferCB+0x10)
    uint64_t UNKNOWN_0x10; // 2.3.1 ctor 0x93bf10: stp xzr,xzr,[x0,#0x10]
    uint64_t UNKNOWN_0x18; // 2.3.1 ctor 0x93bf10: stp xzr,xzr,[x0,#0x10] high half
    uint8_t bField_0x20; // 2.3.1 ctor 0x93bf20: strb wzr,[x0,#0x20]
    uint8_t UNKNOWN_0x21[7]; // pad; 2.3.1: unverified
    void* vtable_0x28; // 2.3.1 ctor 0x93bf40: stp x8,xzr,[x0,#0x28] (embedded vtable pointer @0x28)
    uint64_t UNKNOWN_0x30; // 2.3.1 ctor 0x93bf40: stp x8,xzr,[x0,#0x28] high half
    uint64_t UNKNOWN_0x38; // 2.3.1 ctor 0x93bf2c: str xzr,[x0,#0x38]
    uint8_t bField_0x40; // 2.3.1 ctor 0x93bf30: strb wzr,[x0,#0x40]
    uint8_t UNKNOWN_0x41[7]; // pad; 2.3.1: unverified
    void* vtable_0x48; // 2.3.1 ctor 0x93bf5c: str x8,[x0,#0x48] (embedded vtable pointer @0x48)
    uint64_t UNKNOWN_0x50; // 2.3.1 ctor 0x93bf48: stp xzr,xzr,[x0,#0x50]
    uint64_t UNKNOWN_0x58; // 2.3.1 ctor 0x93bf48: stp xzr,xzr,[x0,#0x50] high half
    uint8_t bField_0x60; // 2.3.1 ctor 0x93bf54: strb wzr,[x0,#0x60]
    uint8_t UNKNOWN_0x61[7]; // pad; 2.3.1: unverified
    cStdString strServerName; // 2.3.1 ctor 0x93bf58: strh wzr,[x0,#0x68] (libc++ string 0x68-0x7f)
    uint32_t nField_0x80; // 2.3.1 ctor 0x93bf80: str wzr,[x0,#0x80]
    uint16_t wField_0x84; // 2.3.1 ctor 0x93bf88: strh wzr,[x0,#0x84]
    uint8_t UNKNOWN_0x86[2]; // pad; 2.3.1: unverified
    uint8_t container_0x88[48]; // 2.3.1 ctor 0x93c00c: str q1,[x22,#0x88]! (0x88-0xb7 cleared)
    float flField_0xb8; // 2.3.1 ctor 0x93bf44: str s0,[x0,#0xb8]
    uint8_t qwConst_0xbc[16]; // 2.3.1 ctor 0x93bfb0: stur q0,[x0,#0xbc]
    uint8_t UNKNOWN_0xcc[4]; // pad; 2.3.1: unverified
    uint16_t wField_0xd0; // 2.3.1 ctor 0x93bfc4: strh wzr,[x0,#0xd0]
    uint8_t UNKNOWN_0xd2[22]; // pad; 2.3.1: unverified
    cStdString str_0xe8; // 2.3.1 ctor 0x93bfd4: strh wzr,[x0,#0xe8]
    uint64_t UNKNOWN_0x100; // 2.3.1 ctor 0x93bfdc: str xzr,[x0,#0x100]
    uint64_t UNKNOWN_0x108; // 2.3.1 ctor 0x93bfd8: stp xzr,xzr,[x0,#0x108]
    uint16_t wField_0x110; // 2.3.1 ctor 0x93bfd8: stp xzr,xzr,[x0,#0x108]
    uint8_t UNKNOWN_0x112[6]; // 2.3.1 ctor 0x93bfd8: stp covers 0x108-0x117
    uint16_t wField_0x118; // 2.3.1 ctor 0x93bfe0: strh wzr,[x0,#0x118]
    uint8_t UNKNOWN_0x11a[22]; // pad; 2.3.1: unverified
    cStdString str_0x130; // 2.3.1 ctor 0x93bf8c: strb w8,[x0,#0x130]
    uint64_t qwField_0x148; // 2.3.1 ctor 0x93bfb4: str x8,[x0,#0x148]
    cStdString str_0x150; // 2.3.1 ctor 0x93bfc8: strb w8,[x0,#0x150]
    cStdString str_0x168; // 2.3.1 ctor 0x93bfcc: strb w8,[x0,#0x168]
    uint16_t wField_0x180; // 2.3.1 ctor 0x93bff0: strh wzr,[x0,#0x180]
    uint8_t UNKNOWN_0x182[30]; // pad; 2.3.1: unverified
    uint8_t bField_0x1a0; // 2.3.1 ctor 0x93bff8: strb w8,[x0,#0x1a0]
    uint8_t UNKNOWN_0x1a1[3]; // pad; 2.3.1: unverified
    float flField_0x1a4; // 2.3.1 ctor 0x93bffc: str w9,[x0,#0x1a4]
    cStdString str_0x1a8; // 2.3.1 ctor 0x93c014: stp xzr,xzr,[x19,#0x1a8]
    uint16_t wField_0x1c0; // 2.3.1 ctor 0x93c010: strh wzr,[x19,#0x1c0]
    uint8_t UNKNOWN_0x1c2[6]; // pad; 2.3.1: unverified
    cNetID2 netId_0x1c8; // 2.3.1 ctor 0x93c008: add x0,x0,#0x1c8 (cNetID2 ctor)
    uint16_t wField_0x208; // 2.3.1 ctor 0x93c02c: strh wzr,[x19,#0x208]
    uint8_t UNKNOWN_0x20a[6]; // pad; 2.3.1: unverified
    void* pPlugin_0x210; // 2.3.1 ctor 0x93c034: stp q0,q0,[x19,#0x210]
    void* pVoice_0x218; // 2.3.1 ctor 0x93c034: stp q0,q0,[x19,#0x210]
    cNetworkReplicaManager* pReplicaManager; // 2.3.1 ctor 0x93c034: stp q0,q0,[x19,#0x210]
    void* pField_0x228; // 2.3.1 ctor 0x93c034: stp q0,q0,[x19,#0x210]
    void* pField_0x230; // 2.3.1 ctor 0x93c038: stp q0,q0,[x19,#0x230]
    NetworkIDManager* pField_0x238; // 2.3.1 ctor 0x93c038: stp q0,q0,[x19,#0x230]
    uint8_t UNKNOWN_0x240[8]; // 2.3.1 ctor 0x93c038: stp q0,q0,[x19,#0x230]
    DirectoryDeltaTransfer* pField_0x248; // 2.3.1 ctor 0x93c038: stp q0,q0,[x19,#0x230]
    FileListTransfer* pFileListTransfer; // 2.3.1 ctor 0x93c03c: stp q0,q0,[x19,#0x250]
    void* pCallback_0x258; // 2.3.1 ctor 0x93c03c: stp q0,q0,[x19,#0x250]
    void* pField_0x260; // 2.3.1 ctor 0x93c03c: stp q0,q0,[x19,#0x250]
    uint8_t UNKNOWN_0x268[8]; // 2.3.1 ctor 0x93c03c: stp q0,q0,[x19,#0x250]
    cMasterServer* pRakPeer; // 2.3.1 ctor 0x93c2c0-0x93c2d4: new(0xe0) cMasterServer ctor, stored @0x270
    NetworkIDManager* pNetworkIDManager; // 2.3.1 ctor 0x93c2e8: str x20,[x19,#0x278]
    cNatTraversal* pNatTraversal; // 2.3.1 ctor 0x93c300: str x20,[x19,#0x280]
    uint8_t inlineObj_0x288[16]; // 2.3.1 ctor 0x93c028: add x20,x19,#0x288 (subobject ctor input)
    uint32_t nField_0x298; // 2.3.1 ctor 0x93c058: str wzr,[x19,#0x298]
    uint16_t wField_0x29c; // 2.3.1 ctor 0x93c064: strh w8,[x19,#0x29c]
    uint8_t UNKNOWN_0x29e[2]; // pad; 2.3.1: unverified
    void* pObj_0x2a0; // 2.3.1 ctor 0x93c8fc: str x20,[x19,#0x2a0]
    cGame* pGame; // 0x2a8; 2.3.1 ctor 0x93c060: str x21(param cGame*),[x19,#0x2a8]; SetGame 0x94ba38 stores cGame*
    void* pCallback_0x2b0; // 2.3.1 ctor 0x93c068: str xzr,[x19,#0x2b0]
    uint16_t wField_0x2b8; // 2.3.1 ctor 0x93c06c: strh w9,[x19,#0x2b8]
    uint8_t UNKNOWN_0x2ba[6]; // pad; 2.3.1: unverified
    tCheshireCat_Network* pMasterServer; // 2.3.1 ctor 0x93c070: str xzr,[x19,#0x2c0]
    cPendingConnection pendingConnection; // 2.3.1 ctor 0x93c054/0x93c074/0x93c07c @0x2c8; next Timer @0x450
    Timer Timer_0x450; // 2.3.1 ctor 0x93c080/0x93c088: Timer::Timer @0x450
    uint8_t bField_0x460; // 2.3.1 ctor 0x93c094: strb wzr,[x19,#0x460]
    uint8_t UNKNOWN_0x461[7]; // pad; 2.3.1: unverified
    uint8_t UNKNOWN_0x468[16]; // 2.3.1 ctor 0x93c478: str q0,[x9]
    uint32_t nField_0x478; // 2.3.1 ctor 0x93c098: str wzr,[x19,#0x478]
    uint8_t UNKNOWN_0x47c[4]; // pad; 2.3.1: unverified
    cStdString str_0x480; // 2.3.1 ctor 0x93c09c: strh wzr,[x19,#0x480]
    cStdString str_0x498; // 2.3.1 ctor 0x93c0a0: str xzr,[x19,#0x498]
    uint8_t rakNetGUID_0x4b0[16]; // 2.3.1 ctor 0x93c08c: add x0,x19,#0x4b0 (RakNetGUID ctor)
    uint8_t UNKNOWN_0x4c0[24]; // 2.3.1: unverified (no store 0x4c0-0x4d7)
    cStdString str_0x4d8; // 2.3.1 ctor 0x93c0ac: str xzr,[x19,#0x4d8]
    uint8_t bField_0x4f0; // 2.3.1 ctor 0x93c0c0: strb wzr,[x19,#0x4f0]
    uint8_t UNKNOWN_0x4f1[7]; // pad; 2.3.1: unverified
    cStdString str_0x4f8; // 2.3.1 ctor 0x93c0c4: str xzr,[x19,#0x4f8]
    Timer Timer_0x510; // 2.3.1 ctor 0x93c0bc: Timer::Timer @0x510
    Timer Timer_0x520; // 2.3.1 ctor 0x93c0d8: Timer::Timer @0x520
    void* pCallback_0x530; // 2.3.1 ctor 0x93c0f4: str xzr,[x19,#0x530]
    cStdString str_0x538; // 2.3.1 ctor 0x93c0f8: strh wzr,[x19,#0x538]
    cStdString str_0x550; // 2.3.1 ctor 0x93c0fc: strh wzr,[x19,#0x550]
    void* pObj_0x568; // 2.3.1 ctor 0x93c100: stp q0,q0,[x28]
    NdkVector vecPlayers_0x570; // 2.3.1 ctor 0x93c100: stp q0,q0,[x28]
    NdkVector vecPlayers2_0x588; // 2.3.1 ctor 0x93c104: stp q0,q0,[x28,#0x20]
    NdkTreeHead tree_0x5a0; // 2.3.1 ctor 0x93c104: stp q0,q0,[x28,#0x20]
    NdkTreeHead tree_0x5b8; // 2.3.1 ctor 0x93c10c: str x8,[x19,#0x5b8]
    uint8_t UNKNOWN_0x5d0[8]; // 2.3.1 ctor 0x93c118: str xzr,[x19,#0x5d0]
    uint16_t wField_0x5d8; // 2.3.1 ctor 0x93c120: strh wzr,[x19,#0x5d8]
    uint8_t UNKNOWN_0x5da[6]; // pad; 2.3.1: unverified
    NdkTreeHead tree_0x5e0; // 2.3.1 ctor 0x93c124: str x24,[x19,#0x5e0]
    cStdString str_0x5f8; // 2.3.1 ctor 0x93c130: str q0,[x19,#0x5f0]
    void* pObj_0x610; // 2.3.1 dtor 0x93ec78/0x93ecc4: ldr x21,[x19,#0x610] then str xzr (independent pointer slot; was UNKNOWN_0x610)
    cStdString str_0x618; // 2.3.1 dtor 0x93ee28: ldrb w8,[x19,#0x618] (SSO flag)
    cStdString str_0x630; // 2.3.1 ctor 0x93c13c: strh wzr,[x19,#0x630]
    cStdString str_0x648; // 2.3.1 ctor 0x93c140: strh wzr,[x19,#0x648]
    Timer Timer_0x660; // 2.3.1 ctor 0x93c0f0: Timer::Timer @0x660
    cConsoleInput consoleInput; // 0x670; 2.3.1 ctor 0x93c148-0x93c154: cConsoleInput ctor @0x670; 296 B; next string @0x798
    cStdString str_0x798; // 2.3.1 ctor 0x93c16c: str q0,[x8]
    Timer Timer_0x7b0; // 2.3.1 ctor 0x93c160/0x93c170: Timer::Timer @0x7b0
    uint32_t nField_0x7c0; // 2.3.1 ctor 0x93c178: str wzr,[x19,#0x7c0]
    uint8_t bField_0x7c4; // 2.3.1 ctor 0x93c17c: strb wzr,[x19,#0x7c4]
    uint8_t UNKNOWN_0x7c5[3]; // pad; 2.3.1: unverified
    void* pObj_0x7c8; // 2.3.1 ctor 0x93c180: str xzr,[x19,#0x7c8]
    uint8_t cLoggerImplementation_0x7d0[4320]; // 2.3.1 ctor 0x93c174/0x93c188: cLoggerImplementation ctor @0x7d0; extent 0x7d0-0x18af (absorbed UNKNOWN_0x8b8[4104])
    Timer Timer_0x18B0; // 2.3.1 ctor 0x93c18c-0x93c194: Timer::Timer @0x18b0 (was Timer_0x8a8, shifted +0x1008)
    uint8_t UNKNOWN_0x18c0[8]; // 2.3.1: pad between Timer @0x18b0 and tree @0x18c8; 2.3.1: unverified
    void* pListPrev_0x18C8; // 2.3.1 ctor 0x93c1b8/0x93c1c0: the same sentinel address is written to 0x18c8 and 0x18d0; doubly-linked list head prev (was NdkTreeHead tree_0x18C8)
    void* pListNext_0x18D0; // 2.3.1 same stp high half
    uint64_t listCount_0x18D8; // 2.3.1 dtor 0x93edc8-0x93edf8: count @0x18d8, unlink via prev/next
    uint8_t UNKNOWN_0x18e0[8]; // 2.3.1: chain tail before pointer @0x18e8; 2.3.1: unverified
    uint8_t UNKNOWN_0x18e8[8]; // 2.3.1: unverified; 0x93c1cc bulk-clears 0x18e4-0x18f3, pointer semantics unproven (was pField_0x18e8)
    uint8_t migrationInfo_0x18f0[176]; // 2.3.1: nested cNetworkManager::MigrationInfo @0x18f0 (see MigrationInfo; ctor 0x93bda0, dtor 0x93e81c)
    void* pObj_0x19A0; // 2.3.1 dtor 0x93ed04-0x93ed14: destroys heap object @0x19a0 (was pObj_0x1998, shifted +0x08)
    void* pObj_0x19A8; // 2.3.1 dtor 0x93ed24-0x93ed34: destroys same-type heap object @0x19a8 (was pObj_0x19a0, shifted +0x08)
    uint8_t obj_0x19b0[208]; // 2.3.1 ctor 0x93c1fc-0x93c21c: cCloudServerClientInterface ctor @0x19b0; dtor 0x93ed58-0x93ed60; next tail block @0x1a80 (was obj_0x19a8, shifted +0x08)
    uint8_t tailBlock_0x1a80[112]; // 2.3.1: independent tail block @0x1a80 (tree @0x1aa8, ptr @0x1ac0, string @0x1ad0, bytes 0x1ae8/0x1ae9); real type name unlocated; was hpp migrationInfo[112]
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto CreatePeer(); // _ZN15cNetworkManager10CreatePeerEv @0x93f7a8
    auto Disconnect(bool); // _ZN15cNetworkManager10DisconnectEb @0x93f3cc
    auto InitClient(bool, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, unsigned short, RakNetGUID, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, cNetID2 const&, unsigned long, unsigned short); // _ZN15cNetworkManager10InitClientEbNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEtN6RakNet10RakNetGUIDERKS6_RK7cNetID2mt @0x942240
    auto InitClient(bool, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cNetworkManager10InitClientEbRKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x9420e0
    auto InitServer(); // _ZN15cNetworkManager10InitServerEv @0x93fb3c
    auto operator=(Permission&&); // _ZN15cNetworkManager10PermissionaSEOS0_ @0x960544
    auto FindListing(RakNetGUID const&, tServerListing&); // _ZN15cNetworkManager11FindListingERKN6RakNet10RakNetGUIDER14tServerListing @0x953744
    auto GetTimedBan(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cNetworkManager11GetTimedBanERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x954a20
    auto OfflinePing(tServerListing const&); // _ZN15cNetworkManager11OfflinePingERK14tServerListing @0x9507f4
    auto SetTickRate(unsigned int); // _ZN15cNetworkManager11SetTickRateEj @0x93d780
    auto UpdateParty(); // _ZN15cNetworkManager11UpdatePartyEv @0x947e44
    auto BeginSession(char const*); // _ZN15cNetworkManager12BeginSessionEPKc @0x94a8d0
    auto EndMigration(); // _ZN15cNetworkManager12EndMigrationEv @0x948e50
    auto LoadSettings(); // _ZN15cNetworkManager12LoadSettingsEv @0x93d8c4
    auto SetBlackList(std::__ndk1::vector<Permission, std::__ndk1::allocator<Permission> > const&); // _ZN15cNetworkManager12SetBlackListERKNSt6__ndk16vectorINS_10PermissionENS0_9allocatorIS2_EEEE @0x95375c
    auto Clear(); // _ZN15cNetworkManager12tCheshireCat5ClearEv @0x950104
    auto DeleteCluster(int); // _ZN15cNetworkManager13DeleteClusterEi @0x951e6c
    auto DeleteSession(char const*); // _ZN15cNetworkManager13DeleteSessionEPKc @0x951cc8
    auto DirectConnect(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned short, unsigned short, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned int); // _ZN15cNetworkManager13DirectConnectERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEttS8_j @0x944318
    auto InviteFriends(); // _ZN15cNetworkManager13InviteFriendsEv @0x955f3c
    auto SetOnlineMode(bool); // _ZN15cNetworkManager13SetOnlineModeEb @0x943758
    auto SetServerTags(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cNetworkManager13SetServerTagsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x952c98
    auto UpdateFriends(); // _ZN15cNetworkManager13UpdateFriendsEv @0x947e28
    auto WasAutosaving(); // _ZN15cNetworkManager13WasAutosavingEv @0x956ee8
    auto AddToWhiteList(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cNetworkManager14AddToWhiteListERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x94cbb4
    // [dropped: signature failed clang] auto ApplySleepPred(cSpatialHash<cEntity>*, float, float, float, std::__ndk1::map<unsigned int, KleiMath::Vector2<float>, std::__ndk1::less<unsigned int>, std::__ndk1::allocator<std::__ndk1::pair<unsigned int const, KleiMath::Vector2<float> > > >&); // _ZN15cNetworkManager14ApplySleepPredEP12cSpatialHashI7cEntityEfffRNSt6__ndk13mapIjN8KleiMath7Vector2IfEENS4_4lessIjEENS4_9allocatorINS4_4pairIKjS8_EEEEEE @0x94f39c
    auto AutoBackupLogs(); // _ZN15cNetworkManager14AutoBackupLogsEv @0x95e1a4
    auto DoneLoadingMap(); // _ZN15cNetworkManager14DoneLoadingMapEv @0x9523ac
    auto IsLANDebugging(); // _ZN15cNetworkManager14IsLANDebuggingEv @0x943680
    auto LoadUserIdList(char const*, std::__ndk1::vector<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::allocator<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > > >&); // _ZN15cNetworkManager14LoadUserIdListEPKcRNSt6__ndk16vectorINS2_12basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEENS7_IS9_EEEE @0x953cac
    auto OnServerPaused(bool, bool, bool); // _ZN15cNetworkManager14OnServerPausedEbbb @0x95e7cc
    auto SaveUserIdList(char const*, std::__ndk1::vector<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::allocator<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > > > const&); // _ZN15cNetworkManager14SaveUserIdListEPKcRKNSt6__ndk16vectorINS2_12basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEENS7_IS9_EEEE @0x94ce8c
    auto SetOverrideDns(char const*); // _ZN15cNetworkManager14SetOverrideDnsEPKc @0x951478
    auto StartMigrating(); // _ZN15cNetworkManager14StartMigratingEv @0x9578ac
    auto UpdateAutoJoin(); // _ZN15cNetworkManager14UpdateAutoJoinEv @0x947928
    auto EncryptionKeyCB(SystemAddress, char const*, bool); // _ZN15cNetworkManager15EncryptionKeyCBEN6RakNet13SystemAddressEPKcb @0x9442b4
    auto SendShardPacket(cNetworkClientObject2 const*, BitStream&); // _ZN15cNetworkManager15SendShardPacketEPK21cNetworkClientObject2RN6RakNet9BitStreamE @0x957798
    auto SetLocallyOwned(cNetworkComponent*); // _ZN15cNetworkManager15SetLocallyOwnedEP17cNetworkComponent @0x94bbfc
    auto UpdateMigration(); // _ZN15cNetworkManager15UpdateMigrationEv @0x94b030
    auto UpdateTimedBans(); // _ZN15cNetworkManager15UpdateTimedBansEv @0x94bfb0
    auto AllowConnections(); // _ZN15cNetworkManager16AllowConnectionsEv @0x952f80
    auto OnConnectionLost(cNetID2 const&); // _ZN15cNetworkManager16OnConnectionLostERK7cNetID2 @0x94e5d0
    auto OnConnectionLost(RakNetGUID const&); // _ZN15cNetworkManager16OnConnectionLostERKN6RakNet10RakNetGUIDE @0x948318
    auto OnConnectionLost(SystemAddress const&); // _ZN15cNetworkManager16OnConnectionLostERKN6RakNet13SystemAddressE @0x94e460
    auto OnLoadUserIdList(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN15cNetworkManager16OnLoadUserIdListEbPKcS1_jjPv @0x954628
    auto OnSaveUserIdList(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN15cNetworkManager16OnSaveUserIdListEbPKcS1_jjPv @0x954a18
    auto OnSessionDeleted(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN15cNetworkManager16OnSessionDeletedEbPKcS1_jjPv @0x951e3c
    auto SetIsWorldSaving(bool); // _ZN15cNetworkManager16SetIsWorldSavingEb @0x956e9c
    auto SetMigrationInfo(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned short, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, cNetID2 const&, unsigned long); // _ZN15cNetworkManager16SetMigrationInfoERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEtS8_RK7cNetID2m @0x95792c
    auto AutoJoinLanServer(); // _ZN15cNetworkManager17AutoJoinLanServerEv @0x950480
    auto CheckAndCreateDir(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cNetworkManager17CheckAndCreateDirERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x9582d8
    auto ClientPrivacyTest(tServerListing const&); // _ZN15cNetworkManager17ClientPrivacyTestERK14tServerListing @0x94382c
    auto GetNetworkManager(); // _ZN15cNetworkManager17GetNetworkManagerEv @0x941470
    auto GetSafeServerName(); // _ZN15cNetworkManager17GetSafeServerNameEv @0x9504dc
    auto GetServerListings(std::__ndk1::vector<tServerListing, std::__ndk1::allocator<tServerListing> >&); // _ZN15cNetworkManager17GetServerListingsERNSt6__ndk16vectorI14tServerListingNS0_9allocatorIS2_EEEE @0x9504d4
    auto JoinServerFromLua(tServerListing const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cNetworkManager17JoinServerFromLuaERK14tServerListingRKNSt6__ndk112basic_stringIcNS3_11char_traitsIcEENS3_9allocatorIcEEEE @0x949028
    auto NotifyClientReady(); // _ZN15cNetworkManager17NotifyClientReadyEv @0x952834
    auto RequestServerList(); // _ZN15cNetworkManager17RequestServerListEv @0x9501d4
    // [dropped: signature failed clang] auto Clear(); // _ZN15cNetworkManager17ServerListingData5ClearEv @0x956f20
    auto SetClusterSetting(char const*, char const*, char const*, bool); // _ZN15cNetworkManager17SetClusterSettingEPKcS1_S1_b @0x95149c
    auto SetServerPassword(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool); // _ZN15cNetworkManager17SetServerPasswordERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEb @0x950a94
    auto UpdateVanityItems(cNetworkClientObject2&); // _ZN15cNetworkManager17UpdateVanityItemsER21cNetworkClientObject2 @0x941480
    auto CacheServerModInfo(); // _ZN15cNetworkManager18CacheServerModInfoEv @0x941044
    auto CreatePeerForPings(); // _ZN15cNetworkManager18CreatePeerForPingsEv @0x9501e4
    auto DownloadServerMods(); // _ZN15cNetworkManager18DownloadServerModsEv @0x948ef4
    auto InternalInitClient(); // _ZN15cNetworkManager18InternalInitClientEv @0x9423b0
    auto LoadPermissionList(char const*, std::__ndk1::vector<Permission, std::__ndk1::allocator<Permission> >&); // _ZN15cNetworkManager18LoadPermissionListEPKcRNSt6__ndk16vectorINS_10PermissionENS2_9allocatorIS4_EEEE @0x953b2c
    auto OverrideMaxPlayers(unsigned int); // _ZN15cNetworkManager18OverrideMaxPlayersEj @0x952d54
    auto OverrideServerName(char const*); // _ZN15cNetworkManager18OverrideServerNameEPKc @0x952b88
    auto SavePermissionList(char const*, std::__ndk1::vector<Permission, std::__ndk1::allocator<Permission> > const&); // _ZN15cNetworkManager18SavePermissionListEPKcRKNSt6__ndk16vectorINS_10PermissionENS2_9allocatorIS4_EEEE @0x94c280
    auto SetDefaultClanInfo(unsigned long, bool, bool); // _ZN15cNetworkManager18SetDefaultClanInfoEmbb @0x950edc
    auto SetDefaultGameMode(char const*); // _ZN15cNetworkManager18SetDefaultGameModeEPKc @0x9512d4
    auto SetIsClientInWorld(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool); // _ZN15cNetworkManager18SetIsClientInWorldERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEb @0x956d04
    auto SetIsMatchStarting(bool); // _ZN15cNetworkManager18SetIsMatchStartingEb @0x956efc
    auto SetServerPlaystyle(char const*); // _ZN15cNetworkManager18SetServerPlaystyleEPKc @0x952f90
    auto ToggleLANDebugging(); // _ZN15cNetworkManager18ToggleLANDebuggingEv @0x95e190
    auto UpdateRichPresence(); // _ZN15cNetworkManager18UpdateRichPresenceEv @0x947c98
    auto GetCommitIdFileName(char const*); // _ZN15cNetworkManager19GetCommitIdFileNameEPKc @0x95b954
    // [dropped: signature failed clang] auto GetPacketIdentifier(RakNet::Packet*); // _ZN15cNetworkManager19GetPacketIdentifierEPN6RakNet6PacketE @0x9482f4
    auto InsertFileChecksums(json_t_TYPE**); // _ZN15cNetworkManager19InsertFileChecksumsEPP11json_t_TYPE @0x95bf18
    auto LoadClusterSettings(int); // _ZN15cNetworkManager19LoadClusterSettingsEi @0x93f990
    auto LoadPermissionLists(); // _ZN15cNetworkManager19LoadPermissionListsEv @0x94bb00
    auto RemoveFromWhiteList(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cNetworkManager19RemoveFromWhiteListERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x94d2a0
    auto SetIsWorldResetting(bool); // _ZN15cNetworkManager19SetIsWorldResettingEb @0x956e84
    auto AddToPermissionsList(Permission const&, std::__ndk1::vector<Permission, std::__ndk1::allocator<Permission> >&); // _ZN15cNetworkManager20AddToPermissionsListERKNS_10PermissionERNSt6__ndk16vectorIS0_NS3_9allocatorIS0_EEEE @0x94c0c4
    auto GetDefaultMaxPlayers(); // _ZN15cNetworkManager20GetDefaultMaxPlayersEv @0x953030
    auto GetDefaultServerName(); // _ZN15cNetworkManager20GetDefaultServerNameEv @0x950638
    auto HasNewDynamicContent(); // _ZN15cNetworkManager20HasNewDynamicContentEv @0x95d83c
    auto HasPendingConnection(); // _ZN15cNetworkManager20HasPendingConnectionEv @0x943388
    auto OnDynamicContentFail(bool); // _ZN15cNetworkManager20OnDynamicContentFailEb @0x95d018
    auto OnLoadPermissionList(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN15cNetworkManager20OnLoadPermissionListEbPKcS1_jjPv @0x953e2c
    auto OnSavePermissionList(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN15cNetworkManager20OnSavePermissionListEbPKcS1_jjPv @0x954a1c
    auto PushPopupDialogEvent(char const*); // _ZN15cNetworkManager20PushPopupDialogEventEPKc @0x94b134
    auto RequestLANServerList(bool); // _ZN15cNetworkManager20RequestLANServerListEb @0x950274
    auto SetDefaultMaxPlayers(unsigned int); // _ZN15cNetworkManager20SetDefaultMaxPlayersEj @0x952cc4
    auto SetDefaultPvpSetting(bool); // _ZN15cNetworkManager20SetDefaultPvpSettingEb @0x95128c
    auto SetDefaultServerName(char const*); // _ZN15cNetworkManager20SetDefaultServerNameEPKc @0x950af4
    auto StopCloudInputThread(); // _ZN15cNetworkManager20StopCloudInputThreadEv @0x952f8c
    auto StopDedicatedServers(); // _ZN15cNetworkManager20StopDedicatedServersEv @0x95b8b4
    auto UpdateDynamicContent(float); // _ZN15cNetworkManager20UpdateDynamicContentEf @0x947f04
    auto AppendAccountPathAuto(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&, char const*); // _ZN15cNetworkManager21AppendAccountPathAutoERNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEPKc @0x956ca0
    auto CheckJoinServerFilter(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN15cNetworkManager21CheckJoinServerFilterENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x955da0
    auto GetLocalServerListing(tServerListing&); // _ZN15cNetworkManager21GetLocalServerListingER14tServerListing @0x941648
    auto LuaJoinServerResponse(bool, RakNetGUID, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cNetworkManager21LuaJoinServerResponseEbN6RakNet10RakNetGUIDERKNSt6__ndk112basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEE @0x942ca8
    auto OnClientAuthenticated(cNetworkClientObject2*, bool); // _ZN15cNetworkManager21OnClientAuthenticatedEP21cNetworkClientObject2b @0x9563e0
    auto OnDirectJoinRequested(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, cNetID2 const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cNetworkManager21OnDirectJoinRequestedERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_RK7cNetID2S8_S8_ @0x93e3e0
    auto OverrideLANOnlyServer(bool); // _ZN15cNetworkManager21OverrideLANOnlyServerEb @0x955964
    auto SetDefaultVoteEnabled(bool); // _ZN15cNetworkManager21SetDefaultVoteEnabledEb @0x951430
    auto ShouldAutoPauseServer(float, bool, bool); // _ZN15cNetworkManager21ShouldAutoPauseServerEfbb @0x9562d4
    auto StartDedicatedServers(lua_State*); // _ZN15cNetworkManager21StartDedicatedServersEP9lua_State @0x959ce8
    // [dropped: signature failed clang] auto StartupResultToString(RakNet::StartupResult const&); // _ZN15cNetworkManager21StartupResultToStringERKN6RakNet13StartupResultE @0x941158
    auto StopRequestingServers(); // _ZN15cNetworkManager21StopRequestingServersEv @0x9504cc
    auto UpdateOfflineResponse(bool); // _ZN15cNetworkManager21UpdateOfflineResponseEb @0x94200c
    auto CreateShardConfigFiles(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, bool, bool, bool); // _ZN15cNetworkManager22CreateShardConfigFilesENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES6_S6_bbb @0x957a90
    auto GetNetworkClientObject(cNetID2 const&); // _ZN15cNetworkManager22GetNetworkClientObjectERK7cNetID2 @0x94e6b4
    auto GetNetworkClientObject(RakNetGUID const&); // _ZN15cNetworkManager22GetNetworkClientObjectERKN6RakNet10RakNetGUIDE @0x948244
    auto GetNetworkClientObject(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cNetworkManager22GetNetworkClientObjectERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x94f110
    auto GetTileRegionNetworkID(int, int); // _ZN15cNetworkManager22GetTileRegionNetworkIDEii @0x93bee0
    auto MigrateToServerFromLua(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned short, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, cNetID2 const&, unsigned long, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cNetworkManager22MigrateToServerFromLuaERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEtS8_RK7cNetID2mS8_ @0x955564
    auto RequestServerResources(); // _ZN15cNetworkManager22RequestServerResourcesEv @0x94e0a4
    auto StopBroadcastingServer(); // _ZN15cNetworkManager22StopBroadcastingServerEv @0x952f5c
    auto UpdateDedicatedServers(); // _ZN15cNetworkManager22UpdateDedicatedServersEv @0x947e5c
    auto WriteNetworkStatsTable(lua_State*); // _ZN15cNetworkManager22WriteNetworkStatsTableEP9lua_State @0x9556c4
    auto GetClientNetworkIDRange(unsigned long&, unsigned long&); // _ZN15cNetworkManager23GetClientNetworkIDRangeERmS0_ @0x93becc
    auto GetCommitIdFromMetaData(json_t_TYPE*); // _ZN15cNetworkManager23GetCommitIdFromMetaDataEP11json_t_TYPE @0x95c424
    auto GetLatestDynamicContent(); // _ZN15cNetworkManager23GetLatestDynamicContentEv @0x95cec0
    auto GetServerNetworkIDRange(unsigned long&, unsigned long&); // _ZN15cNetworkManager23GetServerNetworkIDRangeERmS0_ @0x93beb8
    auto OnDynamicContentSuccess(bool); // _ZN15cNetworkManager23OnDynamicContentSuccessEb @0x95c364
    auto OverridePeerConnections(bool); // _ZN15cNetworkManager23OverridePeerConnectionsEb @0x952e40
    auto ReceiveGameSessionToken(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cNetworkManager23ReceiveGameSessionTokenERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_S8_S8_ @0x955974
    auto SetDefaultLANOnlyServer(bool); // _ZN15cNetworkManager23SetDefaultLANOnlyServerEb @0x951244
    auto SetNetworkTickStartTime(unsigned int); // _ZN15cNetworkManager23SetNetworkTickStartTimeEj @0x944424
    auto StopPendingJoinRequests(); // _ZN15cNetworkManager23StopPendingJoinRequestsEv @0x942ee8
    auto UpdatePendingConnection(); // _ZN15cNetworkManager23UpdatePendingConnectionEv @0x942f44
    auto WriteServerListingTable(lua_State*, tServerListing const&); // _ZN15cNetworkManager23WriteServerListingTableEP9lua_StateRK14tServerListing @0x954b28
    auto AppendAccountPathEncoded(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&, char const*); // _ZN15cNetworkManager24AppendAccountPathEncodedERNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEPKc @0x95dc50
    auto CancelCloudServerRequest(); // _ZN15cNetworkManager24CancelCloudServerRequestEv @0x95d9ac
    auto ClearContentStartedFlags(); // _ZN15cNetworkManager24ClearContentStartedFlagsEv @0x93e844
    auto NotifyNetworkClientAdded(cNetworkClientObject2*); // _ZN15cNetworkManager24NotifyNetworkClientAddedEP21cNetworkClientObject2 @0x94d6f4
    auto PerformClientHandshaking(); // _ZN15cNetworkManager24PerformClientHandshakingEv @0x9489f0
    auto PrintBandwidthStatistics(); // _ZN15cNetworkManager24PrintBandwidthStatisticsEv @0x951734
    auto SetDefaultServerLanguage(char const*); // _ZN15cNetworkManager24SetDefaultServerLanguageEPKc @0x950e2c
    auto SetDefaultServerPassword(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool); // _ZN15cNetworkManager24SetDefaultServerPasswordERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEb @0x952b98
    auto TryDefaultEncodeUserPath(); // _ZN15cNetworkManager24TryDefaultEncodeUserPathEv @0x95304c
    auto UpdateBroadcastingServer(); // _ZN15cNetworkManager24UpdateBroadcastingServerEv @0x947f08
    // [dropped: signature failed clang] auto CloseConnectionWithReason(RakNet::AddressOrGUID, DefaultMessageIDTypes const&, bool); // _ZN15cNetworkManager25CloseConnectionWithReasonEN6RakNet13AddressOrGUIDERK21DefaultMessageIDTypesb @0x9480fc
    auto CloudServerCB_PingsFailed(); // _ZN15cNetworkManager25CloudServerCB_PingsFailedEv @0x95dc44
    auto CloudServerCB_ServerReady(char const*, int, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN15cNetworkManager25CloudServerCB_ServerReadyEPKciNSt6__ndk112basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEES8_ @0x95d9c0
    auto ForceAuthenticationDialog(); // _ZN15cNetworkManager25ForceAuthenticationDialogEv @0x948fc0
    auto OverrideServerDescription(char const*); // _ZN15cNetworkManager25OverrideServerDescriptionEPKc @0x952b90
    auto SetLocalPlayerMetricsData(cPlayerMetricsData&); // _ZN15cNetworkManager25SetLocalPlayerMetricsDataER18cPlayerMetricsData @0x9415e4
    auto ShowConnectingToGamePopup(); // _ZN15cNetworkManager25ShowConnectingToGamePopupEv @0x94396c
    auto AppendAccountPathUnencoded(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&, char const*); // _ZN15cNetworkManager26AppendAccountPathUnencodedERNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEPKc @0x95e010
    auto CloudServerCB_ServerFailed(char const*, int); // _ZN15cNetworkManager26CloudServerCB_ServerFailedEPKci @0x95dba0
    auto GetCloudServerRequestState(); // _ZN15cNetworkManager26GetCloudServerRequestStateEv @0x95d868
    auto GetDynamicContentChecksums(); // _ZN15cNetworkManager26GetDynamicContentChecksumsEv @0x95d560
    auto InitClientForEosConnection(bool, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, unsigned short, RakNetGUID, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, cNetID2 const&, cNetID2 const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN15cNetworkManager26InitClientForEosConnectionEbNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEtN6RakNet10RakNetGUIDERKS6_RK7cNetID2SD_S6_ @0x942b50
    auto LoadDynamicContentMetadata(char const*); // _ZN15cNetworkManager26LoadDynamicContentMetadataEPKc @0x95c23c
    auto NotifyNetworkClientRemoved(cNetworkClientObject2*); // _ZN15cNetworkManager26NotifyNetworkClientRemovedEP21cNetworkClientObject2 @0x94dc4c
    auto OnNetworkLuaProxyDestroyed(); // _ZN15cNetworkManager26OnNetworkLuaProxyDestroyedEv @0x9560d4
    auto OnValidateGameSessionToken(SystemAddress const&, RakNetGUID const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cNetworkManager26OnValidateGameSessionTokenERKN6RakNet13SystemAddressERKNS0_10RakNetGUIDERKNSt6__ndk112basic_stringIcNS7_11char_traitsIcEENS7_9allocatorIcEEEESF_ @0x9495b0
    auto PendingConnectionDoConnect(); // _ZN15cNetworkManager26PendingConnectionDoConnectEv @0x943d78
    auto PendingConnectionStartPing(); // _ZN15cNetworkManager26PendingConnectionStartPingEv @0x943d24
    auto PushNetworkDisconnectEvent(char const*, bool, bool, char const*); // _ZN15cNetworkManager26PushNetworkDisconnectEventEPKcbbS1_ @0x941184
    // [dropped: signature failed clang] auto SendHandShakeServerListing(RakNet::AddressOrGUID const&, bool, unsigned char const&); // _ZN15cNetworkManager26SendHandShakeServerListingERKN6RakNet13AddressOrGUIDEbRKh @0x94a1e0
    auto SetRequiredPeerConnections(unsigned int); // _ZN15cNetworkManager26SetRequiredPeerConnectionsEj @0x940f50
    auto StartDynamicContentRequest(); // _ZN15cNetworkManager26StartDynamicContentRequestEv @0x94b1d8
    auto GetQuietBackendErrorsReason(); // _ZN15cNetworkManager27GetQuietBackendErrorsReasonEv @0x95e180
    auto OnRichPresenceJoinRequested(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cNetworkManager27OnRichPresenceJoinRequestedERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x953260
    auto ServerModsDownloadCompleted(bool, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cNetworkManager27ServerModsDownloadCompletedEbRKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_ @0x955b88
    auto SetAllowNewPlayersToConnect(bool); // _ZN15cNetworkManager27SetAllowNewPlayersToConnectEb @0x952cbc
    auto SetDefaultFriendsOnlyServer(bool); // _ZN15cNetworkManager27SetDefaultFriendsOnlyServerEb @0x95595c
    auto SetDefaultServerDescription(char const*); // _ZN15cNetworkManager27SetDefaultServerDescriptionEPKc @0x950cd0
    auto SetQuietBackendErrorsReason(char const*); // _ZN15cNetworkManager27SetQuietBackendErrorsReasonEPKc @0x95e078
    auto ValidateLocalDynamicContent(); // _ZN15cNetworkManager27ValidateLocalDynamicContentEv @0x95cfa4
    auto WriteDynamicContentMetadata(json_t_TYPE*, char const*); // _ZN15cNetworkManager27WriteDynamicContentMetadataEP11json_t_TYPEPKc @0x95d628
    // [dropped: signature failed clang] auto CloseConnectionWithoutReason(RakNet::AddressOrGUID, bool); // _ZN15cNetworkManager28CloseConnectionWithoutReasonEN6RakNet13AddressOrGUIDEb @0x955cc8
    auto GenerateClusterConfiguration(lua_State*); // _ZN15cNetworkManager28GenerateClusterConfigurationEP9lua_State @0x958374
    auto StartDedicatedServersInternal(int, bool, bool); // _ZN15cNetworkManager29StartDedicatedServersInternalEibb @0x95a0c8
    auto VerifyDynamicContentChecksums(); // _ZN15cNetworkManager29VerifyDynamicContentChecksumsEv @0x94b3b0
    auto OnClientAuthenticationComplete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool); // _ZN15cNetworkManager30OnClientAuthenticationCompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEb @0x956824
    auto OnClientInventoryAuthenticated(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN15cNetworkManager30OnClientInventoryAuthenticatedERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x95671c
    auto OnDynamicContentUpdateComplete(bool, unsigned int); // _ZN15cNetworkManager30OnDynamicContentUpdateCompleteEbj @0x95d9bc
    auto StartCloudServerRequestProcess(char const*, char const*, char const*, char const*, char const*, char const*, bool, bool); // _ZN15cNetworkManager30StartCloudServerRequestProcessEPKcS1_S1_S1_S1_S1_bb @0x95d870
    // [dropped: signature failed clang] auto ConnectionAttemptResultToString(RakNet::ConnectionAttemptResult const&); // _ZN15cNetworkManager31ConnectionAttemptResultToStringERKN6RakNet23ConnectionAttemptResultE @0x9443f8
    auto GetNetworkStatisticsDebugString(); // _ZN15cNetworkManager31GetNetworkStatisticsDebugStringEv @0x94e988
    auto GetPersistentFieldsFromMetaData(json_t_TYPE*); // _ZN15cNetworkManager31GetPersistentFieldsFromMetaDataEP11json_t_TYPE @0x95c558
    auto SetClientCacheSessionIdentifier(char const*); // _ZN15cNetworkManager31SetClientCacheSessionIdentifierEPKc @0x951938
    auto SetDisconnectDuringUpdateReason(char const*, char const*); // _ZN15cNetworkManager31SetDisconnectDuringUpdateReasonEPKcS1_ @0x94368c
    auto StartGetDynamicContentChecksums(std::__ndk1::list<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::allocator<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > > >); // _ZN15cNetworkManager31StartGetDynamicContentChecksumsENSt6__ndk14listINS0_12basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEENS5_IS7_EEEE @0x95d074
    auto CloudServerCB_NoServersAvailable(); // _ZN15cNetworkManager32CloudServerCB_NoServersAvailableEv @0x95dc38
    auto SetPopupDialogDuringUpdateReason(char const*); // _ZN15cNetworkManager32SetPopupDialogDuringUpdateReasonEPKc @0x956390
    auto UpdateCloudServerClientInterface(float); // _ZN15cNetworkManager32UpdateCloudServerClientInterfaceEf @0x947e98
    auto WriteDynamicContentStagingMarker(); // _ZN15cNetworkManager32WriteDynamicContentStagingMarkerEv @0x95bccc
    // [dropped: signature failed clang] auto DeserializeHandShakeServerListing(RakNet::Packet*); // _ZN15cNetworkManager33DeserializeHandShakeServerListingEPN6RakNet6PacketE @0x9490c8
    auto GetDynamicContentMetadataFileName(char const*); // _ZN15cNetworkManager33GetDynamicContentMetadataFileNameEPKc @0x95ba7c
    auto PerformClientInventoryHandshaking(); // _ZN15cNetworkManager33PerformClientInventoryHandshakingEv @0x94a660
    auto UpdateDisconnectNotificationQueue(); // _ZN15cNetworkManager33UpdateDisconnectNotificationQueueEv @0x94aedc
    auto GetDeferredServerShutdownRequested(); // _ZN15cNetworkManager34GetDeferredServerShutdownRequestedEv @0x952f78
    auto SetDeferredServerShutdownRequested(); // _ZN15cNetworkManager34SetDeferredServerShutdownRequestedEv @0x952f6c
    auto UpdateDynamicContentVersionFromMetaData(json_t_TYPE*); // _ZN15cNetworkManager39UpdateDynamicContentVersionFromMetaDataEP11json_t_TYPE @0x95d374
    auto PendingConnectionStartEOSSocketConnection(cNetID2 const&); // _ZN15cNetworkManager41PendingConnectionStartEOSSocketConnectionERK7cNetID2 @0x943ba0
    auto GetTransactionalDynamicContentMetadataFileName(char const*); // _ZN15cNetworkManager46GetTransactionalDynamicContentMetadataFileNameEPKc @0x95bba4
    auto Update(float); // _ZN15cNetworkManager6UpdateEf @0x944430
    auto GetPing(); // _ZN15cNetworkManager7GetPingEv @0x955ffc
    auto SetGame(cGame*); // _ZN15cNetworkManager7SetGameEP5cGame @0x94ba8c
    auto BlackList(cPlayerListingData const&, float, bool); // _ZN15cNetworkManager9BlackListERK18cPlayerListingDatafb @0x94bc94
    auto BlackList(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, float, bool); // _ZN15cNetworkManager9BlackListERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEfb @0x94c8e8
    auto Reference(cNetworkComponent*); // _ZN15cNetworkManager9ReferenceEP17cNetworkComponent @0x94e448
};

struct MigrationInfo {
    uint32_t nState_0x0; // 2.3.1 ctor 0x93bdb8: str wzr,[x0]; host reads state 0x94afec ldr w8,[x0,#0x18f0]
    uint8_t pad_0x04[4];
    cStdString str_0x08; // 2.3.1 ctor 0x93bdbc: strh wzr,[x0,#0x8]; dtor 0x93e844/0x93e888 decode SSO via +0x8/+0x18
    uint16_t wField_0x20; // 2.3.1 ctor 0x93bdc4: strh wzr,[x0,#0x20]; host 0x93c1e4
    uint8_t pad_0x22[6];
    cStdString str_0x28; // 2.3.1 ctor 0x93bdcc; dtor 0x93e83c/0x93e878 read +0x28/+0x38
    uint8_t const_0x40[16]; // 2.3.1 ctor 0x93bddc: str q0,[x19,#0x40]; host 0x93c1f0 writes 0x1930
    cNetID2 netId_0x50; // 2.3.1 ctor 0x93bde0: cNetID2::Clear on +0x50; internal str @+0x28 (0x78) confirmed 0x93e834/0x93e868
    uint8_t pad_0x90[8];
    cStdString str_0x98; // 2.3.1 ctor 0x93bde8 zero init; dtor 0x93e82c/0x93e858 read +0x98/+0xa8
};

struct cSteamPunchthroughPlugin { // 2.3.1 Android entity cMobilePunchthroughPlugin (_ZTV25cMobilePunchthroughPlugin @0xfcb0a0, RTTI 0xfcb170); flat layout kept
    void* pVtable; // 2.3.1 ctor 0x9cfbe0/0x9cfc1c: str x10,[x19]
    uint8_t pPluginInterface2[16]; // 2.3.1 ctor 0x9cfbf4: RakNet::PluginInterface2 ctor on this; extent 0x08-0x17 (old 12B width unverified)
    void* secondaryVptr; // 2.3.1 ctor 0x9cfc20: str x8,[x19,#0x18]
    uint32_t field_0x20; // 2.3.1 ctor 0x9cfc0c: str wzr,[x19,#0x20]; 0x9cfde8: str w0,[x19,#0x20]
    uint8_t pad_0x24[4];
    uint8_t helper[136]; // 2.3.1 ctor 0x9cfc00/0x9cfc28: cPunchthroughPluginHelper @0x28; next member Mutex @0xb0
    Mutex mutex; // 2.3.1 ctor 0x9cfc2c/0x9cfc30, dtor 0x9cfc7c/0x9cfc98
    void* pPunchthrough; // 2.3.1 AddPunchthrough 0x9cfdb0 writes 0xe0; RemovePunchthrough 0x9cfdb8 clears
    // 2.3.1: primary vtable 0xfcb0a0 (address point 0xfcb0b0); secondary group 0xfcb150 (offset-to-top -0x18)
};

struct cLuaNetworkVariable { // polymorphic (2.3.1 vtable _ZTV19cLuaNetworkVariable @0xfc7a30, RTTI 0xfc7a60); implicit vptr
    bool bDirty; // 2.3.1 ctor 0x872a00: strb wzr,[x0,#0x8]
    uint8_t UNKNOWN_0x09[7]; // 2.3.1: no ctor store; 2.3.1: unverified
    cStdString strName; // 2.3.1 ctor 0x872a08: str q0,[x20,#0x10]! + 0x872a0c str q0,[x0,#0x20] (0x10-0x2f cleared)
    cEntity* pEntity; // 2.3.1 ctor 0x872a7c: str x23,[x19,#0x28]
    void* pRegistryOwner_0x30; // 2.3.1 ctor 0x872a2c/0x872a34: ldr x8,[x0,#0xb8]; str x8,[x19,#0x30] (registered object address)
    void* pRegistry; // 2.3.1 0x872a80-0x872a88 writes queue pointer @0x38; SetDirty 0x85d0cc reads it (was pRegistry @0x30, shifted +0x08)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cLuaNetworkVariable(); // 2.3.1 dtor D2 0x879664 / D0 0x875c9c
    // slot 2 __cxa_pure_virtual @0x11c9110 (pure; name unrecoverable)
    // slot 3 __cxa_pure_virtual @0x11c9110 (pure; name unrecoverable)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto RegisterTypes(lua_State*); // _ZN19cLuaNetworkVariable13RegisterTypesEP9lua_State @0x87ecb4
    auto UnregisterNetEntity(cEntity*); // _ZN19cLuaNetworkVariable19UnregisterNetEntityEP7cEntity @0x87ed7c
    auto SetDirty(); // _ZN19cLuaNetworkVariable8SetDirtyEv @0x866a6c
};

struct cNetworkVoiceManager { // polymorphic (vtable _ZTV20cNetworkVoiceManager @0xecf8c0); explicit pVtable dropped — implicit vptr
    cNetworkManager* pNetworkManager; // ctor 0x00983e70: stp x1,xzr,[x0,#0x8](param); retypeJ-D
    void* pSlotProcessor; // ctor 0x00983e98: str x21,[x20,#0x10](new(0x120),ctor 0x009b4d0) — 基线 pBitStream 类型已变
    bool bEnabled; // ctor 0x00983e74: strb w9(=1),[x0,#0x18]
    uint8_t p_pad[7]; // 对齐填充
    NdkTreeHead m_mutedPlayers; // ctor 0x00983e78/80: stp x19,x19,[x0,#0x20](next=prev=&this+0x20 自指)+ str xzr @0x30(count) — 24B 链/树头,基线 8B blob
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cNetworkVoiceManager(); // dtor D2 0x983ed0 / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    // [dropped: signature failed clang] auto SendToServer(BitStream*, PacketReliability); // _ZN20cNetworkVoiceManager12SendToServerEPN6RakNet9BitStreamE17PacketReliability @0x984724
    // [dropped: signature failed clang] auto SendToClients(BitStream*, SystemAddress const&, PacketReliability); // _ZN20cNetworkVoiceManager13SendToClientsEPN6RakNet9BitStreamERKNS0_13SystemAddressE17PacketReliability @0x984658
    auto SetPlayerMuted(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool); // _ZN20cNetworkVoiceManager14SetPlayerMutedERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEb @0x9840e0
    auto ProcessVoiceData(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, unsigned char const*, unsigned int); // _ZN20cNetworkVoiceManager16ProcessVoiceDataENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEPKhj @0x984b80
    auto ClearMutedPlayers(); // _ZN20cNetworkVoiceManager17ClearMutedPlayersEv @0x984064
    auto BroadcastVoiceData(unsigned char*, unsigned int, bool); // _ZN20cNetworkVoiceManager18BroadcastVoiceDataEPhjb @0x98446c
    auto ProcessVoicePacket(BitStream*, SystemAddress*); // _ZN20cNetworkVoiceManager18ProcessVoicePacketEPN6RakNet9BitStreamEPNS0_13SystemAddressE @0x984884
    // [dropped: signature failed clang] auto ReceiveVoicePacket(RakNet::Packet*); // _ZN20cNetworkVoiceManager18ReceiveVoicePacketEPN6RakNet6PacketE @0x9847f4
    auto ReceiveShardBroadcast(BitStream*); // _ZN20cNetworkVoiceManager21ReceiveShardBroadcastEPN6RakNet9BitStreamE @0x984b78
};

struct cMasterServerBroadcast {
    void* pCallbacksHead; // 2.3.1 ctor 0x96a20c: str xzr,[x19]; dtor 0x96a30c-0x96a318 walks callback chain (vtable+0x20 virtual destroy)
    cStdString pM_strServerName; // 2.3.1 ctor 0x96a210: strh wzr,[x19,#0x8]; dtor 0x96a2f0/0x96a2f8 (flag@+0, ptr@+0x10)
    uint8_t bFlag_0x20; // 2.3.1 ctor 0x96a214 clears first 4B; 0x96a5e0 ldrb / 0x96a7d8 strb confirm 1B field
    uint8_t pad_0x21[3];
    uint8_t bFlag_0x24; // 2.3.1 ctor 0x96a218: strb; 0x96a5ec ldrb / 0x96a7dc strb
    uint8_t pad_0x25[3];
    cMasterServer* pMasterServer; // 2.3.1 ctor 0x96a21c: str x1,[x19,#0x28]; 0x96a934/0x96a938 reads its NetworkManager
    Timer m_timer; // 2.3.1 ctor 0x96a208/0x96a220: Timer::Timer @0x30, 16B
    Mutex m_mutex; // 2.3.1 ctor 0x96a224/0x96a22c @0x40; dtor 0x96a2e8/0x96a2ec
    tServerListing* pListing; // 2.3.1 ctor 0x96a260: str x21,[x19,#0x70]
    HttpRequester* pHttpRequester; // 2.3.1 ctor 0x96a24c: str x0,[x19,#0x78]; dtor 0x96a2d4
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto RemoveListing(); // _ZN22cMasterServerBroadcast13RemoveListingEv @0x96a190
    auto ClearListingCache(); // _ZN22cMasterServerBroadcast17ClearListingCacheEv @0x96b2a4
    auto ServerRemoveListing(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN22cMasterServerBroadcast19ServerRemoveListingERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x96b268
    auto ServerBroadcastResponse(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN22cMasterServerBroadcast23ServerBroadcastResponseERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x96afb0
    auto ParseServerBroadcastResponse(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&); // _ZN22cMasterServerBroadcast28ParseServerBroadcastResponseERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPvRS6_SA_ @0x96b2fc
    auto Stop(); // _ZN22cMasterServerBroadcast4StopEv @0x96a184
    auto Start(); // _ZN22cMasterServerBroadcast5StartEv @0x96a398
    auto Update(); // _ZN22cMasterServerBroadcast6UpdateEv @0x96a3a8
};

struct cSoundEmitterComponent : public cSerializableEntityComponent {
    NdkVector vecSoundNames; // dtor 0x008070a8-0x008070f4: [0x20]/[0x28] begin/end walk, elements 0x18 (cStdString), long-flag ldrb [elem], free [elem+0x10], delete buffer [0x20]
    bool bFlag_0x38; // dtor 0x00806fdc: ldrb w8,[x19,#0x38]; cbz — gates event-proxy emission
    uint8_t UNKNOWN_0x39[7]; // ctor zeroed via stp q0,q0,[x19,#0x30] @0x00806de0 (0x30..0x4f); no reads
    void* pSoundManagerObj; // ctor 0x00806e0c-0x00806f28: new(0x38) sub-object (fields: -1 qword @0, strh @0x10, 1.0 @0x2c, tree @0x18, vec @0x20) stored [x19,#0x40]; dtor 0x00806fec+ walks it creating 0x10 proxies then zeroes [0x40]
    void* pNullSoundObj; // ctor 0x00806f3c-0x00806f5c: null-audio branch new(0x28) (strh @0x10, -1 pair @0, zero @0x24) stored [x19,#0x48]; dtor 0x00806fb8 deletes [0x48]
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cSoundEmitterComponent(); // dtor D2 0x806f9c / D0 next slot
    virtual __ret PostUpdate(); // _ZN22cSoundEmitterComponent10PostUpdateEv @0x8077b0
    virtual __ret GetComponentID() const; // _ZNK22cSoundEmitterComponent14GetComponentIDEv @0x80cad0
    virtual __ret GetComponentName() const; // _ZNK22cSoundEmitterComponent16GetComponentNameEv @0x80cadc
    virtual __ret OnSetEntity(); // _ZN22cSoundEmitterComponent11OnSetEntityEv @0x807630
    virtual __ret Serialize(BitStream&, bool); // _ZN22cSoundEmitterComponent9SerializeERN6RakNet9BitStreamEb @0x809cc4
    virtual __ret Deserialize(BitStream&); // _ZN22cSoundEmitterComponent11DeserializeERN6RakNet9BitStreamE @0x80a31c
    virtual __ret OnPostSerialize(); // _ZN22cSoundEmitterComponent15OnPostSerializeEv @0x80a3bc
    virtual __ret SetPristine_Server(); // _ZN22cSoundEmitterComponent18SetPristine_ServerEv @0x80a3d8
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN22cSoundEmitterComponent11ComponentIDEv @0x806d74
    auto DoPlaySound(cHashedString&, char const*, float, char const*); // _ZN22cSoundEmitterComponent11DoPlaySoundER13cHashedStringPKcfS3_ @0x808d28
    auto DoSetEntity(cEntity*); // _ZN22cSoundEmitterComponent11DoSetEntityEP7cEntity @0x807748
    auto DoSetVolume(cHashedString, float); // _ZN22cSoundEmitterComponent11DoSetVolumeE13cHashedStringf @0x809100
    auto DoStopSound(cHashedString const&); // _ZN22cSoundEmitterComponent11DoStopSoundERK13cHashedString @0x8080b8
    auto RegisterLua(lua_State*); // _ZN22cSoundEmitterComponent11RegisterLuaEP9lua_State @0x80ed7c
    auto DoPostUpdate(); // _ZN22cSoundEmitterComponent12DoPostUpdateEv @0x807878
    auto PlayingSound(cHashedString); // _ZN22cSoundEmitterComponent12PlayingSoundE13cHashedString @0x807a10
    auto SetParameter(cHashedString, char const*, float); // _ZN22cSoundEmitterComponent12SetParameterE13cHashedStringPKcf @0x809624
    auto DoDeserialize(BitStream&); // _ZN22cSoundEmitterComponent13DoDeserializeERN6RakNet9BitStreamE @0x80a1a4
    auto DoSetParameter(cHashedString, char const*, float); // _ZN22cSoundEmitterComponent14DoSetParameterE13cHashedStringPKcf @0x809a58
    auto PlayNamedSound(cHashedString, char const*, float, bool, char const*); // _ZN22cSoundEmitterComponent14PlayNamedSoundE13cHashedStringPKcfbS2_ @0x8086ec
    auto SerializeEvents(BitStream&, std::__ndk1::vector<DirtyEventInfo, std::__ndk1::allocator<DirtyEventInfo> > const*, bool); // _ZN22cSoundEmitterComponent15SerializeEventsERN6RakNet9BitStreamEPKNSt6__ndk16vectorINS_14DirtyEventInfoENS3_9allocatorIS5_EEEEb @0x809f00
    auto StopAllNamedSounds(); // _ZN22cSoundEmitterComponent18StopAllNamedSoundsEv @0x807144
    auto DoDeleteClientProxy(); // _ZN22cSoundEmitterComponent19DoDeleteClientProxyEv @0x8075b4
    auto DoReleaseNameEvents(); // _ZN22cSoundEmitterComponent19DoReleaseNameEventsEv @0x80755c
    auto SetParameter_Server(cHashedString, char const*, float); // _ZN22cSoundEmitterComponent19SetParameter_ServerE13cHashedStringPKcf @0x809260
    auto DoStopAllNamedSounds(); // _ZN22cSoundEmitterComponent20DoStopAllNamedSoundsEv @0x8079b8
    auto DoReleaseActiveEvents(); // _ZN22cSoundEmitterComponent21DoReleaseActiveEventsEv @0x807504
    auto ValidateDirtyEventInfos(); // _ZN22cSoundEmitterComponent23ValidateDirtyEventInfosEv @0x8078ec
    auto OverrideVolumeMultiplier(float); // _ZN22cSoundEmitterComponent24OverrideVolumeMultiplierEf @0x8091e4
    auto DoOverrideVolumeMultiplier(float); // _ZN22cSoundEmitterComponent26DoOverrideVolumeMultiplierEf @0x80917c
    // [dropped: signature failed clang] auto PlayOneShotSoundWithParams(char const*, std::__ndk1::map<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, float, std::__ndk1::less<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > >, std::__ndk1::allocator<std::__ndk1::pair<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const, float> > >*, float, bool); // _ZN22cSoundEmitterComponent26PlayOneShotSoundWithParamsEPKcPNSt6__ndk13mapINS2_12basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEEfNS2_4lessIS9_EENS7_INS2_4pairIKS9_fEEEEEEfb @0x808124
    // [dropped: signature failed clang] auto DoPlayOneShotSoundWithParams(char const*, std::__ndk1::map<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, float, std::__ndk1::less<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > >, std::__ndk1::allocator<std::__ndk1::pair<std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const, float> > >*, float); // _ZN22cSoundEmitterComponent28DoPlayOneShotSoundWithParamsEPKcPNSt6__ndk13mapINS2_12basic_stringIcNS2_11char_traitsIcEENS2_9allocatorIcEEEEfNS2_4lessIS9_EENS7_INS2_4pairIKS9_fEEEEEEf @0x808668
    auto IsNamed(DirtyEventInfo const&); // _ZN22cSoundEmitterComponent7IsNamedERKNS_14DirtyEventInfoE @0x806d80
    auto SetMute(bool); // _ZN22cSoundEmitterComponent7SetMuteEb @0x809bf4
    auto DoSetMute(bool); // _ZN22cSoundEmitterComponent9DoSetMuteEb @0x809b64
    auto SetVolume(cHashedString, float); // _ZN22cSoundEmitterComponent9SetVolumeE13cHashedStringf @0x808dfc
    auto StopSound(cHashedString); // _ZN22cSoundEmitterComponent9StopSoundE13cHashedString @0x807b68
};

// ---------------------------------------------------------------------------
// UI / Widgets / Screens
// ---------------------------------------------------------------------------
struct cImageComponent : public cEntityComponent {
    Texture* pTexture; // ctor `this->pTexture = 0` qword store @0x20; retypeJ-D
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cImageComponent(); // dtor D2 0x7baaf8 / D0 next slot
    virtual __ret GetComponentID() const; // _ZNK15cImageComponent14GetComponentIDEv @0x7baf40
    virtual __ret GetComponentName() const; // _ZNK15cImageComponent16GetComponentNameEv @0x7baf4c
    virtual __ret OnNewEntityParent(cEntity*); // _ZN15cImageComponent17OnNewEntityParentEP7cEntity @0x7bac58
    virtual __ret OnSetEntity(); // _ZN15cImageComponent11OnSetEntityEv @0x7bab88
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetTexture(cHashedString, cHashedString, char const*, char const*); // _ZN15cImageComponent10SetTextureE13cHashedStringS0_PKcS2_ @0x7bac8c
    auto ComponentID(); // _ZN15cImageComponent11ComponentIDEv @0x7baab8
    auto RegisterLua(lua_State*); // _ZN15cImageComponent11RegisterLuaEP9lua_State @0x7bb660
    auto SetUIOffset(KleiMath::Vector3<float> const&); // _ZN15cImageComponent11SetUIOffsetERKN8KleiMath7Vector3IfEE @0x7baed8
    // [dropped: signature failed clang] auto SetBlendMode(BlendMode_Type); // _ZN15cImageComponent12SetBlendModeEN9BlendMode4TypeE @0x7baf14
    auto SetAlphaRange(float, float); // _ZN15cImageComponent13SetAlphaRangeEff @0x7baf1c
    auto SetWorldOffset(KleiMath::Vector3<float> const&); // _ZN15cImageComponent14SetWorldOffsetERKN8KleiMath7Vector3IfEE @0x7baef0
    auto SetTextureHandle(unsigned int); // _ZN15cImageComponent16SetTextureHandleEj @0x7bae54
    auto Enable(bool); // _ZN15cImageComponent6EnableEb @0x7bac7c
    auto SetSize(KleiMath::Vector2<float> const&); // _ZN15cImageComponent7SetSizeERKN8KleiMath7Vector2IfEE @0x7baf2c
    auto SetTint(Colour const&); // _ZN15cImageComponent7SetTintERK6Colour @0x7baf0c
    auto SetEffect(char const*); // _ZN15cImageComponent9SetEffectEPKc @0x7baf24
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cPhysicsComponent : public cSerializableEntityComponent {
    cTransformComponent* pTransformComponent; // ctor 0x007f244c: stp xzr,xzr,[x19,#0x20] (first ptr after 0x20 base, baseline order); retypeJ-D
    cTransformationHistory* pTransformationHistory; // ClearTransformationHistory 0x007f35d4: ldr x0,[x0,#0x28]; b clear_thunk — history object owned at +0x28; retypeJ-D
    float flRadius; // ctor 0x007f2454/0x007f2488: str w8(0x3f800000=1.0),[x19,#0x30]; identity vs flMass inferred from baseline order (medium)
    float flMass; // SetMass 0x007f2a94: ldr s0,[x0,#0x34]; fcmp s0,s8; str s8,[x0,#0x34] @0x007f2af4
    float flHeight; // ctor 0x007f2468: stur d0,[x19,#0x34] with const @0x49e990={0.0,1.0} → 0x38=1.0
    float flStationaryDamping; // ctor 0x007f2470: str wzr,[x19,#0x3c]
    cBPWorld* pPhysicsWorldSim; // ctor 0x007f243c: str xzr,[x19,#0x40]; SetMass 0x007f2b38: ldr x8,[x19,#0x40]; ldr x0,[x8,#0x30] → world; calls vtable+0x78/0xb8 remove/addRigidBody; retypeM-A
    uint32_t nECollisionShape; // dtor 0x007f2600: ldr w8,[x19,#0x48]; cmp w8,#0x4 @0x007f267c gates conditional shape delete
    uint8_t pad_0x4c[4]; // merge gap-fill
    float flFriction; // ctor 0x007f248c: str w8(0x3f800000),[x19,#0x50]
    float flMotorVelX; // ctor 0x007f2474: stur x8,[x19,#0x54] (12B KleiMath Zero vec copy from global @0xf16000+0xf18)
    float flMotorVelY; // same 12B Zero copy @0x54..0x5f (ctor 0x007f2474/0x007f2480)
    float flMotorVelZ; // str w11,[x19,#0x5c] @0x007f2480 (Zero vec 3rd word)
    float flSavedMotorVelX; // ctor 0x007f24a4: str x10,[x19,#0x60] (2nd Zero vec copy)
    float flSavedMotorVelY; // 2nd Zero vec copy 0x60..0x6b
    float flSavedMotorVelZ; // str w9,[x19,#0x68] @0x007f24a8
    uint8_t UNKNOWN_0x6C[12]; // ctor 0x007f24b0: stur x10,[x19,#0x6c] — 3rd 12B Zero vec (ADDED vs baseline's 2 vec3s; semantics unknown)
    btRigidBody* pRigidBody; // SetMass 0x007f2b6c: ldr x0,[x19,#0x78]; bl setMassProps(0x00e9c7c0); dtor 0x007f26a4 deletes [0x78] via vtable+0x10; retypeM-A
    btCollisionShape* pShapeB_0x80; // dtor 0x007f2684: only when nECollisionShape==4 → ldr x8,[x19,#0x80]; +0x40 member deleted; [0x80] deleted @0x007f26b0 (shape-variant sub-shape); retypeM-C
    btCollisionShape* pCollisionShape; // SetMass 0x007f2b4c: ldr x0,[x19,#0x88]; vtable+0x40 called as calculateLocalInertia(this,&out,mass); dtor deletes @0x007f26c4; retypeM-C
    btCollisionShape* pCompoundShape; // SetMass 0x007f2b14: ldr x8,[x19,#0x90] passed to compound-shape call; dtor 0x007f263c deletes [0x90]; retypeM-C
    MyMotionState* pMotionState; // dtor 0x007f26d8: ldr x0,[x19,#0x98]; deleting-dtor vtable+0x8; retypeJ-D: name prior: pMotionState == MyMotionState (types_android.h, vtable_MyMotionState); dtor 0x007f26d8 deleting-dt
    float flRestitution; // ctor 0x007f2454: str w10(0x3f000000=0.5),[x19,#0xa0]
    bool bActive; // ctor 0x007f2490/0x007f249c: strb w8(1),[x19,#0xa4]
    uint8_t UNKNOWN_0xA5[7]; // ctor stur xzr,[x19,#0xa5] @0x007f2498 zeroes 0xa5..0xac; SetMass reads byte 0xa5 @0x007f2c28 and halfword 0xa6 @0x007f2b80 — semantics unknown
    uint16_t nCollisionGroup; // SetMass 0x007f2bb4: ldrh w8,[x19,#0xac]; w3 = [0xae]&[0xac] arg to vtable+0xb0 call
    uint16_t dwCollisionMask; // ctor 0x007f24a0/0x007f24ac: stur x8(0x1ffff),[x19,#0xae] → halfword @0xae = 0x01ff default mask
    uint16_t nCollisionMaskArg_0xB0; // SetMass 0x007f2bac: ldrh w2,[x19,#0xb0] passed as w2 to collision call @0x007f2bc0
    uint8_t UNKNOWN_0xB2[2]; // covered by ctor zero stores; no reads observed
    uint16_t wDirtyFlags; // SetMass 0x007f2ae8/0x007f2afc: ldrh w8,[x0,#0xb4]; orr w8,w8,#0x10; strh
    uint8_t UNKNOWN_0xB6[2]; // ctor 0x007f24bc: strh wzr,[x19,#0xb6]; last field before 0xb8 pool stride
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cPhysicsComponent(); // dtor D2 0x7f2600 / D0 next slot
    virtual __ret Update(float); // _ZN17cPhysicsComponent6UpdateEf @0x7f474c
    virtual __ret GetComponentID() const; // _ZNK17cPhysicsComponent14GetComponentIDEv @0x7f582c
    virtual __ret GetComponentName() const; // _ZNK17cPhysicsComponent16GetComponentNameEv @0x7f5838
    virtual __ret BuildDebugString(cStringBuilder&) const; // _ZNK17cPhysicsComponent16BuildDebugStringER14cStringBuilder @0x7f27a0
    virtual __ret DebugRender(DebugRenderer*, DebugRenderer*) const; // _ZNK17cPhysicsComponent11DebugRenderEP13DebugRendererS1_ @0x7f35e4
    virtual __ret OnSleep(); // _ZN17cPhysicsComponent7OnSleepEv @0x7f4808
    virtual __ret OnWake(); // _ZN17cPhysicsComponent6OnWakeEv @0x7f4800
    virtual __ret OnSetEntity(); // _ZN17cPhysicsComponent11OnSetEntityEv @0x7f24cc
    virtual __ret Serialize(BitStream&, bool); // _ZN17cPhysicsComponent9SerializeERN6RakNet9BitStreamEb @0x7f4e80
    virtual __ret Deserialize(BitStream&); // _ZN17cPhysicsComponent11DeserializeERN6RakNet9BitStreamE @0x7f522c
    virtual __ret OnPostSerialize(); // _ZN17cPhysicsComponent15OnPostSerializeEv @0x7f57e4
    virtual __ret SetPristine_Server(); // _ZN17cPhysicsComponent18SetPristine_ServerEv @0x7f5810
    virtual __ret OnNewEntityParent(); // _ZN17cPhysicsComponent17OnNewEntityParentEv @0x7f4810
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto DoTeleport(KleiMath::Vector3<float> const&, bool); // _ZN17cPhysicsComponent10DoTeleportERKN8KleiMath7Vector3IfEEb @0x7f311c
    auto ComponentID(); // _ZN17cPhysicsComponent11ComponentIDEv @0x7f2408
    auto RegisterLua(lua_State*); // _ZN17cPhysicsComponent11RegisterLuaEP9lua_State @0x7f71a8
    auto SetCollides(bool); // _ZN17cPhysicsComponent11SetCollidesEb @0x7f4cc0
    auto SetFriction(float); // _ZN17cPhysicsComponent11SetFrictionEf @0x7f4350
    auto AddRigidBody(); // _ZN17cPhysicsComponent12AddRigidBodyEv @0x7f2c70
    auto SetTempMass0(bool); // _ZN17cPhysicsComponent12SetTempMass0Eb @0x7f2ce8
    auto SetRestitution(float); // _ZN17cPhysicsComponent14SetRestitutionEf @0x7f4314
    auto TeleportOffset(KleiMath::Vector3<float> const&); // _ZN17cPhysicsComponent14TeleportOffsetERKN8KleiMath7Vector3IfEE @0x7f3408
    auto RemoveRigidBody(); // _ZN17cPhysicsComponent15RemoveRigidBodyEv @0x7f2710
    auto ShouldBeInWorld(); // _ZN17cPhysicsComponent15ShouldBeInWorldEv @0x7f2c38
    auto SetCollisionMask(short); // _ZN17cPhysicsComponent16SetCollisionMaskEs @0x7f438c
    auto SetLocalMotorVel(KleiMath::Vector3<float> const&); // _ZN17cPhysicsComponent16SetLocalMotorVelERKN8KleiMath7Vector3IfEE @0x7f392c
    auto FinishTeleporting(bool); // _ZN17cPhysicsComponent17FinishTeleportingEb @0x7f2ee0
    auto SetCollisionGroup(short); // _ZN17cPhysicsComponent17SetCollisionGroupEs @0x7f45e8
    auto UpdateSleepStatus(bool); // _ZN17cPhysicsComponent17UpdateSleepStatusEb @0x7f2fac
    auto UpdateVelExternal(); // _ZN17cPhysicsComponent17UpdateVelExternalEv @0x7f3a20
    auto HasMotorVelExternal(); // _ZN17cPhysicsComponent19HasMotorVelExternalEv @0x7f3a00
    auto SetMotorVelExternal(KleiMath::Vector3<float> const&); // _ZN17cPhysicsComponent19SetMotorVelExternalERKN8KleiMath7Vector3IfEE @0x7f39ec
    auto HasCollisionCallback(); // _ZN17cPhysicsComponent20HasCollisionCallbackEv @0x7f42d8
    auto SetCollisionCallback(bool); // _ZN17cPhysicsComponent20SetCollisionCallbackEb @0x7f42e0
    auto SetDontRemoveOnSleep(bool); // _ZN17cPhysicsComponent20SetDontRemoveOnSleepEb @0x7f4bf4
    auto SetStationaryDamping(float); // _ZN17cPhysicsComponent20SetStationaryDampingEf @0x7f4e5c
    auto OnDestroyPhysicsWorld(); // _ZN17cPhysicsComponent21OnDestroyPhysicsWorldEv @0x7f4de8
    auto SetLocalCollisionMask(short); // _ZN17cPhysicsComponent21SetLocalCollisionMaskEs @0x7f44f0
    auto SetP2PConstrainPivots(KleiMath::Vector3<float> const&, KleiMath::Vector3<float> const&); // _ZN17cPhysicsComponent21SetP2PConstrainPivotsERKN8KleiMath7Vector3IfEES4_ @0x7f4b6c
    auto SyncronizeMotionState(); // _ZN17cPhysicsComponent21SyncronizeMotionStateEv @0x7f2eb0
    auto AddPhysicsWakerReference(); // _ZN17cPhysicsComponent24AddPhysicsWakerReferenceEv @0x7f4c04
    auto SetLocalMotorVelOverride(KleiMath::Vector3<float> const&); // _ZN17cPhysicsComponent24SetLocalMotorVelOverrideERKN8KleiMath7Vector3IfEE @0x7f399c
    auto ClearLocalMotorVelOverride(); // _ZN17cPhysicsComponent26ClearLocalMotorVelOverrideEv @0x7f39c0
    auto ClearTransformationHistory(); // _ZN17cPhysicsComponent26ClearTransformationHistoryEv @0x7f35d4
    auto DecrementPhysicsWakerReference(); // _ZN17cPhysicsComponent30DecrementPhysicsWakerReferenceEv @0x7f4c20
    auto TeleportRespectingInterpolation(KleiMath::Vector3<float> const&); // _ZN17cPhysicsComponent31TeleportRespectingInterpolationERKN8KleiMath7Vector3IfEE @0x7f32ac
    auto TEMPHACK_DisableSleepDeactivation(); // _ZN17cPhysicsComponent33TEMPHACK_DisableSleepDeactivationEv @0x7f4be0
    auto Stop(); // _ZN17cPhysicsComponent4StopEv @0x7f3758
    auto SetVel(KleiMath::Vector3<float> const&); // _ZN17cPhysicsComponent6SetVelERKN8KleiMath7Vector3IfEE @0x7f38c0
    auto SetMass(float); // _ZN17cPhysicsComponent7SetMassEf @0x7f2a94
    auto SetActive(bool); // _ZN17cPhysicsComponent9SetActiveEb @0x7f4bb4
    auto UpdateVel(); // _ZN17cPhysicsComponent9UpdateVelEv @0x7f35e8
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct GroundCreep : public cEntityComponent, public SceneGraphNode { // secondary base SceneGraphNode @+0x20 (thunks in its vtable group) // field flField_0xD4@0xd4 partially overlaps base SceneGraphNode@0x20 — kept (annotation conflict)
    // (secondary base subobject at +0x20 per RTTI typeinfo)
    float flField_0xD4[2]; // ctor 0x007b6c08 stur d0(const 0x49e990 {0.0,1.0}),[x19,#0xd4] — SGN tail-pad reuse (baseline fAccumTime region)
    float flField_0xDC; // ctor 0x007b6bfc str w8(0x3f800000=1.0),[x19,#0xdc]
    uint8_t UNKNOWN_0xE0[80]; // ctor 0x007b6bf4/0x007b6bf8/0x007b6c0c q1 zeros 0xe0..0x12f (baseline pTileGrid1/2,pByteArray,pList,handles region)
    uint64_t nField_0x130; // ctor 0x007b6be8 str xzr,[x19,#0x130]
    uint8_t bField_0x138; // ctor 0x007b6c1c strb wzr,[x19,#0x138] (baseline bVBsDirty analog)
    uint8_t UNKNOWN_0x139[7]; // phaseO: tail to pool stride 0x140 (Pool<GroundCreep> grow 0x0077b940: stride 0x140; old .h wrongly 0x150)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~GroundCreep(); // dtor D2 0x7b6c44 / D0 next slot
    virtual __ret Update(float); // _ZN11GroundCreep6UpdateEf @0x7b7738
    virtual __ret GetComponentID() const; // _ZNK11GroundCreep14GetComponentIDEv @0x7b8e5c
    virtual __ret OnInitializationComplete(); // _ZN11GroundCreep24OnInitializationCompleteEv @0x7b6fcc
    virtual __ret GetComponentName() const; // _ZNK11GroundCreep16GetComponentNameEv @0x7b8e68
    // [dropped: signature failed clang] virtual __ret DoRender(GameRenderer*, KleiMath::Matrix4<float> const&, Camera const&) const; // _ZNK11GroundCreep8DoRenderEP12GameRendererRKN8KleiMath7Matrix4IfEERK6Camera @0x7b84a0
    virtual __ret RendersAlpha() const; // _ZNK11GroundCreep12RendersAlphaEv @0x7b8e74
    virtual __ret ManualSortOrder() const; // _ZNK11GroundCreep15ManualSortOrderEv @0x7b8e7c
    // [dropped: signature failed clang] virtual __ret CalculateAABB(KleiMath::Matrix4<float> const&, KleiMath::Matrix4<float> const&) const; // _ZNK11GroundCreep13CalculateAABBERKN8KleiMath7Matrix4IfEES4_ @0x7b8c28
    // secondary vtable group v0g1 @0xec80e0 (offset-to-top -32, 16 slots — thunks; inherited)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN11GroundCreep11ComponentIDEv @0x7b6bb0
    auto FastForward(); // _ZN11GroundCreep11FastForwardEv @0x7b7724
    auto RegisterLua(lua_State*); // _ZN11GroundCreep11RegisterLuaEP9lua_State @0x7b9388
    auto DecodeString(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN11GroundCreep12DecodeStringERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x7b7328
    auto SetFromString(char const*); // _ZN11GroundCreep13SetFromStringEPKc @0x7b8914
    auto AddRenderLayer(unsigned int); // _ZN11GroundCreep14AddRenderLayerEj @0x7b9654
    auto TriggerCreepSpawners(KleiMath::Vector3<float> const&); // _ZN11GroundCreep20TriggerCreepSpawnersERKN8KleiMath7Vector3IfEE @0x7b8804
    auto GetTriggeredCreepSpawners(KleiMath::Vector3<float> const&, std::__ndk1::vector<cEntity*, std::__ndk1::allocator<cEntity*> >&); // _ZN11GroundCreep25GetTriggeredCreepSpawnersERKN8KleiMath7Vector3IfEERNSt6__ndk16vectorIP7cEntityNS5_9allocatorIS8_EEEE @0x7b8a44
    auto InvalidateRegionsNearPlayer(cEntity const*); // _ZN11GroundCreep27InvalidateRegionsNearPlayerEPK7cEntity @0x7b7490
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cAnimStateComponent : public cSerializableEntityComponent, public cBBoxProvider { // secondary base cBBoxProvider @+0x20 (thunks in its vtable group)
    // (secondary base subobject at +0x20 per RTTI typeinfo)
    uint32_t dwField_0x28;
    uint32_t dwField_0x2c;
    uint32_t dwAnimHash; // SetBankAndPlay 0x7a253c +0x30
    uint32_t dwBankHash; // SetBank 0x7a2514 +0x34
    uint32_t dwBuildHash;
    uint32_t dwSkinHash;
    uint64_t qwField_0x40;
    uint64_t qwColours;
    uint16_t wField_0x50;
    uint16_t dwBuildHash2_hi;
    uint8_t UNKNOWN_0x54[4];
    uint32_t dwCurrentDirtyFlags; // SetBank |= 0x10 @0x58
    uint32_t dwField_0x5c;
    uint32_t dwField_0x60;
    uint8_t qwField_0x64[8];
    uint32_t dwColour1;
    uint16_t wField_0x70;
    uint8_t pad_0x72[2];
    uint8_t qwColour2[8];
    uint32_t dwColour2b;
    uint16_t wField_0x80;
    uint8_t bFlag_0x82[1];
    uint8_t pad_0x83[1];
    uint64_t qwField_0x84;
    uint32_t dwField_0x8c;
    uint8_t UNKNOWN_0x90[4];
    uint32_t dwField_0x94;
    uint8_t bFlag_0x98[1];
    uint8_t pad_0x99[3];
    uint32_t dwField_0x9c;
    uint64_t qwField_0xa0;
    uint8_t qwField_0xa8[16];
    uint64_t qwField_0xb8;
    uint64_t qwField_0xc0;
    uint32_t nField_0xc8; // ctor 8
    uint8_t pad_0xcc[4];
    uint8_t qwField_0xd0[16];
    uint8_t bFlag_0xe0[1];
    uint8_t pad_0xe1[3];
    uint8_t qwField_0xe4[16];
    uint64_t qwField_0xf4;
    uint32_t dwField_0xfc;
    uint64_t pVecAnimQueue_begin; // str xzr @0x100 (as u64)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cAnimStateComponent(); // dtor D2 0x79ff34 / D0 next slot
    virtual __ret Update(float); // _ZN19cAnimStateComponent6UpdateEf @0x7a2e34
    virtual __ret StaticUpdate(float); // _ZN19cAnimStateComponent12StaticUpdateEf @0x7a2e3c
    virtual __ret UpdateDebug(float); // _ZN19cAnimStateComponent11UpdateDebugEf @0x7a272c
    virtual __ret GetComponentID() const; // _ZNK19cAnimStateComponent14GetComponentIDEv @0x7a7e34
    virtual __ret OnPrefabConstructorComplete(); // _ZN19cAnimStateComponent27OnPrefabConstructorCompleteEv @0x7a1bec
    virtual __ret GetComponentName() const; // _ZNK19cAnimStateComponent16GetComponentNameEv @0x7a7e40
    virtual __ret BuildDebugString(cStringBuilder&) const; // _ZNK19cAnimStateComponent16BuildDebugStringER14cStringBuilder @0x7a1bf0
    virtual __ret DebugRender(DebugRenderer*, DebugRenderer*) const; // _ZNK19cAnimStateComponent11DebugRenderEP13DebugRendererS1_ @0x7a4494
    virtual __ret OnSetEntity(); // _ZN19cAnimStateComponent11OnSetEntityEv @0x7a1660
    virtual __ret Serialize(BitStream&, bool); // _ZN19cAnimStateComponent9SerializeERN6RakNet9BitStreamEb @0x7a592c
    virtual __ret Deserialize(BitStream&); // _ZN19cAnimStateComponent11DeserializeERN6RakNet9BitStreamE @0x7a6718
    virtual __ret OnPostSerialize(); // _ZN19cAnimStateComponent15OnPostSerializeEv @0x7a792c
    virtual __ret SetPristine_Server(); // _ZN19cAnimStateComponent18SetPristine_ServerEv @0x7a797c
    virtual __ret SetPristine_Client(); // _ZN19cAnimStateComponent18SetPristine_ClientEv @0x7a79a0
    virtual __ret RayTest(bool, KleiMath::Vector2<float> const&, KleiMath::Vector3<float>&) const; // _ZNK19cAnimStateComponent7RayTestEbRKN8KleiMath7Vector2IfEERNS0_7Vector3IfEE @0x7a378c
    virtual __ret GetLocalBBox() const; // _ZNK19cAnimStateComponent12GetLocalBBoxEv @0x7a3488
    virtual __ret GetCullRadius() const; // _ZNK19cAnimStateComponent13GetCullRadiusEv @0x7a35e0
    // secondary vtable group v0g1 @0xec76f0 (offset-to-top -32, 5 slots — thunks; inherited)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto HideSymbol(cHashedString); // _ZN19cAnimStateComponent10HideSymbolE13cHashedString @0x7a33b4
    auto ShowSymbol(cHashedString); // _ZN19cAnimStateComponent10ShowSymbolE13cHashedString @0x7a341c
    auto ComponentID(); // _ZN19cAnimStateComponent11ComponentIDEv @0x79fd30
    auto GetVisualBB(); // _ZN19cAnimStateComponent11GetVisualBBEv @0x7a56fc
    auto HandleHaunt(float); // _ZN19cAnimStateComponent11HandleHauntEf @0x7a2904
    auto OverrideHue(float const*); // _ZN19cAnimStateComponent11OverrideHueEPKf @0x7a4c98
    auto RegisterLua(lua_State*); // _ZN19cAnimStateComponent11RegisterLuaEP9lua_State @0x7acd14
    auto SetOverride(cHashedString, cHashedString, cHashedString); // _ZN19cAnimStateComponent11SetOverrideE13cHashedStringS0_S0_ @0x7a06f4
    auto SetAddColour(Colour); // _ZN19cAnimStateComponent12SetAddColourE6Colour @0x7a4768
    auto SetDepthBias(float); // _ZN19cAnimStateComponent12SetDepthBiasEf @0x7a5350
    auto SetHatOffset(KleiMath::Vector2<float> const&); // _ZN19cAnimStateComponent12SetHatOffsetERKN8KleiMath7Vector2IfEE @0x7a0a80
    auto SetSortOrder(signed char); // _ZN19cAnimStateComponent12SetSortOrderEa @0x7a5374
    auto SetSymbolHue(cHashedString, float); // _ZN19cAnimStateComponent12SetSymbolHueE13cHashedStringf @0x7a4fac
    auto UpdateFacing(); // _ZN19cAnimStateComponent12UpdateFacingEv @0x7a2954
    auto ClearOverride(cHashedString); // _ZN19cAnimStateComponent13ClearOverrideE13cHashedString @0x7a15b8
    auto MakeAABBDirty(); // _ZN19cAnimStateComponent13MakeAABBDirtyEv @0x7a1658
    auto OnAnimChanged(); // _ZN19cAnimStateComponent13OnAnimChangedEv @0x7a0308
    auto OverrideShade(float); // _ZN19cAnimStateComponent13OverrideShadeEf @0x7a4e9c
    auto PlayAnimation(cHashedString, bool); // _ZN19cAnimStateComponent13PlayAnimationE13cHashedStringb @0x7a24cc
    auto PushAnimation(cHashedString, bool); // _ZN19cAnimStateComponent13PushAnimationE13cHashedStringb @0x7a22f4
    auto SetBrightness(float); // _ZN19cAnimStateComponent13SetBrightnessEf @0x7a4b00
    auto SetMultColour(Colour); // _ZN19cAnimStateComponent13SetMultColourE6Colour @0x7a4864
    auto SetSaturation(float); // _ZN19cAnimStateComponent13SetSaturationEf @0x7a4a5c
    auto UseColourCube(bool); // _ZN19cAnimStateComponent13UseColourCubeEb @0x7a1b74
    auto ValidateBuild(cHashedString const&, int); // _ZN19cAnimStateComponent13ValidateBuildERK13cHashedStringi @0x7a0124
    auto ApplyAddColour(); // _ZN19cAnimStateComponent14ApplyAddColourEv @0x7a47f8
    auto BuildHasSymbol(cHashedString); // _ZN19cAnimStateComponent14BuildHasSymbolE13cHashedString @0x7a25a4
    auto GetHistoryData(lua_State*); // _ZN19cAnimStateComponent14GetHistoryDataEP9lua_State @0x7a7ce0
    auto SetFinalOffset(signed char); // _ZN19cAnimStateComponent14SetFinalOffsetEa @0x7a4368
    auto SetFloatParams(KleiMath::Vector3<float> const&); // _ZN19cAnimStateComponent14SetFloatParamsERKN8KleiMath7Vector3IfEE @0x7a58b0
    // [dropped: signature failed clang] auto SetOrientation(Orientation_Type, float); // _ZN19cAnimStateComponent14SetOrientationEN8AnimNode11Orientation4TypeEf @0x7a578c
    auto SetRayTestOnBB(bool); // _ZN19cAnimStateComponent14SetRayTestOnBBEb @0x7a57dc
    auto SetSymbolBloom(cHashedString); // _ZN19cAnimStateComponent14SetSymbolBloomE13cHashedString @0x7a51e4
    auto ApplyBrightness(); // _ZN19cAnimStateComponent15ApplyBrightnessEv @0x7a4b80
    auto ApplyMultColour(); // _ZN19cAnimStateComponent15ApplyMultColourEv @0x7a48a4
    auto ApplySaturation(); // _ZN19cAnimStateComponent15ApplySaturationEv @0x7a4adc
    auto AssignItemSkins(char const*, char const*, char const*, char const*, char const*, char const*); // _ZN19cAnimStateComponent15AssignItemSkinsEPKcS1_S1_S1_S1_S1_ @0x7a0a88
    auto MakeFacingDirty(); // _ZN19cAnimStateComponent15MakeFacingDirtyEv @0x7a22f0
    auto SetPercentFrame(cHashedString, float); // _ZN19cAnimStateComponent15SetPercentFrameE13cHashedStringf @0x7a3734
    auto SetSkinOverride(cHashedString, cHashedString, cHashedString, int); // _ZN19cAnimStateComponent15SetSkinOverrideE13cHashedStringS0_S0_i @0x7a07ac
    auto AddOverrideBuild(cHashedString); // _ZN19cAnimStateComponent16AddOverrideBuildE13cHashedString @0x7a1498
    auto ClearSymbolBloom(cHashedString); // _ZN19cAnimStateComponent16ClearSymbolBloomE13cHashedString @0x7a524c
    auto SetErosionParams(KleiMath::Vector3<float> const&); // _ZN19cAnimStateComponent16SetErosionParamsERKN8KleiMath7Vector3IfEE @0x7a5820
    auto SetHauntStrength(float); // _ZN19cAnimStateComponent16SetHauntStrengthEf @0x7a5674
    auto SetLightOverride(float); // _ZN19cAnimStateComponent16SetLightOverrideEf @0x7a549c
    auto SetOutlineColour(Colour); // _ZN19cAnimStateComponent16SetOutlineColourE6Colour @0x7a4754
    auto SetUILightParams(KleiMath::Vector4<float> const&); // _ZN19cAnimStateComponent16SetUILightParamsERKN8KleiMath7Vector4IfEE @0x7a1bac
    auto OverrideAddColour(Colour const*); // _ZN19cAnimStateComponent17OverrideAddColourEPK6Colour @0x7a4ba4
    auto SetSymbolExchange(cHashedString, cHashedString); // _ZN19cAnimStateComponent17SetSymbolExchangeE13cHashedStringS0_ @0x7a0958
    auto SetSymbolFollower(cAnimStateComponent const*, cHashedString const&, KleiMath::Vector3<float> const&, unsigned char, unsigned char); // _ZN19cAnimStateComponent17SetSymbolFollowerEPKS_RK13cHashedStringRKN8KleiMath7Vector3IfEEhh @0x7a7cc8
    auto UsePointFiltering(bool); // _ZN19cAnimStateComponent17UsePointFilteringEb @0x7a1b5c
    auto AnimateWhilePaused(bool); // _ZN19cAnimStateComponent18AnimateWhilePausedEb @0x7a7ca4
    auto ClearOverrideBuild(cHashedString); // _ZN19cAnimStateComponent18ClearOverrideBuildE13cHashedString @0x7a2650
    auto OverrideBrightness(float const*); // _ZN19cAnimStateComponent18OverrideBrightnessEPKf @0x7a4dec
    auto OverrideMultColour(Colour const*); // _ZN19cAnimStateComponent18OverrideMultColourEPK6Colour @0x7a4c50
    auto OverrideSaturation(float const*); // _ZN19cAnimStateComponent18OverrideSaturationEPKf @0x7a4d3c
    auto SetErosionParallax(float); // _ZN19cAnimStateComponent18SetErosionParallaxEf @0x7a56a4
    auto SetForceSinglePass(bool); // _ZN19cAnimStateComponent18SetForceSinglePassEb @0x7a1b68
    auto SetManualHitRegion(float, float, float, float); // _ZN19cAnimStateComponent18SetManualHitRegionEffff @0x7a56b0
    auto SetSymbolAddColour(cHashedString, Colour); // _ZN19cAnimStateComponent18SetSymbolAddColourE13cHashedString6Colour @0x7a4ec4
    auto UseHeadHatExchange(bool); // _ZN19cAnimStateComponent18UseHeadHatExchangeEb @0x7a0a68
    auto ClearSymbolFollower(cAnimStateComponent const*); // _ZN19cAnimStateComponent19ClearSymbolFollowerEPKS_ @0x7a7cd4
    auto SetDepthTestEnabled(bool); // _ZN19cAnimStateComponent19SetDepthTestEnabledEb @0x7a52f0
    auto SetOceanBlendParams(float); // _ZN19cAnimStateComponent19SetOceanBlendParamsEf @0x7a58a8
    auto SetSymbolBrightness(cHashedString, float); // _ZN19cAnimStateComponent19SetSymbolBrightnessE13cHashedStringf @0x7a50c8
    auto SetSymbolMultColour(cHashedString, Colour); // _ZN19cAnimStateComponent19SetSymbolMultColourE13cHashedString6Colour @0x7a4f38
    auto SetSymbolSaturation(cHashedString, float); // _ZN19cAnimStateComponent19SetSymbolSaturationE13cHashedStringf @0x7a5034
    auto ClearSymbolExchanges(); // _ZN19cAnimStateComponent20ClearSymbolExchangesEv @0x7a0a38
    auto SetBloomEffectHandle(char const*); // _ZN19cAnimStateComponent20SetBloomEffectHandleEPKc @0x7a54e0
    auto SetDepthWriteEnabled(bool); // _ZN19cAnimStateComponent20SetDepthWriteEnabledEb @0x7a5320
    auto ApplyBloomEffectHandle(cHashedString); // _ZN19cAnimStateComponent22ApplyBloomEffectHandleE13cHashedString @0x7a5588
    auto SetDefaultEffectHandle(char const*); // _ZN19cAnimStateComponent22SetDefaultEffectHandleEPKc @0x7a1904
    auto SetDeltaTimeMultiplier(float); // _ZN19cAnimStateComponent22SetDeltaTimeMultiplierEf @0x7a5800
    auto SetMultiSymbolExchange(cHashedString, cHashedString); // _ZN19cAnimStateComponent22SetMultiSymbolExchangeE13cHashedStringS0_ @0x7a09c8
    auto SetSymbolLightOverride(cHashedString, float); // _ZN19cAnimStateComponent22SetSymbolLightOverrideE13cHashedStringf @0x7a515c
    auto ClearAllOverrideSymbols(); // _ZN19cAnimStateComponent23ClearAllOverrideSymbolsEv @0x7a1624
    auto SetBankAndPlayAnimation(cHashedString, cHashedString, bool); // _ZN19cAnimStateComponent23SetBankAndPlayAnimationE13cHashedStringS0_b @0x7a253c
    auto ApplyDefaultEffectHandle(cHashedString); // _ZN19cAnimStateComponent24ApplyDefaultEffectHandleE13cHashedString @0x7a1a48
    auto ApplyDefaultEffectHandle(); // _ZN19cAnimStateComponent24ApplyDefaultEffectHandleEv @0x7a1b24
    auto HandleClientBuildOverrides(); // _ZN19cAnimStateComponent26HandleClientBuildOverridesEv @0x7a275c
    auto SetClientsideBuildOverride(cHashedString const&, cHashedString const&, cHashedString const&); // _ZN19cAnimStateComponent26SetClientsideBuildOverrideERK13cHashedStringS2_S2_ @0x7a7b5c
    auto SetWorldSpaceAmbientLightPos(KleiMath::Vector3<float> const&); // _ZN19cAnimStateComponent28SetWorldSpaceAmbientLightPosERKN8KleiMath7Vector3IfEE @0x7a1b8c
    auto SetClientsideBuildOverrideFlag(cHashedString const&, bool); // _ZN19cAnimStateComponent30SetClientsideBuildOverrideFlagERK13cHashedStringb @0x7a7a24
    auto Hide(cHashedString); // _ZN19cAnimStateComponent4HideE13cHashedString @0x7a2e4c
    auto Show(cHashedString); // _ZN19cAnimStateComponent4ShowE13cHashedString @0x7a3314
    auto SetHue(float); // _ZN19cAnimStateComponent6SetHueEf @0x7a49c4
    auto SetBank(cHashedString); // _ZN19cAnimStateComponent7SetBankE13cHashedString @0x7a2514
    auto SetSkin(cHashedString); // _ZN19cAnimStateComponent7SetSkinE13cHashedString @0x7a05e8
    auto SetTime(float); // _ZN19cAnimStateComponent7SetTimeEf @0x7a3608
    auto ApplyHue(); // _ZN19cAnimStateComponent8ApplyHueEv @0x7a4a38
    auto DoUpdate(float, bool); // _ZN19cAnimStateComponent8DoUpdateEfb @0x7a29b8
    auto GetScale(); // _ZN19cAnimStateComponent8GetScaleEv @0x7a577c
    auto SetBuild(cHashedString); // _ZN19cAnimStateComponent8SetBuildE13cHashedString @0x7a0294
    auto SetFrame(unsigned int); // _ZN19cAnimStateComponent8SetFrameEj @0x7a36a0
    // [dropped: signature failed clang] auto SetLayer(RenderLayer_Type); // _ZN19cAnimStateComponent8SetLayerEN11RenderLayer4TypeE @0x7a1bc8
    auto SetScale(KleiMath::Vector2<float>); // _ZN19cAnimStateComponent8SetScaleEN8KleiMath7Vector2IfEE @0x7a58cc
    auto DoSetTime(float); // _ZN19cAnimStateComponent9DoSetTimeEf @0x7a35f0
    auto SetPaused(bool); // _ZN19cAnimStateComponent9SetPausedEb @0x7a52b8
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct cDontStarveSim : public cSimulation {
    uint8_t pInputHandler[920]; // ctor: add x20,x19,#0x300; bl 0x00e96820 (DontStarveInputHandler ctor) — embedded handler 0x300..0x697; bytes 0x3c4..0x3cf zeroed by ctor
    DontStarveSystemService* pSystemService; // ctor 0x0076e070: str x8,[x19,#0x698] with x8=[game+0x2d0]; retypeJ-B: ctor 0x0076e070: str x8,[x19,#0x698] with x8=[game+0x2d0]; cGame+0x2d0 = pSystemService already retyped DontSt
    DontStarveGameService* pGameService; // ctor 0x0076e074: str x9,[x19,#0x6a0] with x9=[game+0x2d8] (phaseC cGame offsets); retypeJ-B: ctor 0x0076e074: str x9,[x19,#0x6a0] with x9=[game+0x2d8]; cGame+0x2d8 = pGameService already retyped DontStar
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cDontStarveSim(); // dtor D2 0x7743b8 / D0 next slot
    virtual __ret RegisterLuaComponents(); // _ZN14cDontStarveSim21RegisterLuaComponentsEv @0x774498
    virtual __ret SetDebugCameraTarget(KleiMath::Vector3<float> const&); // _ZN14cDontStarveSim20SetDebugCameraTargetERKN8KleiMath7Vector3IfEE @0x77487c
    virtual __ret SetDebugCameraRotation(float); // _ZN14cDontStarveSim22SetDebugCameraRotationEf @0x77486c
    virtual __ret GetInput(); // _ZN14cDontStarveSim8GetInputEv @0x77488c
    virtual __ret DoReset(); // _ZN14cDontStarveSim7DoResetEv @0x7746b4
    virtual __ret DoPostUpdate(); // _ZN14cDontStarveSim12DoPostUpdateEv @0x774794
    // secondary vtable group v0g1 @0xec6400 (offset-to-top -32, 3 slots — thunks; inherited)
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct ShadowEntityComponent : public cSerializableEntityComponent {
    float flSizeX; // SetSize 0x00801920 `ldr s2,[x0,#0x20]; str s0,[x0,#0x20]`; GetNew `str d0,[x20,#0x20]` (8B zero const 0xf8e658)
    float flSizeY; // SetSize `ldr s0,[x0,#0x24]; str s1,[x0,#0x24]`
    bool bEnabled; // GetNew `strh w10(1),[x20,#0x28]` (enabled=1, pristine=0); Serialize 0x00801980 `ldrb w8,[x0,#0x28]` gates Write0/Write1
    bool bPristine; // Serialize `ldrb w8,[x0,#0x29]` ORs into dirty base when pristine bit set
    uint8_t bFlags; // SetSize `ldrb/orr #2,#4; strb [x0,#0x2a]`; GetNew `strb wzr,[x20,#0x2a]`; Serialize uses [0x2a] as dirty mask
    uint8_t UNKNOWN_0x2b[5]; // pad to 8B alignment (pool stride 0x30)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~ShadowEntityComponent(); // dtor D2 0x779b8c / D0 next slot
    virtual __ret GetComponentID() const = 0; // __cxa_pure_virtual @0x100000; signature from sibling vtable __ret GetComponentID() const
    virtual __ret GetComponentName() const = 0; // __cxa_pure_virtual @0x100000; signature from sibling vtable __ret GetComponentName() const
    virtual __ret Serialize(BitStream&, bool); // _ZN21ShadowEntityComponent9SerializeERN6RakNet9BitStreamEb @0x801980
    virtual __ret Deserialize(BitStream&); // _ZN21ShadowEntityComponent11DeserializeERN6RakNet9BitStreamE @0x801a0c
    virtual __ret OnPostSerialize(); // _ZN21ShadowEntityComponent15OnPostSerializeEv @0x801aac
    virtual __ret SetPristine_Server(); // _ZN21ShadowEntityComponent18SetPristine_ServerEv @0x801ad0
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Enable(bool); // _ZN21ShadowEntityComponent6EnableEb @0x80195c
    auto SetSize(float, float); // _ZN21ShadowEntityComponent7SetSizeEff @0x801920
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct RoadBuilder { // polymorphic (vtable _ZTV11RoadBuilder @0xecc0b8); explicit pVtable dropped — implicit vptr
    NdkVector pVecControlPoints; // same stp ([0x08]=0) + 0x0082c098 stp xzr,xzr,[x0,#0x10]
    uint32_t nRoadCount; // ctor 0x0082c09c str w8(-1),[x0,#0x20]; OnBeginRoad reads @RoadManager+0xf8 = this+0x20
    uint8_t UNKNOWN_0x24[4]; // pad
    NdkVector pVecVisibility; // ctor 0x0082c0a0 stur q0,[x0,#0x28] (16B) + next stur
    NdkVector pVecGenerated; // ctor 0x0082c0ac stur q0,[x0,#0x48]; GenerateQuadTree reads vec @RoadManager+0x118 = this+0x40
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~RoadBuilder(); // dtor D2 0x82c0b8 / D0 next slot
    virtual __ret OnBeginRoad(); // _ZN11RoadBuilder11OnBeginRoadEv @0x82ec84
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto UpdateTileGrid(TileGrid&, TileGrid&, unsigned short, float, float, float, float); // _ZN11RoadBuilder14UpdateTileGridER8TileGridS1_tffff @0x82e038
    auto AddControlPoint(KleiMath::Vector2<float> const&); // _ZN11RoadBuilder15AddControlPointERKN8KleiMath7Vector2IfEE @0x82c280
    auto GenerateVertices(unsigned int, float, float, float, float, float, bool); // _ZN11RoadBuilder16GenerateVerticesEjfffffb @0x82c8a8
    auto AddSmoothedControlPoint(KleiMath::Vector2<float> const&); // _ZN11RoadBuilder23AddSmoothedControlPointERKN8KleiMath7Vector2IfEE @0x82c444
    auto BeginRoad(); // _ZN11RoadBuilder9BeginRoadEv @0x82c1bc
};

struct cDontStarveGame : public cGame {
    cBootScreen* pBootScreen; // ctor 0x0071bf0c: str xzr,[x19,#0x460]; vptr@0 = cDontStarveGame vtable, listener vptr @0xb8 (str x8,[x19,#0xb8]); retypeJ-D
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cDontStarveGame(); // dtor D2 0x71bfc0 / D0 next slot
    virtual __ret CreateSim(); // _ZN15cDontStarveGame9CreateSimEv @0x71c0d4
    virtual __ret DoGameSpecificInitialize(); // _ZN15cDontStarveGame24DoGameSpecificInitializeEv @0x71c128
    virtual __ret DoGameSpecificStartNewGame(); // _ZN15cDontStarveGame26DoGameSpecificStartNewGameEv @0x71c120
    // secondary vtable group v0g1 @0xec3f48 (offset-to-top -184, 3 slots — thunks; inherited)
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct EnvelopeComponent : public cEntityComponent {
    NdkVector vecEnvelopes; // ctor `stp q0,q0,[x19,#0x20]` 32B zero (24B vector + head of pSimulation zero); AddEnvelope 0x007b129c push_back uint32 envelope index (`*puVar3 = uVar5`, growth `operator_new(uVar1<<2)`); dtor 0x007b112c iterates uint elements + operator_delete(begin)
    cSimulation* pSimulation; // OnSetEntity 0x007b1434 stores entity+0xa0 at this+0x38 (via this[1].base of 0x38-sized old struct); retypeJ-D
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~EnvelopeComponent(); // dtor D2 0x7b112c / D0 next slot
    virtual __ret GetComponentID() const; // _ZNK17EnvelopeComponent14GetComponentIDEv @0x7b1444
    virtual __ret GetComponentName() const; // _ZNK17EnvelopeComponent16GetComponentNameEv @0x7b1450
    virtual __ret OnSetEntity(); // _ZN17EnvelopeComponent11OnSetEntityEv @0x7b1434
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto AddEnvelope(cHashedString const&, Envelope const*); // _ZN17EnvelopeComponent11AddEnvelopeERK13cHashedStringPK8Envelope @0x7b129c
    auto ComponentID(); // _ZN17EnvelopeComponent11ComponentIDEv @0x7b10e8
    auto RegisterLua(lua_State*); // _ZN17EnvelopeComponent11RegisterLuaEP9lua_State @0x7b14dc
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct GroundCreepEntity : public cSerializableEntityComponent {
    uint8_t nFlags; // baseline field; pool stride 0x28 = 0x20 base + 1 + 3pad + 4 exact fit
    uint8_t UNKNOWN_0x21[3]; // pad
    float fRadius; // baseline field; size fit
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~GroundCreepEntity(); // dtor D2 0x7b8e20 / D0 next slot
    virtual __ret GetComponentID() const; // _ZNK17GroundCreepEntity14GetComponentIDEv @0x7b8e44
    virtual __ret GetComponentName() const; // _ZNK17GroundCreepEntity16GetComponentNameEv @0x7b8e50
    virtual __ret Serialize(BitStream&, bool); // _ZN17GroundCreepEntity9SerializeERN6RakNet9BitStreamEb @0x7b8c74
    virtual __ret Deserialize(BitStream&); // _ZN17GroundCreepEntity11DeserializeERN6RakNet9BitStreamE @0x7b8d18
    virtual __ret OnPostSerialize(); // _ZN17GroundCreepEntity15OnPostSerializeEv @0x7b8e00
    virtual __ret SetPristine_Server(); // _ZN17GroundCreepEntity18SetPristine_ServerEv @0x7b8e10
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN17GroundCreepEntity11ComponentIDEv @0x7b8c68
    auto RegisterLua(lua_State*); // _ZN17GroundCreepEntity11RegisterLuaEP9lua_State @0x7b947c
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cTransformComponent : public cSerializableEntityComponent, public cTransformProvider { // secondary base cTransformProvider @+0x20 (thunks in its vtable group)
    // (secondary base subobject at +0x20 per RTTI typeinfo)
    cPhysicsComponent* pPhysicsComponent; // 2.3.1 ctor 0x803e54: stp x8,xzr,[x19,#0x20]; 0x806aac: ldr x0,[x19,#0x28]
    FollowerComponent* pFollowerComponent; // 2.3.1 ctor 0x803e60: stp xzr,x9,[x19,#0x30]; 0x8065dc: str x1,[x0,#0x30]
    float flLocalPosX; // 2.3.1 SetPosition 0x8043c8: ldp s1,s2,[x0,#0x38]
    float flLocalPosY; // 2.3.1 SetPosition 0x8043c8: ldp s1,s2,[x0,#0x38] high half
    float flLocalPosZ; // 2.3.1 SetPosition 0x8043d4: ldr s0,[x0,#0x40]; 0x804424: str w8,[x0,#0x40] (Vector3: no W)
    float flServerPosX; // 2.3.1 0x803e64/0x803e74 write X/Y/Z; getter 0x80730c returns this+0x44 (Vector3)
    float flServerPosY; // 2.3.1 0x803e64/0x803e74 write X/Y/Z @0x48
    float flServerPosZ; // 2.3.1 0x803e64/0x803e74 write X/Y/Z @0x4c
    float flWorldPosX; // 2.3.1 getter 0x807388 returns this+0x50; 0x804158/0x80415c write X/Y/Z (Vector3)
    float flWorldPosY; // 2.3.1 0x804158/0x80415c write X/Y/Z @0x54
    float flWorldPosZ; // 2.3.1 0x804158/0x80415c write X/Y/Z @0x58
    float flScaleX; // 2.3.1 0x80464c/0x80465c read, 0x8046ac/0x8046b0 write (Vector3)
    float flScaleY; // 2.3.1 0x80464c/0x80465c read @0x60
    float flScaleZ; // 2.3.1 0x80464c/0x80465c read @0x64
    float flServerScaleX; // 2.3.1 0x806278/0x806284 copy X/Y, 0x806270/0x80627c copy Z @0x68 (Vector3)
    float flServerScaleY; // 2.3.1 0x806278/0x806284 copy X/Y @0x6c
    float flServerScaleZ; // 2.3.1 0x806270/0x80627c copy Z @0x70
    float flRotation; // 2.3.1 SetRotation 0x804a00: str s8,[x19,#0x74]; Serialize 0x80564c: ldr s0,[x21,#0x74]
    float flServerRotation; // 2.3.1 SetPristine_Client 0x806268/0x806280/0x806288: radians @0x74 * 57.29578 -> degrees @0x78
    uint8_t matLocalTransform[64]; // 2.3.1 getter 0x80734c returns this+0x7c; UpdateTransform 0x803f24
    uint8_t matLocalTransformInverse[64]; // 2.3.1 getter 0x807354 returns this+0xbc
    uint8_t matWorldTransform[64]; // 2.3.1 getter 0x80735c returns this+0xfc
    uint8_t matWorldTransformInverse[64]; // 2.3.1 getter 0x807364 returns this+0x13c
    uint32_t nFacing; // 2.3.1 ctor 0x803e84/0x803e90 init low word @0x17c; UpdateFacing 0x804de0: str w8,[x19,#0x17c]
    uint32_t nEFacingModel; // 2.3.1 ctor 0x803e90 high word=4; SetFacingModel 0x804b28: str w1,[x19,#0x180]
    uint32_t nFacingModelOverride; // 2.3.1 ctor 0x803e88 writes -1 @0x184; SetFacingModel 0x804b10: str w1,[x19,#0x184]
    uint8_t bField_0x188; // 2.3.1 ctor 0x803e2c: strb wzr,[x19,#0x188]; semantics unresolved
    uint8_t pad_0x189[7];
    cTransformationHistory* pTransformHistory; // 2.3.1 ctor 0x803e5c: str xzr,[x19,#0x190]; dtor 0x805260: ldr x20,[x0,#0x190]
    cTransformationHistory* pPredictionHistory; // 2.3.1 ctor 0x803e34: stp xzr,xzr,[x19,#0x198]; 0x8069c4: ldr x0,[x0,#0x198]
    uint32_t nPredictionStep; // 2.3.1 0x806c28: str wzr,[x19,#0x1a0]; 0x806310: str w8 (semantics unverified)
    uint32_t nPredictionEnabled; // 2.3.1 0x806c8c: str w8,[x19,#0x1a4]; 0x806a4c: ldr w8,[x19,#0x1a4]
    uint16_t wPristineDirtyFlags; // 2.3.1 Serialize 0x805558: ldrh w8,[x0,#0x1a8]
    uint16_t wCurrentDirtyFlags; // 2.3.1 0x8043cc: ldrh w10,[x0,#0x1aa]; 0x804410: strh w8,[x0,#0x1aa]
    uint8_t pad_0x1ac[4]; // 2.3.1: unverified
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cTransformComponent(); // 2.3.1 dtor D2 0x805248 / D0 0x805358
    virtual __ret WallUpdate(float); // _ZN19cTransformComponent10WallUpdateEf @0x814ac4
    virtual __ret GetComponentID() const; // _ZNK19cTransformComponent14GetComponentIDEv @0x815894
    virtual __ret OnPrefabConstructorComplete(); // _ZN19cTransformComponent27OnPrefabConstructorCompleteEv @0x813954
    virtual __ret GetComponentName() const; // _ZNK19cTransformComponent16GetComponentNameEv @0x8158a0
    virtual __ret BuildDebugString(cStringBuilder&) const; // _ZNK19cTransformComponent16BuildDebugStringER14cStringBuilder @0x813c34
    virtual __ret DebugRender(DebugRenderer*, DebugRenderer*) const; // _ZNK19cTransformComponent11DebugRenderEP13DebugRendererS1_ @0x813d64
    virtual __ret OnWake(); // _ZN19cTransformComponent6OnWakeEv @0x812b48
    virtual __ret OnNewEntityParent(cEntity*); // _ZN19cTransformComponent17OnNewEntityParentEP7cEntity @0x812abc
    virtual __ret OnSetEntity(); // _ZN19cTransformComponent11OnSetEntityEv @0x8126a0
    virtual __ret Serialize(BitStream&, bool); // _ZN19cTransformComponent9SerializeERN6RakNet9BitStreamEb @0x813d68
    virtual __ret Deserialize(BitStream&); // _ZN19cTransformComponent11DeserializeERN6RakNet9BitStreamE @0x813fe8
    virtual __ret OnPostSerialize(); // _ZN19cTransformComponent15OnPostSerializeEv @0x8149dc
    virtual __ret SetPristine_Server(); // _ZN19cTransformComponent18SetPristine_ServerEv @0x814a20
    virtual __ret SetPristine_Client(); // _ZN19cTransformComponent18SetPristine_ClientEv @0x814a4c
    virtual __ret GetLocalTransform() const; // _ZNK19cTransformComponent17GetLocalTransformEv @0x8158ac
    virtual __ret GetLocalTransformInverse() const; // _ZNK19cTransformComponent24GetLocalTransformInverseEv @0x8158b4
    virtual __ret GetWorldTransform() const; // _ZNK19cTransformComponent17GetWorldTransformEv @0x8158bc
    virtual __ret GetWorldTransformInverse() const; // _ZNK19cTransformComponent24GetWorldTransformInverseEv @0x8158c4
    virtual __ret GetMaxScale() const; // _ZNK19cTransformComponent11GetMaxScaleEv @0x8158cc
    virtual __ret GetLocalPosition() const; // _ZNK19cTransformComponent16GetLocalPositionEv @0x8158e0
    virtual __ret GetWorldPosition() const; // _ZNK19cTransformComponent16GetWorldPositionEv @0x8158e8
    virtual __ret IsInHud() const; // _ZNK19cTransformComponent7IsInHudEv @0x8158f0
    virtual __ret IsInWorld() const; // _ZNK19cTransformComponent9IsInWorldEv @0x8158f8
    // secondary binary vtable group @0xfc5cf0 (offset-to-top -0x20, 11 slots -- thunks), pointed to by the explicit vptr of the cTransformProvider subobject @+0x20 (inherited group)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN19cTransformComponent11ComponentIDEv @0x8125f8
    auto RegisterLua(lua_State*); // _ZN19cTransformComponent11RegisterLuaEP9lua_State @0x816348
    auto SetFollower(FollowerComponent*); // _ZN19cTransformComponent11SetFollowerEP17FollowerComponent @0x814d8c
    auto SetPosition(KleiMath::Vector3<float> const&); // _ZN19cTransformComponent11SetPositionERKN8KleiMath7Vector3IfEE @0x812be0
    auto SetRotation(float, bool, bool); // _ZN19cTransformComponent11SetRotationEfbb @0x812f00
    auto SetFromProxy(cTransformComponent*); // _ZN19cTransformComponent12SetFromProxyEPS_ @0x814dd8
    auto GetHistoryData(lua_State*); // _ZN19cTransformComponent14GetHistoryDataEP9lua_State @0x8156d4
    auto OffsetPosition(KleiMath::Vector3<float> const&); // _ZN19cTransformComponent14OffsetPositionERKN8KleiMath7Vector3IfEE @0x812d9c
    auto SetIsOnPlatform(bool); // _ZN19cTransformComponent15SetIsOnPlatformEb @0x8156cc
    auto UpdateTransform(); // _ZN19cTransformComponent15UpdateTransformEv @0x8126d4
    auto FlattenPrediction(); // _ZN19cTransformComponent17FlattenPredictionEv @0x815190
    auto ResyncTransformation(); // _ZN19cTransformComponent20ResyncTransformationEv @0x814d78
    auto GetPredictionPosition(); // _ZN19cTransformComponent21GetPredictionPositionEv @0x815188
    auto PostPhysicsWallUpdate(float); // _ZN19cTransformComponent21PostPhysicsWallUpdateEf @0x8153ec
    auto EnableTransformHistory(bool); // _ZN19cTransformComponent22EnableTransformHistoryEb @0x81395c
    auto OnCameraRotationChange(); // _ZN19cTransformComponent22OnCameraRotationChangeEv @0x812b94
    auto SetInterpolateRotation(bool); // _ZN19cTransformComponent22SetInterpolateRotationEb @0x813a78
    auto EnableMovementPrediction(bool); // _ZN19cTransformComponent24EnableMovementPredictionEb @0x8151c8
    auto ClearTransformationHistory(); // _ZN19cTransformComponent26ClearTransformationHistoryEv @0x814d40
    auto ClearTransformationPrediction(); // _ZN19cTransformComponent29ClearTransformationPredictionEv @0x8144f0
    auto CancelTransformationPrediction(); // _ZN19cTransformComponent30CancelTransformationPredictionEv @0x8152d0
    auto SetPositionAndResetPhysicsBody(KleiMath::Vector3<float> const&); // _ZN19cTransformComponent30SetPositionAndResetPhysicsBodyERKN8KleiMath7Vector3IfEE @0x812cb8
    auto PushCancelMovementPredictionToLua(); // _ZN19cTransformComponent33PushCancelMovementPredictionToLuaEv @0x8153dc
    auto CheckTransformationPredictionHistory(KleiMath::Vector3<float> const&, bool); // _ZN19cTransformComponent36CheckTransformationPredictionHistoryERKN8KleiMath7Vector3IfEEb @0x81463c
    auto WallUpdateCheckTransformationPrediction(float); // _ZN19cTransformComponent39WallUpdateCheckTransformationPredictionEf @0x814cf0
    auto SetScale(KleiMath::Vector3<float> const&); // _ZN19cTransformComponent8SetScaleERKN8KleiMath7Vector3IfEE @0x812e88
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct VertexBufferManager : public FrameDelayedResourceManager {
    // data layout entirely in FrameDelayedResourceManager (0x08/0xb0 locks, 0x110 shutdown, 0x118 renderer; alloc 0x120 @0x9dd45c)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret GetResourceNameType() const; // _ZNK19VertexBufferManager19GetResourceNameTypeEv @0x9dd98c
    virtual __ret DoLoad(char const*, bool, bool, float); // _ZN19VertexBufferManager6DoLoadEPKcbbf @0x9dd998
    virtual ~VertexBufferManager(); // dtor D2 0x9ddbf8 / D0 next slot
};

struct AnimNode : public SceneGraphNode {
    uint8_t pad_0xb1[3]; // 2.3.1: base tail padding (SceneGraphNode dsize 0xb1..0xb7), reused; unverified (ctor does not touch)
    uint8_t pad_0xb4[4]; // 2.3.1: unverified (ctor does not touch)
    uint8_t pAnimFile_pBuild[16]; // 2.3.1 ctor 0x84a074: stp xzr,xzr,[x19,#0xb8]
    sBuild* pBuild; // 2.3.1 ctor 0x849f88: str xzr,[x19,#0xc8]; retypeJ-D
    uint32_t dwField_0xd0; // 2.3.1 ctor 0x849f90: str wzr,[x19,#0xd0]
    uint8_t qwRandSeed[8]; // 2.3.1 ctor 0x84a058/0x84a078: stur d0,[x19,#0xd4] from const 0x4c89b8
    uint32_t dwField_0xdc; // 2.3.1 ctor 0x84a070: str wzr,[x19,#0xdc]
    uint8_t flTime_flScaleX[8]; // 2.3.1 ctor 0x849f7c: str d0,[x19,#0xe0] (1.0/1.0 @0x849f68)
    uint32_t dwField_0xe8; // 2.3.1 ctor 0x849f94: str wzr,[x19,#0xe8]
    uint8_t bParam4[1]; // 2.3.1 ctor 0x849f78: strb w21,[x19,#0xec] (ctor param_4)
    uint8_t pad_0xed[3]; // 2.3.1: unverified
    uint32_t dwDefaultEffectHandle; // 2.3.1 SetDefaultEffectHandle 0x84b4f4: writes +0xf0 (renamed from flScaleY_etc)
    uint32_t dwBloomEffectHandle; // 2.3.1 SetBloomEffectHandle 0x84b504: writes +0xf4
    uint32_t dwEffectFallbackZ0; // 2.3.1 ctor 0x849f98: str w9,[x19,#0xf8] (-1)
    uint32_t dwEffectFallbackZN; // 2.3.1: unverified (no direct 0xfc write)
    NdkVector vecHiddenLayers; // 2.3.1 ctor 0x849fa4: stp xzr,xzr,[x19,#0x100]
    NdkTreeHead treeHiddenSymbols; // 2.3.1 ctor 0x849fac: stp xzr,x24,[x19,#0x110] (self=this+0x120)
    uint16_t wField_0x130; // 2.3.1 ctor 0x849fb0: strh wzr,[x19,#0x130]
    uint8_t bFlags_0x132[2]; // 2.3.1 ctor 0x849fb4: strb wzr,[x19,#0x132]; +0x133 width unverified // 2.3.1: unverified
    uint8_t colourTransform[24]; // 2.3.1 ctor 0x849fb8/0x849fbc: ColourTransform ctor at this+0x134
    uint8_t UNKNOWN_0x14c[56]; // 2.3.1: unverified (ctor does not touch 0x14c..0x183)
    uint32_t dwField_0x184; // 2.3.1 ctor 0x849fec: str w8,[x19,#0x184]
    uint32_t dwField_0x188; // 2.3.1 ctor 0x849fdc: str wzr,[x19,#0x188]
    float flRandTime; // 2.3.1 ctor 0x84a094/0x84a0a4: str s0,[x19,#0x18c]
    uint8_t qwField_0x190[8]; // 2.3.1 ctor 0x84a01c: str xzr,[x19,#0x190]
    uint8_t dwField_0x198; // 2.3.1 ctor 0x84a020: strb wzr,[x19,#0x198]; 1B (resized from 4B)
    uint8_t pad_0x199[3]; // 2.3.1: alignment
    uint32_t dwField_0x19c; // 2.3.1 ctor 0x849fe0: str wzr,[x19,#0x19c]
    uint8_t vZero1[12]; // 2.3.1 ctor 0x849ff4/0x84a00c: str x10,[x19,#0x1a0]; str w8,[x19,#0x1a8]
    uint8_t vZero2[12]; // 2.3.1 ctor 0x849ff8/0x84a004: str x10,[x11]; str w8,[x11,#0x8] (this+0x1ac)
    uint8_t UNKNOWN_0x1b8[16]; // 2.3.1 ctor 0x84a024: str q0,[x8] (this+0x1b8)
    uint8_t qwOverrideHandles[16]; // 2.3.1 ctor 0x84a098/0x84a0a0: stp x9,x9,[x8]; 4 x u32 cached @0x84d590/0x84d598/0x84d5a0/0x84d5a8 (resized from 8B)
    uint64_t qwField_0x1d8; // 2.3.1 ctor 0x84a044: str d0,[x19,#0x1d8]
    uint32_t dwField_0x1e0; // 2.3.1 ctor 0x84a050: str wzr,[x19,#0x1e0]
    uint8_t bFlag_0x1e4; // 2.3.1 ctor 0x84a04c: strb wzr,[x19,#0x1e4]; 1B (resized from 4B)
    uint8_t pad_0x1e5[3]; // 2.3.1: alignment
    uint8_t vZero3[8]; // 2.3.1 ctor 0x84a03c: str x8,[x19,#0x1e8]
    uint32_t dwField_0x1f0; // 2.3.1 ctor 0x84a05c: str w9,[x19,#0x1f0]
    uint8_t UNKNOWN_0x1f4[16]; // 2.3.1 ctor 0x84a054: str q0,[x11] (this+0x1f4)
    uint8_t bFlag_0x204[4]; // 2.3.1 ctor 0x84a060: strb wzr,[x19,#0x204]; first byte only // 2.3.1: unverified
    NdkTreeHead treeSymbolOverrides; // 2.3.1 ctor 0x84a064/0x84a068/0x84a06c: self-ref tree @0x208; dtor 0x84a148/0x84a15c
    // 2.3.1: sizeof fixed per adjudicate-size-G3 - no tail pad; alloc 0x220 and ctor last store 0x218 (+8 = 0x220), D0 dtor only touches the tree head at 0x208..0x21f
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret RendersAlpha() const; // _ZNK8AnimNode12RendersAlphaEv @0x7a7e8c
    virtual __ret ManualSortOrder() const; // _ZNK8AnimNode15ManualSortOrderEv @0x7a7e9c
    virtual ~AnimNode(); // dtor D2 0x8545c4 / D0 next slot
    virtual __ret GetPrototype() const; // _ZNK8AnimNode12GetPrototypeEv @0x7a7edc
    virtual __ret DoCacheForRender(KleiMath::Matrix4 const&, std::__ndk1::vector<TDataCacheSceneNode*, std::__ndk1::allocator<TDataCacheSceneNode*> >&) const; // slot 8 _ZNK8AnimNode16DoCacheForRenderERKN8KleiMath7Matrix4IfEERNSt6__ndk16vectorIPN14SceneGraphNode19TDataCacheSceneNodeENS5_9allocatorIS9_EEEE @0x84d190
    virtual __ret DrawCacheRender(GameRenderer*, TDataCacheBase const*, Camera const&, TRenderCache*, bool) const; // _ZNK8AnimNode15DrawCacheRenderEP12GameRendererPKN14SceneGraphNode14TDataCacheBaseERK6CameraP12TRenderCacheb @0x857af4
    virtual __ret CalculateAABB(KleiMath::Matrix4 const&, KleiMath::Matrix4 const&) const; // slot 13 _ZNK8AnimNode13CalculateAABBERKN8KleiMath7Matrix4IfEES4_ @0x84b50c
    virtual __ret SetSortWorldOffset(KleiMath::Vector3<float> const&); // _ZN8AnimNode18SetSortWorldOffsetERKN8KleiMath7Vector3IfEE @0x8580a4
    virtual __ret GetSortWorldOffset() const; // _ZNK8AnimNode18GetSortWorldOffsetEv @0x8580a8
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetHatOffset(KleiMath::Vector2<float> const&); // _ZN8AnimNode12SetHatOffsetERKN8KleiMath7Vector2IfEE @0x855d54
    auto SetSortOrder(signed char); // _ZN8AnimNode12SetSortOrderEa @0x7a541c
    auto SetSymbolHue(cHashedString, unsigned short); // _ZN8AnimNode12SetSymbolHueE13cHashedStringt @0x855678
    auto SetHauntStrength(float); // _ZN8AnimNode16SetHauntStrengthEf @0x85598c
    auto SetSymbolExchange(cHashedString, cHashedString); // _ZN8AnimNode17SetSymbolExchangeE13cHashedStringS0_ @0x855cb0
    auto SetSymbolFollower(AnimNode*, cHashedString const&, KleiMath::Vector3<float> const&, unsigned char, unsigned char); // _ZN8AnimNode17SetSymbolFollowerEPS_RK13cHashedStringRKN8KleiMath7Vector3IfEEhh @0x857b7c
    auto SetSymbolAddColour(cHashedString, Colour); // _ZN8AnimNode18SetSymbolAddColourE13cHashedString6Colour @0x855460
    auto ClearSymbolFollower(AnimNode*); // _ZN8AnimNode19ClearSymbolFollowerEPS_ @0x857e6c
    auto SetOceanBlendParams(float); // _ZN8AnimNode19SetOceanBlendParamsEf @0x857b6c
    auto SetSymbolBrightness(cHashedString, unsigned short); // _ZN8AnimNode19SetSymbolBrightnessE13cHashedStringt @0x855880
    auto SetSymbolMultColour(cHashedString, Colour); // _ZN8AnimNode19SetSymbolMultColourE13cHashedString6Colour @0x85556c
    auto SetSymbolSaturation(cHashedString, unsigned short); // _ZN8AnimNode19SetSymbolSaturationE13cHashedStringt @0x85577c
    auto ClearSymbolExchanges(); // _ZN8AnimNode20ClearSymbolExchangesEv @0x8545b8
    auto SetBloomEffectHandle(unsigned int); // _ZN8AnimNode20SetBloomEffectHandleEj @0x855994
    auto SetDefaultEffectHandle(unsigned int); // _ZN8AnimNode22SetDefaultEffectHandleEj @0x855984
    auto SetMultiSymbolExchange(cHashedString, cHashedString); // _ZN8AnimNode22SetMultiSymbolExchangeE13cHashedStringS0_ @0x855cd4
    auto SetSymbolBloomOverride(cHashedString); // _ZN8AnimNode22SetSymbolBloomOverrideE13cHashedString @0x855314
    auto SetSymbolBuildOverride(cHashedString, cHashedString, cHashedString); // _ZN8AnimNode22SetSymbolBuildOverrideE13cHashedStringS0_S0_ @0x8551e8
    auto SetSymbolLightOverride(cHashedString, unsigned char); // _ZN8AnimNode22SetSymbolLightOverrideE13cHashedStringh @0x855394
    auto SetSymbolHiddenOverride(cHashedString); // _ZN8AnimNode23SetSymbolHiddenOverrideE13cHashedString @0x8552a0
    auto GetOverrideBuildForSymbol(cHashedString, unsigned int, sBuild const*, sSymbolOverrides const*, sBuild const**, sBuildSymbolFrame const**); // _ZN8AnimNode25GetOverrideBuildForSymbolE13cHashedStringjPK6sBuildPKNS_16sSymbolOverridesEPS3_PPK17sBuildSymbolFrame @0x854ac0
    // [dropped: signature failed clang] auto GetOverrideBuildForSymbol(cHashedString, unsigned int, sBuild const*, std::__ndk1::map<cHashedString, sSymbolOverrides, std::__ndk1::less<cHashedString>, std::__ndk1::allocator<std::__ndk1::pair<cHashedString const, sSymbolOverrides> > > const&, sBuild const**, sBuildSymbolFrame const**); // _ZN8AnimNode25GetOverrideBuildForSymbolE13cHashedStringjPK6sBuildRKNSt6__ndk13mapIS0_NS_16sSymbolOverridesENS4_4lessIS0_EENS4_9allocatorINS4_4pairIKS0_S6_EEEEEEPS3_PPK17sBuildSymbolFrame @0x8549ac
    auto ClearAllSymbolBuildOverrides(); // _ZN8AnimNode28ClearAllSymbolBuildOverridesEv @0x855070
};

struct AnimationFile {
    cStdString filename; // LoadFile: basic_string::assign(this, param_4); SSO reads; dtor 0x008f25bc (*this&1 check, delete *(this+0x10))
    sAnim* pAnims; // LoadFile: *(ulong**)(this+0x18)=new[](numAnims*0x90+8) sAnim array; DoLoad/dtor iterate at 0x90 stride; retypeJ-B: hint: LoadFile *(ulong**)(this+0x18)=new[](numAnims*0x90+8) sAnim array; DoLoad/dtor iterate at 0x90 stride ==
    uint32_t dwNumAnims; // LoadFile: *(this+0x20)=ReadUInt; DoLoad loop bound *(int*)(this+0x20)
    uint32_t dwNumFrames; // LoadFile: *(this+0x24)=ReadUInt (semantic prior from baseline order; LOW)
    uint32_t dwNumAnimElems; // LoadFile: *(this+0x28)=ReadUInt; uVar34=*(this+0x28) allocates shared InternalFrameElement array (0x24/elem)
    uint32_t UNKNOWN_0x2c; // not zeroed by ctor (gap between stur q0@0x1c and str xzr@0x30); no access
    sBuild* pBuild; // LoadFile build path: *(this+0x30)=new(0x90) sBuild; DoLoad/dtor read sBuild* at +0x30; retypeJ-B
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto LoadDynamicTextures(Renderer*); // _ZN13AnimationFile19LoadDynamicTexturesEP8Renderer @0x8f5868
    auto CreateBuildFromAtlas(GameRenderer*, char const*, float); // _ZN13AnimationFile20CreateBuildFromAtlasEP12GameRendererPKcf @0x8f7b60
    auto LoadFile(Renderer*, AnimManager*, char const*, bool, bool); // _ZN13AnimationFile8LoadFileEP8RendererP11AnimManagerPKcbb @0x8f26d4
};

struct VertexDescriptionManager : public FrameDelayedResourceManager {
    // data layout entirely in FrameDelayedResourceManager (alloc 0x120 @0x9dd4bc)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret GetResourceNameType() const; // _ZNK24VertexDescriptionManager19GetResourceNameTypeEv @0x9e7440
    virtual __ret DoLoad(char const*, bool, bool, float); // _ZN24VertexDescriptionManager6DoLoadEPKcbbf @0x9e7438
    virtual ~VertexDescriptionManager(); // dtor D2 0x9e744c / D0 next slot
};

struct AnimManager : public cResourceManager {
    uint8_t UNKNOWN_0x38[0x70]; // 0x38..0xa7; 2.3.1: unverified; resource-container region (vecAnims/strName/bankMap/buildMap) offsets unresolved; criticalSection@0x08 comes from cResourceManager (ctor 0x8ed044..0x8ed058)
    Renderer* pRenderer; // 2.3.1 ctor 0x8ed09c: str x20,[x19,#0xa8]; dtor 0x8ed188 reads same
    uint8_t UNKNOWN_0xb0[0x48]; // 2.3.1: unverified; dtor 0x8ed210/0x8ed220 free containers starting +0xc8/+0xe0
    uint32_t dwShader_anim; // 2.3.1 Initialize 0x8ed384: str w0,[x19,#0xf8] ("shaders/anim.ksh"; 1.1.28 0x8f615c same offset)
    uint32_t dwShader_anim_fade; // 2.3.1 Initialize 0x8ed3b8: writes +0xfc (1.1.28 0x8f6190 same offset)
    uint32_t dwShader_anim_haunted; // 2.3.1 Initialize 0x8ed3ec/0x8ed444: writes +0x100 (1.1.28 0x8f61c4 same offset)
    uint32_t dwShader_bloom; // 2.3.1 Initialize 0x8ed478/0x8ed4d0: writes +0x104 (1.1.28 0x8f6250 same offset)
    uint32_t dwShader_fade_haunted; // 2.3.1 Initialize 0x8ed504/0x8ed55c: writes +0x108 (1.1.28 0x8f62dc same offset)
    uint32_t shaderHolo; // 2.3.1 Initialize 0x8ed56c/0x8ed590: writes +0x10c ("shaders/anim_holo.ksh"; 1.1.28 0x8f6368 same offset)
    uint32_t dwVertexDesc; // 2.3.1 Initialize 0x8ed348/0x8ed350: writes +0x110 (1.1.28 0x8f6128 same offset)
    uint32_t dwErosionTexture; // 2.3.1 SetErosionTexture 0x8ee854/0x8ee864: writes +0x114 (1.1.28 0x8f762c same offset)
    uint32_t dwField_0xbc; // 2.3.1 SetHoloTexture 0x8ee948/0x8ee958: writes +0x118 (1.1.28 0x8f7720 same offset)
    uint32_t transTexture; // 2.3.1 Initialize 0x8ed608/0x8ed610: writes +0x11c; GetTransTexture 0x8ec810 reads (1.1.28 0x8f63e8 same offset)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret GetResourceNameType() const; // _ZNK11AnimManager19GetResourceNameTypeEv @0x8f876c
    virtual __ret DoLoad(char const*, bool, bool, float); // _ZN11AnimManager6DoLoadEPKcbbf @0x8f6724
    virtual __ret DoUnload(unsigned int); // _ZN11AnimManager8DoUnloadEj @0x8f7314
    virtual ~AnimManager(); // dtor D2 0x8f5f44 / D0 next slot
    virtual __ret Reload(unsigned int, bool, bool, float); // _ZN11AnimManager6ReloadEjbbf @0x8f8600
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Initialize(); // _ZN11AnimManager10InitializeEv @0x8f60d0
    auto UnloadData(AnimationFile*); // _ZN11AnimManager10UnloadDataEP13AnimationFile @0x8f6d54
    auto SetHoloTexture(char const*); // _ZN11AnimManager14SetHoloTextureEPKc @0x8f76a8
    auto GetTransTexture(); // _ZN11AnimManager15GetTransTextureEv @0x8f51b8
    auto SetErosionTexture(char const*); // _ZN11AnimManager17SetErosionTextureEPKc @0x8f75b4
    auto CreateBuildFromAtlas(char const*, float); // _ZN11AnimManager20CreateBuildFromAtlasEPKcf @0x8f779c
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct sBuild {
    AnimationFile* pParent; // LoadFile 0x008f26d4: *puVar25 = param_1 (AnimationFile*); retypeJ-B
    cStdString dwName; // LoadFile: cap@+8/size@+0x10/data@+0x18 stores from ReadString; dtor 0x008fbb78 ldrb w8,[x19,#0x8] SSO check + delete [0x18]
    NdkVector pTexturesVec; // LoadFile: reserve@+0x20, push_back end@+0x28/cap@+0x30 (vector<string>); dtor iterates 0x18-byte strings w/ SSO check at -0x18
    NdkVector pTextureHandles; // LoadFile tail: begin@+0x38/end@+0x40/cap@+0x48, u32 elements (operator_new(count<<2)); dtor: [0x38]->[0x40], delete begin, no element dtors
    void* pSymbols; // LoadFile: *(build+0x50) = operator_new(numSymbols*0x18), 0x18-byte symbol elements {hash@0,framesPtr@8,count@0x10}
    sBuildSymbolFrame* pSymbolFrames; // LoadFile: *(build+0x58) = operator_new[](count*0x28+8) with count header at -8; dtor delete(x-8); retypeJ-B: LoadFile 0x008f26d4 region: *(build+0x50+8)=operator_new[](count*0x28+8); element stride 0x28 == sizeof(sBuild
    uint32_t dwVbHandle; // init 0xffffffff qword store [0x60] in LoadFile ctor block (puVar25[0xc]=0xffffffffffffffff)
    uint32_t dwVbHandle2; // init -1; LoadFile: *(build+100)=Renderer::CreateVB(...) result
    void* pVertexData; // dtor 0x008fbb78: delete [0x68]; CreateAlphaVB(psVar48,...) @LoadFile
    void* pVertexData2; // LoadFile: *(build+0x70)=operator_new(uVar17*0x18) alpha vertex array; dtor delete [0x70]
    uint32_t dwNumVerts; // LoadFile: cReader::SkipBytes(*(int*)(build+0x78)*0x18)
    uint32_t dwNumVerts2; // LoadFile: *(uint*)(build+0x7c)=ReadUInt; used as alpha vert count (alloc + CreateVB count)
    uint32_t dwNumSymbols; // LoadFile: *(build+0x80)=ReadUInt; symbol loop bound + symbols array count (x0x18)
    uint32_t dwNumSymbolFrames; // LoadFile: *(build+0x84)=ReadUInt; frames array count (x0x28)
    bool fTexturesLoaded; // LoadFile texture tail: *(undefined1*)(build+0x88)=1; init *(u8*)(puVar25+0x88)=0
    uint8_t UNKNOWN_0x89[7]; // tail pad to new(0x90) size; no observed access
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto CreateAlphaVB(Renderer*, int, char const*); // _ZN6sBuild13CreateAlphaVBEP8RendereriPKc @0x8fbd0c
    auto SetAlphaVerts(int, char const*); // _ZN6sBuild13SetAlphaVertsEiPKc @0x8f50d0
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct TDataCacheSceneNode : public TDataCacheBase {
    SceneGraphNode* pOwner; // common base shape: every concrete cache ctor does strh 0xffff,[x0,#8] then full owner ptr store @+8 (AnimNode ctor @0x00857770 strh w8,[x0,#0x8] / ldr x8,[x8]; str x8,[x19,#0x8]); retypeJ-B: remaining-e-tdatacache.md §缓存对象通用头部: pOwner = owning node (DoCacheForRender this), DrawCacheRender dispatches 
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret DrawCacheRender(GameRenderer*, Camera const&, TRenderCache*) const = 0; // __cxa_pure_virtual @0x100000; signature from sibling vtable __ret DrawCacheRender(GameRenderer*, Camera const&, TRenderCache*) const
    virtual ~TDataCacheSceneNode(); // dtor D2 0x7c4ca0 / D0 next slot
};

struct TDataCacheMapComponent : public TDataCacheSceneNode {
    uint8_t pad_0x10[16]; // 2.3.1 ctor 0x7b5bc4: +0x10..+0x1f hold vcall result + host+0x70; Matrix4 begins 0x20
    Matrix4 matrix; // 2.3.1 ctor 0x7b5bc4: rows at +0x20/+0x30/+0x40/+0x50 (64B); same as 1.1.28 0x7c4a18
    uint64_t qwField_60; // 2.3.1 ctor 0x7b5bcc: str q0,[x19,#0x60] (host+0x1d8)
    uint64_t qwField_68; // 2.3.1 ctor 0x7b5bcc: high half (host+0x1e0)
    uint64_t qwField_70; // 2.3.1 ctor 0x7b5bd8: str q0,[x19,#0x70] (host+0x1e8)
    uint64_t qwField_78; // 2.3.1 ctor 0x7b5bd8: high half
    uint64_t qwField_80; // 2.3.1 ctor 0x7b5be0: str q0,[x19,#0x80] (host+0x1f8)
    uint64_t qwField_88; // 2.3.1 ctor 0x7b5be0: high half
    uint64_t qwField_90; // 2.3.1 ctor 0x7b5be8: str x8,[x19,#0x90] (host+0x1a0)
    void* pMapComponentBase_98; // 2.3.1 ctor 0x7b5b84: stp x9,x10,[x19,#0x98] (host+0x170); retypeJ-revoke: MapComponentBase*
    NdkTreeHead* pHostField_a0; // 2.3.1 ctor 0x7b5b84: second half (host+0x158); retypeJ-B: interior ptr to mapTileCountTree
    uint64_t qwField_a8; // 2.3.1 ctor 0x7b5bec/0x7b5bf0: copies host+0x230..0x23f
    void* pField_b0; // 2.3.1 ctor 0x7b5bf0: high half (host+0x238)
    void* pOwner2_b8; // 2.3.1 ctor 0x7b5bfc: stp x9,x8,[x19,#0xb8] (host+0x240)
    uint64_t qwField_c0; // 2.3.1 ctor 0x7b5bfc: second half (host+0x1a8)
    uint32_t dwField_c8; // 2.3.1 ctor 0x7b5c44: str s0,[x19,#0xc8] (float, host+0x260)
    uint32_t nPassIndex_cc; // 2.3.1 ctor 0x7b5b8c: str w21,[x19,#0xcc] (param_4)
    uint8_t abField_d0[8]; // 2.3.1 ctor 0x7b5b78: str xzr,[x1,#0xd0]! (x1=this)
    uint8_t UNKNOWN_0xd8[16]; // 2.3.1 ctor 0x7b5b64/0x7b5b68: str xzr,[x19,#0xd8]; strb wzr,[x19,#0xe0]
    uint64_t qwField_e8; // 2.3.1 ctor 0x7b5c38: stp x8,x9,[x19,#0xe8] (host+0x150)
    void* pVecTilesCap_f0; // 2.3.1 ctor 0x7b5c38: second half (host+0x130)
    uint8_t abFlags_f8[8]; // 2.3.1 ctor 0x7b5c3c: str x10,[x19,#0xf8] (host+0x138)
    void* pField_100; // 2.3.1 ctor 0x7b5b9c: stp x9,x20,[x19,#0x100] (host+0x1b0)
    MapComponent* pMapComponent_108; // 2.3.1 ctor 0x7b5b9c: second half (host, MapComponent* param_2); retypeJ-B
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret DrawCacheRender(GameRenderer*, Camera const&, TRenderCache*) const; // _ZNK22TDataCacheMapComponent15DrawCacheRenderEP12GameRendererRK6CameraP12TRenderCache @0x7c4660
    virtual ~TDataCacheMapComponent(); // dtor D2 0x7c4b78 / D0 next slot
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct CommandBuffer {
    uint8_t vecCmd0[24]; // ctor 0x009da684: stp q0,q0 @0x10 + str q0 @0 — vector begin/end/cap
    uint8_t vecCmd1[24]; // vector @0x18
    uint32_t dwField_0x30; // str wzr
    uint32_t dwField_0x34; // str wzr
    uint64_t qwField_0x38; // str d0 -0x100000000
    uint8_t qwSelfRegion[16]; // stp x19(self),xzr
    Mutex mutex; // Mutex ctor @0x50
    uint8_t pad_0x80[8];
    uint32_t dwField_0x88; // str wzr
    uint32_t dwCapacity; // str w23 (param)
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct WallStencilBuffer : public cEventListener<SystemEvent> {
    Renderer* pRenderer; // ctor: stp xzr,x1,[x0,#0x18] -> [0x20]=GameRenderer* param_2; dtor reads renderer+0x1a8/0x1b0/0x1b8/0x1c8/0x1d0 managers through it; retypeJ-D
    uint32_t dwDepthTextureHandle; // ctor: str d0(-1) @0x28; dtor TextureManager::Release(renderer+0x1a8, [this+0x28])
    uint32_t dwRenderTargetHandle; // ctor -1 @0x2c; dtor FDRM<RenderTarget>::Release(renderer+0x1d0, [this+0x2c])
    uint32_t dwVBHandle; // ctor tail @0x00853b34: str w0,[x19,#0x30] = Renderer::CreateVB(...) result
    uint32_t dwVertDescHandle; // ctor @0x00853b80: str w0,[x19,#0x34] = cResourceManager<VertexDescription>::Add(renderer+0x1b0)
    uint32_t dwEffectHandle_depth; // ctor @0x00853bb0: str w0,[x19,#0x38], loaded 'shaders/render_depth.ksh' via renderer+0x1c8 vtable+0x40
    uint32_t dwEffectHandle_tri; // ctor @0x00853bdc: str w0,[x19,#0x3c], 'shaders/debug_tri.ksh'
    cEventDispatcher* pDispatcher; // ctor: str x2,[x0,#0x40]; cEventDispatcher<SystemEvent>::RegisterListener(param_3,this,1); retypeJ-A: ctor WallStencilBuffer(GameRenderer*, cEventDispatcher<SystemEvent>*) (dynsym @0x00853544 ctor disasm); commen
    bool bRenderEnabled; // ctor: strb wzr,[x0,#0x48]
    uint8_t UNKNOWN_0x49[7]; // tail padding to new(0x50) allocation size
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~WallStencilBuffer(); // dtor D2 0x853e24 / D0 next slot
    virtual __ret HandleEvent(SystemEvent const&); // _ZN17WallStencilBuffer11HandleEventERK11SystemEvent @0x8542ec
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto CreateResources(); // _ZN17WallStencilBuffer15CreateResourcesEv @0x853d04
    auto RenderToTexture(cCameraInfo const&, KleiMath::Vector3<float> const&); // _ZN17WallStencilBuffer15RenderToTextureERK11cCameraInfoRKN8KleiMath7Vector3IfEE @0x854008
    auto DestroyResources(); // _ZN17WallStencilBuffer16DestroyResourcesEv @0x853f88
    auto SetEffect(char const*); // _ZN17WallStencilBuffer9SetEffectEPKc @0x8541f8
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct TDataCacheVideoNode : public TDataCacheSceneNode {
    uint8_t pad_0x10[16]; // 2.3.1 ctor 0x856844: +0x10..+0x1f hold vcall result + host+0x70; Matrix4 begins 0x20
    Matrix4 matrix; // 2.3.1 ctor 0x856844: rows at +0x20/+0x30/+0x40/+0x50 (64B); same as 1.1.28 0x860258
    uint8_t flSizeXY[8]; // 2.3.1 ctor 0x856850: str d0,[x19,#0x60] (host+0xc8)
    uint32_t dwEffectHandle; // 2.3.1 ctor 0x856858: str x8,[x19,#0x68] (host+0xc0)
    uint32_t dwTint; // 2.3.1 ctor 0x856858: high half (0x6c)
    uint32_t nFrameW; // 2.3.1 ctor: reads host+0xb4; slot the 1.1.28 hpp called dwField_70 // 2.3.1: unverified
    uint32_t nFrameH; // 2.3.1 ctor: reads host+0xd0; slot the 1.1.28 hpp called dwTint2_74 // 2.3.1: unverified
    uint32_t dwTexY; // 2.3.1 ctor 0x856870: str d0,[x19,#0x78] (host+0x110)
    uint32_t dwTexU; // 2.3.1 ctor 0x856870: high half (0x7c)
    uint32_t dwTexV; // 2.3.1 DoCacheForRender 0x8566a8/0x8566ac: CacheVideoFrame result @0x80
    bool fUseTransTex; // 2.3.1 DoCacheForRender 0x8566ac: byte @0x84 of CacheVideoFrame result
    uint8_t pad_0x85[3]; // 2.3.1: unverified (same 8B result write covers 0x85..0x87)
    uint64_t qwField_88; // 2.3.1 ctor 0x856878: str d0,[x19,#0x88] (host+0x150)
    uint32_t dwField_90; // 2.3.1 ctor 0x856880: str w8,[x19,#0x90] (host+0x158)
    bool bField_94; // 2.3.1 ctor 0x8568a0: strb w8,[x19,#0x94] (host+0x15c || host+0xd4==1)
    uint8_t pad_0x95[3]; // 2.3.1: unverified (alloc 0x98 @0x856684)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret DrawCacheRender(GameRenderer*, Camera const&, TRenderCache*) const; // _ZNK19TDataCacheVideoNode15DrawCacheRenderEP12GameRendererRK6CameraP12TRenderCache @0x860318
    virtual ~TDataCacheVideoNode(); // dtor D2 0x861070 / D0 next slot
};

struct TDataCacheImageNode : public TDataCacheSceneNode {
    uint8_t pad_0x10[16]; // 2.3.1 ctor 0x850d24: +0x10..+0x1f hold vcall result + host+0x70; Matrix4 begins 0x20
    Matrix4 matrix; // 2.3.1 ctor 0x850d24: rows at +0x20/+0x30/+0x40/+0x50 (64B); same as 1.1.28 0x85afcc
    uint32_t dwField_60; // 2.3.1 ctor 0x850d1c: stp w8,w9,[x19,#0x60] (host+0xb4 / host+0xcc)
    uint32_t dwField_64; // 2.3.1 ctor 0x850d1c: high word
    uint64_t qwField_68; // 2.3.1 ctor 0x850d34: str d0,[x19,#0x68] (host+0xe4)
    uint64_t qwField_70; // 2.3.1 ctor 0x850d3c: str x8,[x19,#0x70] (host+0xdc)
    uint32_t dwField_78; // 2.3.1 ctor 0x850d44: str w8,[x19,#0x78] (host+0xb8)
    uint8_t qwField_7c[8]; // 2.3.1 ctor 0x850d54: stur x9,[x19,#0x7c] (host+0xf0)
    uint32_t dwField_84; // 2.3.1 ctor 0x850d50: str w8,[x19,#0x84] (host+0xf8)
    uint64_t qwField_88; // 2.3.1 ctor 0x850d60: str x8,[x19,#0x88] (host+0xc0)
    uint32_t dwField_90; // 2.3.1 ctor 0x850d64: str w9,[x19,#0x90] (host+0xd0)
    uint8_t qwField_94[8]; // 2.3.1 ctor 0x850d70: stur x8,[x19,#0x94] (host+0x108)
    uint32_t dwField_9c; // 2.3.1 ctor 0x850d78: str w8,[x19,#0x9c] (host+0xc8)
    uint16_t wField_a0; // 2.3.1 ctor 0x850d80: strh w8,[x19,#0xa0] (host+0x130)
    uint8_t UNKNOWN_0xa2[2]; // 2.3.1: unverified (0xa2/0xa3 no write)
    uint8_t qwField_a4[8]; // 2.3.1 ctor 0x850d88: stur q0,[x19,#0xa4] (host+0x110 16B, covers 0xa4..0xb3)
    uint8_t qwField_ac[8]; // 2.3.1 ctor 0x850d88: high half of 0xa4 block
    uint8_t qwField_b4[8]; // 2.3.1 ctor 0x850d90: stur q0,[x19,#0xb4] (host+0x120 16B, covers 0xb4..0xc3)
    uint8_t qwField_bc[8]; // 2.3.1 ctor 0x850d90: high half of 0xb4 block
    uint8_t bField_c4; // 2.3.1 ctor 0x850d98: strb w8,[x19,#0xc4] (host+0x132)
    uint8_t UNKNOWN_0xc5[3]; // 2.3.1: unverified (no write)
    void* pField_c8; // 2.3.1 ctor 0x850da8: str x9,[x19,#0xc8] (host+0x134)
    uint32_t dwField_d0; // 2.3.1 ctor 0x850da4: str w8,[x19,#0xd0] (host+0x13c)
    uint8_t qwField_d4[8]; // 2.3.1 ctor 0x850db4: stur x8,[x19,#0xd4] (host+0xfc)
    uint32_t dwField_dc; // 2.3.1 ctor 0x850db8: str w9,[x19,#0xdc] (host+0x104)
    uint32_t dwTint; // 2.3.1 ctor 0x850ce8/0x850dc0: 0xff000000 then host+0xec
    uint8_t UNKNOWN_0xe4[4]; // 2.3.1: unverified (ctor does not touch; alloc 0xe8)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret DrawCacheRender(GameRenderer*, Camera const&, TRenderCache*) const; // _ZNK19TDataCacheImageNode15DrawCacheRenderEP12GameRendererRK6CameraP12TRenderCache @0x85a8bc
    virtual ~TDataCacheImageNode(); // dtor D2 0x85b0cc / D0 next slot
};

struct TDataCacheAnimNode : public TDataCacheSceneNode {
    uint8_t pad_0x10[16]; // 2.3.1 ctor 0x84d3c8: +0x10..+0x1f hold vcall result + host+0x70; Matrix4 begins 0x20
    Matrix4 matrix; // 2.3.1 ctor 0x84d3c8: rows at +0x20/+0x30/+0x40/+0x50 (64B); same as 1.1.28 0x857858
    sBuild* pBuild; // 2.3.1 ctor 0x84d3cc/0x84d3d0: str x8,[x19,#0x60] (host+0xe0); retypeJ-D
    float flFinalOffsetX; // 2.3.1 ctor 0x84d3e4: stp w8,w9,[x19,#0x68] (host+0xd4)
    float flFinalOffsetY; // 2.3.1 ctor 0x84d3e4: host+0x190 (0x6c)
    float flFinalOffsetZ; // 2.3.1 ctor 0x84d3e8: str s0,[x19,#0x70] (host+0x194)
    uint8_t bField_74; // 2.3.1 ctor 0x84d3ec: strb w10,[x19,#0x74] (host+0x198)
    uint8_t UNKNOWN_0x75[3]; // 2.3.1: unverified (no write)
    float flField_78; // 2.3.1 ctor 0x84d408/0x84d40c: str s0,[x19,#0x78] (host+0x19c)
    uint8_t qwField_7c[8]; // 2.3.1 ctor 0x84d404: stur x9,[x19,#0x7c] (host+0x1a0)
    uint32_t dwField_84; // 2.3.1 ctor 0x84d3fc: str w8,[x19,#0x84] (host+0x1a8)
    uint64_t qwField_88; // 2.3.1 ctor 0x84d41c: str x8,[x19,#0x88] (host+0x1ac)
    uint32_t dwField_90; // 2.3.1 ctor 0x84d418: str w9,[x19,#0x90] (host+0x1b4)
    uint8_t abField_94[16]; // 2.3.1 ctor 0x84d424: stur q0,[x19,#0x94] (host+0x1b8)
    uint8_t UNKNOWN_0xa4[4]; // 2.3.1: unverified (ctor does not write)
    MapComponent* pMapComponent; // 2.3.1 ctor 0x84d4bc: str x8,[x19,#0xa8] (MapComponent search result); retypeJ-D
    float flField_b0; // 2.3.1 ctor 0x84d4c8: str s0,[x19,#0xb0] (host+0x188)
    uint8_t UNKNOWN_0xb4[4]; // 2.3.1: unverified (ctor does not write)
    uint64_t qwField_b8; // 2.3.1 ctor 0x84d4d4: stp x8,x9,[x19,#0xb8] (host+0xb8/0xc0)
    uint64_t qwField_c0; // 2.3.1 ctor 0x84d4d4: second half
    uint32_t dwField_c8; // 2.3.1 ctor 0x84d4e8: str w10,[x19,#0xc8] (host+0xd8)
    float flField_cc; // 2.3.1 ctor 0x84d4dc: str s0,[x19,#0xcc] (host+0xdc)
    uint8_t bField_d0; // 2.3.1 ctor 0x84d4ec: strb w8,[x19,#0xd0] (host+0xec)
    uint8_t UNKNOWN_0xd1[3]; // 2.3.1: unverified (no write)
    uint8_t qwField_d4[8]; // 2.3.1 ctor 0x84d4f4: stur d0,[x19,#0xd4] (host+0xf0)
    uint8_t colourTransform[15]; // 2.3.1 ctor 0x84d508/0x84d500 + 0x84d368: 15B host+0x134 copy; ColourTransform ctor
    uint8_t pad_0xeb[1]; // 2.3.1: unverified (0xeb no write)
    uint8_t abField_ec[16]; // 2.3.1 ctor 0x84d518: stur q0,[x19,#0xec] (host+0x144)
    uint8_t abField_fc[16]; // 2.3.1 ctor 0x84d520: stur q0,[x19,#0xfc] (host+0x154)
    uint8_t abField_10c[16]; // 2.3.1 ctor 0x84d528: str q0,[x8] (this+0x10c, host+0x164)
    uint8_t abField_11c[16]; // 2.3.1 ctor 0x84d530: str q0,[x8,#0x10] (host+0x174)
    uint32_t dwField_12c; // 2.3.1 ctor 0x84d384/0x84d53c: 0xff000000 then host+0x184
    float flField_130; // 2.3.1 ctor 0x84d544: str s0,[x19,#0x130] (host+0x18c)
    uint8_t UNKNOWN_0x134[4]; // 2.3.1: unverified (ctor does not write)
    AnimNode* pAnimNode; // 2.3.1 ctor 0x84d538: str x21,[x19,#0x138]; same as 1.1.28 0x8579c8; retypeJ-D
    uint16_t wField_140; // 2.3.1 ctor 0x84d54c: strh w8,[x19,#0x140] (host+0x130)
    uint8_t UNKNOWN_0x142[2]; // 2.3.1: unverified (no write)
    float flField_144; // 2.3.1 ctor 0x84d558: str s0,[x19,#0x144] (host+0xe8)
    uint32_t dwField_148; // 2.3.1 ctor 0x84d55c: str w8,[x19,#0x148] (host+0xf8)
    uint8_t UNKNOWN_0x14c[4]; // 2.3.1: unverified (no write)
    NdkVector vecHiddenLayers; // 2.3.1 ctor 0x84d370/0x84d564/0x84d56c: vector assign this+0x150 from host+0x100
    NdkTreeHead mapSymbolOverrides; // 2.3.1 ctor 0x84d3a0/0x84d584/0x84d588: map assign this+0x168
    uint32_t dwField_180; // 2.3.1 ctor 0x84d590: str w8,[x19,#0x180] (host+0x1c8)
    uint32_t dwField_184; // 2.3.1 ctor 0x84d598: str w8,[x19,#0x184] (host+0x1cc)
    uint32_t dwField_188; // 2.3.1 ctor 0x84d5a0: str w8,[x19,#0x188] (host+0x1d0)
    uint32_t dwField_18c; // 2.3.1 ctor 0x84d5a8: str w8,[x19,#0x18c] (host+0x1d4)
    uint64_t qwField_190; // 2.3.1 ctor 0x84d5b0: str x8,[x19,#0x190] (host+0x1d8)
    uint32_t dwField_198; // 2.3.1 ctor 0x84d5b8: str w8,[x19,#0x198] (host+0x1e0)
    uint8_t bField_19c; // 2.3.1 ctor 0x84d5c0: strb w8,[x19,#0x19c] (host+0x1e4)
    uint8_t UNKNOWN_0x19d[3]; // 2.3.1: unverified (no write)
    uint64_t qwField_1a0; // 2.3.1 ctor 0x84d5dc: str x10,[x8] (this+0x1a0, host+0x1e8)
    uint32_t dwField_1a8; // 2.3.1 ctor 0x84d5d8: str w9,[x8,#0x8] (host+0x1f0)
    uint8_t aflField_1ac[16]; // 2.3.1 ctor 0x84d5e8: str q0,[x8] (this+0x1ac, host+0x1f4)
    uint8_t pad_0x1bc[4]; // 2.3.1: unverified (no write)
    NdkTreeHead mapFollowerNodes; // 2.3.1 ctor 0x84d37c/0x84d390/0x84d5f4: CacheSymbolFollowers(this+0x1c0, host+0x208); alloc 0x1d8 @0x84d1c4
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret DrawCacheRender(GameRenderer*, Camera const&, TRenderCache*) const; // _ZNK18TDataCacheAnimNode15DrawCacheRenderEP12GameRendererRK6CameraP12TRenderCache @0x84c3c8
    virtual __ret HasMaskOutline() const; // slot 1 _ZNK18TDataCacheAnimNode14HasMaskOutlineEv @0x84db5c (overrides TDataCacheBase slot 1)
    virtual ~TDataCacheAnimNode(); // dtor D2 0x857fec / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Initialize(AnimNode const&, KleiMath::Vector3<float> const&, unsigned char, unsigned char); // _ZN18TDataCacheAnimNode18sCacheFollowerNode10InitializeERK8AnimNodeRKN8KleiMath7Vector3IfEEhh @0x85a064
    // [dropped: signature failed clang] auto CacheSymbolFollowers(std::__ndk1::map<cHashedString, std::__ndk1::vector<sCacheFollowerNode, std::__ndk1::allocator<sCacheFollowerNode> >, std::__ndk1::less<cHashedString>, std::__ndk1::allocator<std::__ndk1::pair<cHashedString const, std::__ndk1::vector<sCacheFollowerNode, std::__ndk1::allocator<sCacheFollowerNode> > > > >&, std::__ndk1::map<cHashedString, std::__ndk1::vector<sFollowerParams, std::__ndk1::allocator<sFollowerParams> >, std::__ndk1::less<cHashedString>, std::__ndk1::allocator<std::__ndk1::pair<cHashedString const, std::__ndk1::vector<sFollowerParams, std::__ndk1::allocator<sFollowerParams> > > > > const&); // _ZN18TDataCacheAnimNode20CacheSymbolFollowersERNSt6__ndk13mapI13cHashedStringNS0_6vectorINS_18sCacheFollowerNodeENS0_9allocatorIS4_EEEENS0_4lessIS2_EENS5_INS0_4pairIKS2_S7_EEEEEERKNS1_IS2_NS3_IN8AnimNode15sFollowerParamsENS5_ISH_EEEES9_NS5_INSA_ISB_SJ_EEEEEE @0x85850c
};

struct TDataCacheWorld {
    uint8_t worldRefreshFlag; // 2.3.1 CacheWorld 0x7595d0/0x759608: byte @+0x00 (0 then 1) (added)
    uint8_t pad_0x01[15]; // 2.3.1: unverified (0x01..0x0f)
    NdkVector vecField_08; // 2.3.1 dtor 0x75a2dc: loads begin@+0x10, resets end/cap (24B vector); 1.1.28 begin@+0x08
    NdkVector vecField_20; // 2.3.1 dtor 0x75a2cc: begin@+0x28; 1.1.28 begin@+0x20
    NdkVector vecField_38; // 2.3.1 dtor 0x75a2bc: begin@+0x40; 1.1.28 begin@+0x38
    NdkVector vecField_50; // 2.3.1 dtor 0x75a2ac: begin@+0x58; 1.1.28 begin@+0x50
    uint8_t lightBufferCache[0x210]; // 0x70..0x27f: LightBuffer::CacheForRender(this+0x70); dtor/internal vector at +0x268/+0x270 (1.1.28 +0x260); interior field bounds unverified
    Matrix4 viewMatrix; // 2.3.1 CacheWorld 0x759774..0x759790: rows to +0x280/+0x290/+0x2a0/+0x2b0
    Matrix4 projMatrix; // 2.3.1 CacheWorld 0x75979c..0x7597b8: rows to +0x2c0/+0x2d0/+0x2e0/+0x2f0
    TDataCacheMiniMapComponent* pMiniMapComponentCache; // 2.3.1 CacheWorld 0x7597b4/0x75993c: init +0x300, cached result (1.1.28 +0x2f8); retypeJ-B
    uint8_t abFrustumRegion_308[304]; // 2.3.1 CacheWorldSceneGraph 0x75907c / CacheWorldRender 0x755fb0: region +0x308..+0x437 (1.1.28 +0x300, old 328B size overlapped node vector); member bounds unverified
    NdkVector vecWorldNodes; // 2.3.1 CacheWorld 0x7592a0/0x7592a4: __append(this+0x438); dtor 0x75a204/0x75a20c reads +0x438/+0x440 (1.1.28 +0x430)
    uint32_t nNumNodes; // 2.3.1 CacheWorldRender 0x755ecc: ldr w22,[x20,#0x450]; reset 0x7563f8 str wzr,[x20,#0x450]); 1.1.28 +0x448
    uint8_t worldRenderFlag; // 2.3.1 CacheWorld 0x7595d8/0x759314/0x756168: byte @+0x454 (added)
    uint8_t pad_0x455[3]; // 2.3.1: alignment
    uint32_t worldRenderState; // 2.3.1 CacheWorld 0x7595dc/0x756160: dword @+0x458 (added)
    uint8_t pad_0x45c[4]; // 2.3.1: tail pad; World size 0x460
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct GraphRenderer { // polymorphic (vtable _ZTV13GraphRenderer @0xecc320); explicit pVtable dropped — implicit vptr
    NdkVector vecTriangles; // ctor: (pVecTriangles).begin/.end/.cap = 0 (24B); dtor operator_delete(begin)
    uint32_t dwExtraVertBuffer; // ctor: dwExtraVertBuffer = 0
    uint32_t dwField_24; // ctor: dwField_0x14 = 0
    void* pExtraVerts; // dtor: frees qword @0x28 (vector-clear pattern)
    NdkVector vecStrings; // ctor zero; dtor destroys 0x30-stride string elements
    NdkVector vecDebugLines; // ctor: begin/end/cap = 0; dtor operator_delete(end)
    uint32_t dwField_60; // ctor: dwField_0x34 = 0
    uint32_t dwField_64; // ctor: dwField_0x38 = 0
    uint8_t UNKNOWN_0x68[8]; // gap
    GameRenderer* pGameRenderer; // ctor stores param_2 8B across mech dwEffectHandle_1/2 pair; dtor reads *(long*)&dwEffectHandle_1 as GameRenderer*; retypeJ-D
    uint32_t dwEffectHandle_debug_line; // ctor: dwVertDescHandle_1 = load 'shaders/debug_line.ksh'
    uint32_t dwEffectHandle_debug_tri; // ctor: dwVertDescHandle_2 = load 'shaders/debug_tri.ksh'
    uint32_t dwVertDescHandle_tri; // ctor: dwEffectHandle_3 = VertexDescription mgr Add(this_00: pos3+2elem)
    uint32_t dwVertDescHandle_triTex; // ctor: dwEffectHandle_4 = Add(this_01: pos3+uv2+colour4)
    uint32_t dwTextureHandle_circle; // ctor: *(u32*)&this[1].pVtable = TextureManager::Load_Internal 'images/circle.tex'
    uint32_t dwTextureHandle_square; // ctor: +4 = 'images/square.tex'
    Mutex criticalSection; // ctor: CriticalSection::CriticalSection(&this[1].pVecTriangles = +0x90) (48B); dtor ~CriticalSection; ends 0xc0 = alloc
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~GraphRenderer(); // dtor D2 0x83d974 / D0 next slot
    virtual __ret SubmitTriangle(sTriangleSubmission const&); // _ZN13GraphRenderer14SubmitTriangleERK19sTriangleSubmission @0x83dff8
    virtual __ret SubmitDebugTriangle(sTriangleVertexData const&); // _ZN13GraphRenderer19SubmitDebugTriangleERK19sTriangleVertexData @0x83ddd0
    virtual __ret SubmitDebugLine(sDebugLineInfo const&); // _ZN13GraphRenderer15SubmitDebugLineERK14sDebugLineInfo @0x83e920
    virtual __ret SubmitCircle(KleiMath::Vector3<float>, float, Colour, KleiMath::Vector3<float>, KleiMath::Vector3<float>); // _ZN13GraphRenderer12SubmitCircleEN8KleiMath7Vector3IfEEf6ColourS2_S2_ @0x83daf4
    virtual __ret SubmitString(sStringSubmission const&); // _ZN13GraphRenderer12SubmitStringERK17sStringSubmission @0x83df34
    virtual __ret Clear(); // _ZN13GraphRenderer5ClearEv @0x83dec8
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto DrawStrings(); // _ZN13GraphRenderer11DrawStringsEv @0x83e070
    auto DrawTriangles(); // _ZN13GraphRenderer13DrawTrianglesEv @0x83e42c
    auto DrawDebugLines(); // _ZN13GraphRenderer14DrawDebugLinesEv @0x83e2bc
    // [dropped: signature failed clang] auto DrawAxes(KleiMath::Matrix4<float> const&, float); // _ZN13GraphRenderer8DrawAxesERKN8KleiMath7Matrix4IfEEf @0x83e794
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct TDataCacheTextNode : public TDataCacheSceneNode {
    float flMatrixRow0_10[4]; // 2.3.1 0x854a20/0x854a28: vcall result @0x10, host+0x70 @0x18
    uint32_t dwField_20; // 2.3.1 0x854a70: str w10,[x19,#0x20]! (w10=-1)
    uint8_t aflField_24[8]; // 2.3.1 0x854a74: stur q1,[x20,#0x24] (const 16B @0x4c8120, covers 0x24..0x33)
    uint8_t aflField_2c[8]; // 2.3.1 0x854a74: 0x2c..0x33 part of same const block
    uint32_t dwField_34; // 2.3.1 0x854a58: str wzr,[x20,#0x34]
    uint16_t wField_38; // 2.3.1 0x854a60: strh wzr,[x20,#0x38]
    uint8_t pad_0x3a[2]; // 2.3.1: unverified (0x3a/0x3b)
    uint32_t dwField_3c; // 2.3.1 0x854a64: stur d0,[x20,#0x3c] (v0.2S=2)
    uint32_t dwField_40; // 2.3.1 0x854a64: high half (=2)
    uint32_t dwColour_44; // 2.3.1 0x854ab4: stp w8,wzr,[x20,#0x44]
    uint64_t qwField_48; // 2.3.1 0x854ab4: wzr half (0x48..0x4b)
    uint64_t qwField_50; // 2.3.1 0x854a88: str xzr,[x20,#0x50]
    uint64_t qwField_58; // 2.3.1 0x854a94: str q0,[x24,#0x58]! (q0=-1, 0x58..0x67)
    uint64_t qwField_60; // 2.3.1 0x854a94: high half
    uint64_t qwField_68; // 2.3.1 0x854a9c: stur q0,[x20,#0x68] (-1, 0x68..0x77)
    uint64_t qwField_70; // 2.3.1 0x854a9c: high half
    uint64_t qwField_78; // 2.3.1 0x854aa0: stur q0,[x20,#0x78]
    uint64_t qwField_80; // 2.3.1 0x854aa0: high half
    uint64_t qwField_88; // 2.3.1 0x854aa4: stur q0,[x20,#0x88]
    uint64_t qwField_90; // 2.3.1 0x854aa4: high half
    uint64_t qwField_98; // 2.3.1 0x854aa8: stur q0,[x20,#0x98] (0x98..0xa7)
    uint8_t abField_a0[0x18]; // 0xa0..0xb7: draw data; 0x854aa8/0x854aac init 0xa0..0xb7; 0x855c7c reads 0xa0 // 2.3.1: unverified (interior semantics)
    uint8_t abField_b8[0x30]; // 0xb8..0xe7: draw data; 0x854abc/0x854ac0/0x854ac4 clear; 0x855b70 reads 0xb8, 0x855d80 reads 0xe4 // 2.3.1: unverified (interior semantics)
    uint8_t abField_e8[4]; // 0xe8..0xeb: 0x855478/0x8554a0 flag, 0x854ad4 writes 0xe9; 0xea..0xeb unverified
    Matrix4 matrix; // 2.3.1 0x854b08..0x854b20: rows to +0xec/+0xfc/+0x10c/+0x11c (1.1.28 from +0xa4)
    uint8_t vAABBMin_e4[12]; // 2.3.1 0x854ae4/0x854ae8: AABB min xyz @+0x12c (1.1.28 +0xe4)
    uint64_t qwField_f0; // 2.3.1 0x854af8: @+0x138 (1.1.28 +0xf0)
    uint32_t dwColour_f8; // 2.3.1 0x854af4: @+0x140 (1.1.28 +0xf8)
    uint32_t dwField_fc; // 2.3.1 0x854b00: @+0x144 (1.1.28 +0xfc)
    uint64_t qwField_100; // 2.3.1 0x8554b4: @+0x148 (1.1.28 +0x100)
    uint32_t dwField_108; // 2.3.1 0x8554ac: @+0x150 (1.1.28 +0x108)
    uint8_t qwField_10c[8]; // 2.3.1 0x8554c4: @+0x154..0x15b (1.1.28 +0x10c); two natural dwords
    uint32_t dwField_114; // 2.3.1 0x8554c0: @+0x15c (1.1.28 +0x114)
    uint8_t abField_118[8]; // 2.3.1 0x8554cc: @+0x160 (1.1.28 +0x118)
    uint32_t dwField_120; // 2.3.1 0x8554d4: @+0x168 (1.1.28 +0x120)
    uint8_t UNKNOWN_0x16c[4]; // 2.3.1: unverified tail; allocation ends 0x170
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret DrawCacheRender(GameRenderer*, Camera const&, TRenderCache*) const; // _ZNK18TDataCacheTextNode15DrawCacheRenderEP12GameRendererRK6CameraP12TRenderCache @0x85f1d4
    virtual ~TDataCacheTextNode(); // dtor D2 0x85f9a0 / D0 next slot
};

struct IndexBufferManager : public FrameDelayedResourceManager {
    // data layout entirely in FrameDelayedResourceManager (alloc 0x120 @0x9dd48c)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret GetResourceNameType() const; // _ZNK18IndexBufferManager19GetResourceNameTypeEv @0x9dede8
    virtual __ret DoLoad(char const*, bool, bool, float); // _ZN18IndexBufferManager6DoLoadEPKcbbf @0x9dedf4
    virtual ~IndexBufferManager(); // dtor D2 0x9df154 / D0 next slot
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct DebugRenderer {
    GraphRenderer base; // ~DebugRenderer @0x008437b0: GraphRenderer::~GraphRenderer(this) then operator_delete — full inheritance, no added fields
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SubmitCircle(KleiMath::Vector3<float>, float, Colour, KleiMath::Vector3<float>, KleiMath::Vector3<float>); // _ZN13DebugRenderer12SubmitCircleEN8KleiMath7Vector3IfEEf6ColourS2_S2_ @0x8437dc
    auto ClearUncached(); // _ZN13DebugRenderer13ClearUncachedEv @0x83f2ec
    auto RenderUncached(); // _ZN13DebugRenderer14RenderUncachedEv @0x83f14c
    auto SubmitDebugLine(sDebugLineInfo const&); // _ZN13DebugRenderer15SubmitDebugLineERK14sDebugLineInfo @0x8437d8
    auto SubmitDebugTriangle(sTriangleVertexData const&); // _ZN13DebugRenderer19SubmitDebugTriangleERK19sTriangleVertexData @0x8437d4
    auto RenderDebugLines_Uncached(); // _ZN13DebugRenderer25RenderDebugLines_UncachedEv @0x83f150
    auto SubmitDebugLine_FromRenderCode(sDebugLineInfo const&); // _ZN13DebugRenderer30SubmitDebugLine_FromRenderCodeERK14sDebugLineInfo @0x83ea94
};

// ---------------------------------------------------------------------------
// UI / Widgets / Screens
// ---------------------------------------------------------------------------
struct cImageWidget : public cEntityComponent, public cBBoxProvider { // secondary base cBBoxProvider @+0x20 (thunks in its vtable group)
    // (secondary base subobject at +0x20 per RTTI typeinfo)
    uint32_t dwField_0x28; // 0x007bc224 str wzr,[x19,#0x28]
    uint32_t UNKNOWN_0x2C; // ctor 未写
    void* pImageObj; // 0x007bc228 str xzr,[x19,#0x30] (8B 清零)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cImageWidget(); // dtor D2 0x7bc318 / D0 next slot
    virtual __ret GetComponentID() const; // _ZNK12cImageWidget14GetComponentIDEv @0x7bca54
    virtual __ret OnPrefabConstructorComplete(); // _ZN12cImageWidget27OnPrefabConstructorCompleteEv @0x7bc248
    virtual __ret GetComponentName() const; // _ZNK12cImageWidget16GetComponentNameEv @0x7bca60
    virtual __ret OnSetEntity(); // _ZN12cImageWidget11OnSetEntityEv @0x7bc24c
    virtual __ret RayTest(bool, KleiMath::Vector2<float> const&, KleiMath::Vector3<float>&) const; // _ZNK12cImageWidget7RayTestEbRKN8KleiMath7Vector2IfEERNS0_7Vector3IfEE @0x7bc70c
    virtual __ret GetLocalBBox() const; // _ZNK12cImageWidget12GetLocalBBoxEv @0x7bc874
    virtual __ret GetCullRadius() const; // _ZNK12cImageWidget13GetCullRadiusEv @0x7bc9a4
    // secondary vtable group v0g1 @0xec8508 (offset-to-top -32, 5 slots — thunks; inherited)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetTexture(cHashedString, cHashedString, char const*, char const*); // _ZN12cImageWidget10SetTextureE13cHashedStringS0_PKcS2_ @0x7bc478
    auto SetUVScale(KleiMath::Vector3<float> const&); // _ZN12cImageWidget10SetUVScaleERKN8KleiMath7Vector3IfEE @0x7bca34
    auto ComponentID(); // _ZN12cImageWidget11ComponentIDEv @0x7bc1fc
    auto RegisterLua(lua_State*); // _ZN12cImageWidget11RegisterLuaEP9lua_State @0x7bd434
    auto GetBlendMode(); // _ZN12cImageWidget12GetBlendModeEv @0x7bc6f4
    // [dropped: signature failed clang] auto SetBlendMode(BlendMode_Type); // _ZN12cImageWidget12SetBlendModeEN9BlendMode4TypeE @0x7bc6fc
    auto SetAlphaRange(float, float); // _ZN12cImageWidget13SetAlphaRangeEff @0x7bc6e4
    auto SetEffectParams(float, float, float, float); // _ZN12cImageWidget15SetEffectParamsEffff @0x7bc9c4
    auto GetTextureHandle(); // _ZN12cImageWidget16GetTextureHandleEv @0x7bc640
    auto SetEffectParams2(float, float, float, float); // _ZN12cImageWidget16SetEffectParams2Effff @0x7bc9e4
    auto SetTextureHandle(unsigned int); // _ZN12cImageWidget16SetTextureHandleEj @0x7bc648
    auto EnableEffectParams(bool); // _ZN12cImageWidget18EnableEffectParamsEb @0x7bca04
    auto EnableEffectParams2(bool); // _ZN12cImageWidget19EnableEffectParams2Eb @0x7bca10
    auto SetRadiusSquaredForRayTraces(float); // _ZN12cImageWidget28SetRadiusSquaredForRayTracesEf @0x7bc704
    auto SetSize(KleiMath::Vector2<float>); // _ZN12cImageWidget7SetSizeEN8KleiMath7Vector2IfEE @0x7bc6cc
    auto SetTint(Colour const&); // _ZN12cImageWidget7SetTintERK6Colour @0x7bc6ec
    auto SetEffect(char const*); // _ZN12cImageWidget9SetEffectEPKc @0x7bc9bc
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct PurchasesManagerComponent { // polymorphic (vtable _ZTV25PurchasesManagerComponent @0xec6088); explicit pVtable dropped — implicit vptr
    NdkVector vecStrings; // ctor `stp xzr,xzr,[x0,#0x10]` (end/cap=0); dtor 0x0076369c + UpdatePurchases 0x007637c4 iterate 0x18-byte std::string elements (is_long bit0, heap ptr @elem+0x10)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~PurchasesManagerComponent(); // dtor D2 0x76369c / D0 next slot
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto UpdatePurchases(); // _ZN25PurchasesManagerComponent15UpdatePurchasesEv @0x7637c4
};

// ---------------------------------------------------------------------------
// UI / Widgets / Screens
// ---------------------------------------------------------------------------
struct WindowManager : public cEventListener<SystemEvent> {
    Mutex mutex; // 0x20: 0x9d8454 add x24,x0,#0x20; 0x9d8470 Mutex ctor (48B); next member +0x50
    float flWidth; // 0x50: 0x9d8480 str xzr,[x23,#0x50] (8B clear of flWidth/flHeight)
    float flHeight; // 0x54: same 8B clear high half
    uint8_t UNKNOWN_0x58[16]; // 0x58..0x67: ctor untouched // 2.3.1: unverified
    Renderer* pRenderer; // 0x68: 0x9d8484 stp x22,xzr,[x23,#0x68] low half (x22 = ctor param Renderer*)
    uint8_t UNKNOWN_0x70[8]; // 0x70: 0x9d8484 zeroes; Initialize 0x9d962c writes window pointer, 0x9dae6c reads it for the SDL size query
    uint8_t UNKNOWN_0x78[8]; // 0x78: 0x9d8488 stp xzr,x20,[x23,#0x78] low half
    cEventDispatcher* pSystemEventDispatcher; // 0x80: renamed from pSDLWindow -- 2.3.1 stores ctor param x20 = cEventDispatcher<SystemEvent>* at the high half of 0x9d8488 stp; read at 0x9daf5c, dispatch call at 0x9daf6c
    int nLastSDLWidth; // 0x88: 2.3.1 added; written at 0x9d97d0 / 0x9daed4, compared with the new SDL size at 0x9dae94
    int nLastSDLHeight; // 0x8c: 2.3.1 added; written at 0x9d97d0 / 0x9daed4, compared with the new SDL size at 0x9daea0
    NdkVector vecDisplayResolutions; // 0x90: 2.3.1 shifted +0x08; 0x9d84f4 ldp x9,x8,[x23,#0x90]; D1 0x9d8e6c/0x9d8e74 read +0x90/+0x98
    NdkVector vecDisplayModeMaps; // 0xa8: 2.3.1 shifted +0x08; 0x9d85a0 ldp x9,x8,[x23,#0xa8]; D1 0x9d8e28/0x9d8e30 read +0xa8/+0xb0; 0x9d84ac clears tail +0xb8
    bool fIsFullscreen; // 0xc0: 2.3.1 shifted +0x08; low byte of 0x9d84a0 strh w8,[x23,#0xc0]; SetHasFocus 0x9dab98/0x9dabe0 read/write +0xc0 -- actually records focus
    bool fFlag_0xC1; // 0xc1: high byte of the same 0x9d84a0 strh (value 1)
    bool fFlag_0xC2; // 0xc2: 0x9d84b0 strb wzr,[x23,#0xc2]
    uint8_t pad_0xc3[1]; // 0xc3: merge gap-fill // 2.3.1: unverified
    uint32_t dwField_0xC4; // 0xc4: 2.3.1 shifted +0x08; 0x9d84b4 str w8,[x23,#0xc4] (w8 = 0xffffffff); object upper bound 0xc8 (Startup 0x708a44 sets 0xc8)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~WindowManager(); // dtor D1 0x9d8ddc / D0 0x9d8fa0 next slot
    virtual __ret HandleEvent(SystemEvent const&); // _ZN13WindowManager11HandleEventERK11SystemEvent @0x9d9b44
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Initialize(); // _ZN13WindowManager10InitializeEv @0x9d705c
    auto ShowCursor(bool); // _ZN13WindowManager10ShowCursorEb @0x9d88b8
    auto SetHasFocus(bool); // _ZN13WindowManager11SetHasFocusEb @0x9d89ac
    auto SetWindowed(int, int); // _ZN13WindowManager11SetWindowedEii @0x9d77fc
    auto SetFullscreen(int, int, int, int); // _ZN13WindowManager13SetFullscreenEiiii @0x9d7888
    auto HandleRotation(int); // _ZN13WindowManager14HandleRotationEi @0x9d8a44
    auto SetDisplayMode(int, int, bool); // _ZN13WindowManager14SetDisplayModeEiib @0x9d826c
    auto CreateGLContext(); // _ZN13WindowManager15CreateGLContextEv @0x9d6ffc
    auto GetWindowHandle(); // _ZN13WindowManager15GetWindowHandleEv @0x9d88cc
    auto GetClipboardString(); // _ZN13WindowManager18GetClipboardStringEv @0x9d88d4
    auto GetCursorClientPos(int&, int&); // _ZN13WindowManager18GetCursorClientPosERiS0_ @0x9d8484
    auto SetCursorClientPos(int, int); // _ZN13WindowManager18SetCursorClientPosEii @0x9d8404
    auto HandleEnterBackground(); // _ZN13WindowManager21HandleEnterBackgroundEv @0x9d8b10
    auto Swap(); // _ZN13WindowManager4SwapEv @0x9d80a4
    auto Resize(int, int, int); // _ZN13WindowManager6ResizeEiii @0x9d6f48
};

struct cUIScreen { // polymorphic (vtable _ZTV9cUIScreen @0xece3d0); explicit pVtable dropped — implicit vptr
    cStdString strName; // 0x008e9a7c stp xzr,xzr,[x0,#0x10] + stp 高半 @0x00 与 0x08 — 24B SSO string 全清 (decompile: pM_strName.ndkString[0..0x17]=0)
    cGame* pGame; // 0x008e9a80 str x1(param_2),[x0,#0x20]; retypeJ-D
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cUIScreen(); // dtor D2 0x8e9a90 / D0 next slot
    virtual __ret Update(float); // _ZN9cUIScreen6UpdateEf @0x720154
    virtual __ret OnActivate(); // _ZN9cUIScreen10OnActivateEv @0x720158
    virtual __ret OnDeactivate(); // _ZN9cUIScreen12OnDeactivateEv @0x72015c
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Deactivate(); // _ZN9cUIScreen10DeactivateEv @0x8e9b1c
    auto Load(char const*); // _ZN9cUIScreen4LoadEPKc @0x8e9af4
    auto Activate(); // _ZN9cUIScreen8ActivateEv @0x8e9b10
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct FontComponent : public cEntityComponent {
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~FontComponent(); // dtor D2 0x7b4b74 / D0 next slot
    virtual __ret GetComponentID() const; // _ZNK13FontComponent14GetComponentIDEv @0x7b4c18
    virtual __ret OnPrefabConstructorComplete(); // _ZN13FontComponent27OnPrefabConstructorCompleteEv @0x7b4b70
    virtual __ret GetComponentName() const; // _ZNK13FontComponent16GetComponentNameEv @0x7b4c24
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN13FontComponent11ComponentIDEv @0x7b4b34
    auto RegisterLua(lua_State*); // _ZN13FontComponent11RegisterLuaEP9lua_State @0x7b4cc8
    auto RegisterFont(char const*, char const*); // _ZN13FontComponent12RegisterFontEPKcS1_ @0x7b4b9c
};

// ---------------------------------------------------------------------------
// UI / Widgets / Screens
// ---------------------------------------------------------------------------
struct cVideoWidget : public cEntityComponent, public cBBoxProvider { // secondary base cBBoxProvider @+0x20 (thunks in its vtable group)
    // (secondary base subobject at +0x20 per RTTI typeinfo)
    VideoNode* pVideoObj; // 0x0081bfc4 stp 高半 xzr -> 8B 清零 @0x28; retypeJ-A: 1:1 signature mirror in .dynsym: cVideoWidget::Load(char const*)/Play/Stop/Pause/IsDone/SetSize(float,float)/O
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cVideoWidget(); // dtor D2 0x81c0a4 / D0 next slot
    virtual __ret GetComponentID() const; // _ZNK12cVideoWidget14GetComponentIDEv @0x81c5c0
    virtual __ret OnPrefabConstructorComplete(); // _ZN12cVideoWidget27OnPrefabConstructorCompleteEv @0x81bfd4
    virtual __ret GetComponentName() const; // _ZNK12cVideoWidget16GetComponentNameEv @0x81c5cc
    virtual __ret OnSetEntity(); // _ZN12cVideoWidget11OnSetEntityEv @0x81bfd8
    virtual __ret RayTest(bool, KleiMath::Vector2<float> const&, KleiMath::Vector3<float>&) const; // _ZNK12cVideoWidget7RayTestEbRKN8KleiMath7Vector2IfEERNS0_7Vector3IfEE @0x81c224
    virtual __ret GetLocalBBox() const; // _ZNK12cVideoWidget12GetLocalBBoxEv @0x81c434
    virtual __ret GetCullRadius() const; // _ZNK12cVideoWidget13GetCullRadiusEv @0x81c57c
    // secondary vtable group v0g1 @0xecbe60 (offset-to-top -32, 5 slots — thunks; inherited)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN12cVideoWidget11ComponentIDEv @0x81bf90
    auto RegisterLua(lua_State*); // _ZN12cVideoWidget11RegisterLuaEP9lua_State @0x81c8f0
    auto Load(char const*); // _ZN12cVideoWidget4LoadEPKc @0x81c594
    auto Play(); // _ZN12cVideoWidget4PlayEv @0x81c59c
    auto Stop(); // _ZN12cVideoWidget4StopEv @0x81c5ac
    auto Pause(); // _ZN12cVideoWidget5PauseEv @0x81c5b8
    auto IsDone(); // _ZN12cVideoWidget6IsDoneEv @0x81c5a4
    auto SetSize(float, float); // _ZN12cVideoWidget7SetSizeEff @0x81c204
    auto SetTint(Colour const&); // _ZN12cVideoWidget7SetTintERK6Colour @0x81c21c
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct cGameScreen : public cUIScreen {
    cGame* pGame; // 0x007201b8 str x19(param_2),[x20,#0x28]; retypeJ-D
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cGameScreen(); // dtor D2 0x7201d4 / D0 next slot
    virtual __ret OnActivate(); // _ZN11cGameScreen10OnActivateEv @0x7201d0
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cClientColourPicker {
    NdkTreeHead mapColour; // 0x0090ae98 str xzr,[x9,#0x8]!; 0x0090ae9c str x9(self),[x0] — __tree self-ref 24B {0x0/0x8/0x10}
    NdkVector vecColours; // 0x0090aea8 str xzr,[x20,#0x18]!; 0x0090aeac stp xzr,xzr,[x0,#0x20] — 24B vector; Lua 遍历 push_back w25 @0x0090af74
    uint32_t dwColour; // 0x0090aeb0 str w8(*0xf16f20),[x0,#0x30]
    uint8_t pad_0x34[4]; // 尾部对齐填充; new(0x38) @InitServer 0x0093fb3c
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto AssignColour(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool); // _ZN19cClientColourPicker12AssignColourERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEb @0x90b1ec
    auto ReleaseColour(Colour const&); // _ZN19cClientColourPicker13ReleaseColourERK6Colour @0x90b518
    auto ReserveColour(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, Colour const&); // _ZN19cClientColourPicker13ReserveColourERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERK6Colour @0x90b6c0
};

struct cBootScreen : public cUIScreen {
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cBootScreen(); // dtor D2 0x72012c / D0 next slot
};

// ---------------------------------------------------------------------------
// UI / Widgets / Screens
// ---------------------------------------------------------------------------
struct cTextWidget : public cEntityComponent, public cBBoxProvider { // secondary base cBBoxProvider @+0x20 (thunks in its vtable group)
    // (secondary base subobject at +0x20 per RTTI typeinfo)
    TextNode* pTextObj; // 0x00810e70 stp 高半 xzr -> 8B 清零 @0x28; retypeJ-A: 1:1 signature mirror in .dynsym: cTextWidget::SetHAnchor/SetVAnchor/SetRegionSize(KleiMath::Vector2<float> con
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cTextWidget(); // dtor D2 0x810f48 / D0 next slot
    virtual __ret GetComponentID() const; // _ZNK11cTextWidget14GetComponentIDEv @0x811330
    virtual __ret OnPrefabConstructorComplete(); // _ZN11cTextWidget27OnPrefabConstructorCompleteEv @0x810e7c
    virtual __ret GetComponentName() const; // _ZNK11cTextWidget16GetComponentNameEv @0x81133c
    virtual __ret OnSetEntity(); // _ZN11cTextWidget11OnSetEntityEv @0x810e80
    virtual __ret RayTest(bool, KleiMath::Vector2<float> const&, KleiMath::Vector3<float>&) const; // _ZNK11cTextWidget7RayTestEbRKN8KleiMath7Vector2IfEERNS0_7Vector3IfEE @0x811198
    virtual __ret GetLocalBBox() const; // _ZNK11cTextWidget12GetLocalBBoxEv @0x8112e8
    virtual __ret GetCullRadius() const; // _ZNK11cTextWidget13GetCullRadiusEv @0x811318
    // secondary vtable group v0g1 @0xecb750 (offset-to-top -32, 5 slots — thunks; inherited)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN11cTextWidget11ComponentIDEv @0x810e38
    auto RegisterLua(lua_State*); // _ZN11cTextWidget11RegisterLuaEP9lua_State @0x811a5c
    auto SetFontSize(float); // _ZN11cTextWidget11SetFontSizeEf @0x8110a0
    auto SetRegionSize(KleiMath::Vector2<float> const&); // _ZN11cTextWidget13SetRegionSizeERKN8KleiMath7Vector2IfEE @0x8110b4
    auto EnableWordWrap(bool); // _ZN11cTextWidget14EnableWordWrapEb @0x811150
    auto ShowEditCursor(bool); // _ZN11cTextWidget14ShowEditCursorEb @0x811168
    auto ResetRegionSize(); // _ZN11cTextWidget15ResetRegionSizeEv @0x8110c4
    auto SetEditCursorPos(unsigned int); // _ZN11cTextWidget16SetEditCursorPosEj @0x811170
    auto SetEditCursorState(bool); // _ZN11cTextWidget18SetEditCursorStateEb @0x811178
    auto SetEditCursorColour(Colour const&); // _ZN11cTextWidget19SetEditCursorColourERK6Colour @0x811180
    auto EnableWhitespaceWrap(bool); // _ZN11cTextWidget20EnableWhitespaceWrapEb @0x811158
    auto SetHorizontalSqueeze(float); // _ZN11cTextWidget20SetHorizontalSqueezeEf @0x811160
    auto EnableScrollEditWindow(bool); // _ZN11cTextWidget22EnableScrollEditWindowEb @0x811190
    auto SetFont(cHashedString); // _ZN11cTextWidget7SetFontE13cHashedString @0x8110e4
    auto SetColour(Colour const&); // _ZN11cTextWidget9SetColourERK6Colour @0x811138
    auto SetString(char const*); // _ZN11cTextWidget9SetStringEPKc @0x811090
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct GameLibConfig {
    uint32_t dwFlags; // 2.3.1: str w8(0x01000000),[x0] @0x762004
    uint8_t pBitfieldBytes_0x04[8]; // 2.3.1: stur x9(0x19),[x0,#0x4] packed bool bytes @0x762008
    uint8_t UNKNOWN_0x0c[4]; // 2.3.1: stur wzr,[x19,#0xb] @0x762010
    uint8_t UNKNOWN_0x10[88]; // 2.3.1: unverified; ProcessId@0x20, cNetID2@0x28 with nested string 0x50-0x67 (see 0x9393b4)
    cStdString str_0x68; // 2.3.1: consumer string @0x68; cap/flag clear 0x762038
    cStdString str_0x80; // 2.3.1: consumer string @0x80; cap/flag clear 0x76203c
    uint8_t UNKNOWN_0x98[24]; // 2.3.1: unverified; halfword clear @0x762040 only anchors a candidate string start; layout kept
    uint8_t UNKNOWN_0xb0[24]; // 2.3.1: unverified; halfword clear @0x762044 only anchors a candidate string start; layout kept
    uint8_t UNKNOWN_0xc8[24]; // 2.3.1: unverified; halfword clear @0x762048 only anchors a candidate string start; layout kept
    uint8_t UNKNOWN_0xe0[24]; // 2.3.1: unverified; this+0xe0 passed as x8 @0x762034/0x76204c, SSO string "saves" filled @0x75098c-0x750994
    cStdString str_0xf8; // 2.3.1: consumer string @0xf8; cap/flag clear 0x76205c
    cStdString str_0x110; // 2.3.1: consumer string @0x110; cap/flag clear 0x762060
    uint8_t UNKNOWN_0x128[24]; // 2.3.1: unverified; halfword clear @0x762064 only anchors a candidate string start; layout kept
    bool bField_0x140; // 2.3.1: strb wzr,[x19,#0x140] @0x762068
    uint8_t UNKNOWN_0x141[7]; // 2.3.1: unverified; cNetID2 begins at 0x148
    uint8_t UNKNOWN_0x148[64]; // 2.3.1: unverified; cNetID2 @0x148, nested string 0x170-0x187 (clear @0x76206c/0x762070/0x762074)
    bool flag_0x188; // 2.3.1: 0x762088 initializes to 1; ParseStartupArgs writes 0 through GetGameLibConfig
    uint8_t pad_0x189[7]; // 2.3.1: pad unverified
    uint8_t UNKNOWN_0x190[24]; // 2.3.1: unverified; halfword clear @0x76207c only anchors a candidate string start; layout kept
    cStdString str_0x1a8; // 2.3.1: consumer string @0x1a8; cap/flag clear 0x762080
    bool bField_0x1c0; // 2.3.1: independent byte clear @0x762084
    uint8_t pad_0x1c1[7]; // 2.3.1: pad unverified
    uint8_t UNKNOWN_0x1c8[24]; // 2.3.1: unverified; halfword clear @0x76208c only anchors a candidate string start; layout kept
    cStdString str_0x1e0; // 2.3.1: consumer string @0x1e0; cap/flag clear 0x762090
    uint8_t UNKNOWN_0x1f8[24]; // 2.3.1: unverified; halfword clear @0x762094 only anchors a candidate string start; end 0x210 fits the 0x218 allocation
    uint8_t UNKNOWN_0x210[8]; // 2.3.1: unverified; 0x762098 writes @0x210, size anchored at 0x218
};

struct SimThread {
    Thread base; // 2.3.1: WorldSim::SimThread; ctor 0x88be18 calls Thread ctor @0x88bf10/0x88bf18 with x0=this; base 0x00..0x9f; 6-slot vtable 0xfc8298 (D1/D0 0x88c808/0x88c868, Main@0x88c8d0 overrides slot 2); Thread::dwRawPriority @0x14 is the raw priority, renamed in the Thread block
    lua_State* pLuaState; // 2.3.1: 0x88bf78 bl luaL_newstate then 0x88bf88 str x0,[x23,#0xa0]!
    cSimulation* pSimulation; // 2.3.1: 0x88bf40 str x20(param_3 cSimulation*),[x19,#0xa8]
    bool bSuccess; // 2.3.1: 0x88bf44 strb wzr,[x19,#0xb0]
    uint8_t UNKNOWN_0xb1[7]; // pad; next field at 0xb8
    cStdString strResult; // 2.3.1: 0x88bf58 str xzr,[x24,#0xb8]! + 0x88bf4c stp xzr,xzr,[x19,#0xc0] (libc++ string)
    uint32_t nRefTraceback; // 2.3.1: 0x88c450 str w0(luaL_ref result),[x19,#0xd0]
    uint32_t nThreadIndex; // 2.3.1: 0x88bf54 str w23(param_5),[x19,#0xd4]; param_5 indexes threadName[]
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct TwitchAuthThread { // MISSING_ON_ANDROID: never instantiated in this build; flat C form kept
    uint8_t pThread[120];
    int32_t nField_0x78;
    int32_t nField_0x7C;
    int32_t nField_0x80;
    uint8_t p_gap_0x84[20];
    int32_t nField_0x98;
    uint8_t p_gap_0x9c[4];
    cStdString pStr_0xA0; // R3: 4B COW string blob -> cStdString 24B
    cStdString pStr_0xA4; // R3: 4B COW string blob -> cStdString 24B
    Socket m_socket;
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cDedicatedServerProcess {
    Process base; // 0x0096d7b8: bl 0x00ea6e40 (Process ctor); Process = 0x78
    uint32_t nField_0x78; // 0x0096d7c0: str wzr,[x19,#0x78] — first derived field, anchors Process size 0x78
    bool fField_0x7c; // 0x0096d7c4: strh wzr,[x19,#0x7c] (halfword clear covers bool+pad)
    uint8_t UNKNOWN_0x7d[3]; // pad
    cStdString pM_str; // 0x0096d7bc-0x0096d7cc: string copy ctor 0x00e92d90 with x0=this+0x80 (param); dtor 0x0096d878-0x0096d884 SSO flag @0x80, data @0x90
    NdkVector pVecSignalHandlers; // ctor 0x0096d7d0-0x0096d7d4 zeroes begin@0x98/end@0xa0/cap@0xa8; dtor 0x0096d81c-0x0096d874 walks [x19+0x98..0xa0] with 0x20-stride nodes (fastdelegate signal handlers), dispatch via 0x00e955a0
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    // [dropped: signature failed clang] auto errorHandler(sem_t*); // _ZN23cDedicatedServerProcess12errorHandlerEP5sem_t @0x96e4dc
    // [dropped: signature failed clang] auto readyHandler(sem_t*); // _ZN23cDedicatedServerProcess12readyHandlerEP5sem_t @0x96e480
    auto registerSignals(); // _ZN23cDedicatedServerProcess15registerSignalsEv @0x96dd1c
    // [dropped: signature failed clang] auto startingHandler(sem_t*); // _ZN23cDedicatedServerProcess15startingHandlerEP5sem_t @0x96e37c
    // [dropped: signature failed clang] auto worldGenHandler(sem_t*); // _ZN23cDedicatedServerProcess15worldGenHandlerEP5sem_t @0x96e3d8
    auto unregisterSignals(); // _ZN23cDedicatedServerProcess17unregisterSignalsEv @0x96d8dc
    // [dropped: signature failed clang] auto worldGenRetryHandler(sem_t*); // _ZN23cDedicatedServerProcess20worldGenRetryHandlerEP5sem_t @0x96e434
    // [dropped: signature failed clang] auto registerSignalHandler(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, void (cDedicatedServerProcess::*)(sem_t*)); // _ZN23cDedicatedServerProcess21registerSignalHandlerENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEMS_FvP5sem_tE @0x96e064
    auto Stop(); // _ZN23cDedicatedServerProcess4StopEv @0x96dc5c
    auto Start(); // _ZN23cDedicatedServerProcess5StartEv @0x96d984
    auto Update(); // _ZN23cDedicatedServerProcess6UpdateEv @0x96e00c
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct cPlayerSaveLocation {
    NdkTreeHead mapSaveLocation; // 0x009aa958 str xzr,[x0,#0x10]; 0x009aa95c str xzr,[x8,#0x8]!; 0x009aa960 str x8(self),[x0] — __tree self-ref 24B, sizeof=0x18
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto Deserialize(BitStream&); // _ZN19cPlayerSaveLocation11DeserializeERN6RakNet9BitStreamE @0x9aade0
    auto SetLocation(unsigned int, unsigned int); // _ZN19cPlayerSaveLocation11SetLocationEjj @0x9aa968
    auto ReadLocations_0(BitStream&); // _ZN19cPlayerSaveLocation15ReadLocations_0ERN6RakNet9BitStreamE @0x9ab240
    auto ReadLocations_1(BitStream&); // _ZN19cPlayerSaveLocation15ReadLocations_1ERN6RakNet9BitStreamE @0x9ab010
    auto Reset(); // _ZN19cPlayerSaveLocation5ResetEv @0x9aadac
    auto Truncate(unsigned int, unsigned int); // _ZN19cPlayerSaveLocation8TruncateEjj @0x9aab74
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct cMasterServerRequest { // polymorphic: implicit vptr @0x00; AsyncCallbackRecipient subobject @0x08 (RTTI base descriptor 0x802)
    uint8_t callbackChain_0x08[8]; // 2.3.1: AsyncCallbackRecipient 8B list head @0x08; 0x968bf0 clears it, 0x968d48 reads the cleanup pointer
    bool flag_0x10; // 2.3.1: ctor 0x968bec clears; StartSearch 0x969628 early-out reads this[0x10]
    uint8_t pad_0x11[7]; // 2.3.1: pad unverified
    cStdString pM_strURL; // 2.3.1: string starts @0x18; 0x968d2c/0x968d34 check SSO flag @0x18 and data pointer @0x28
    cMasterServer* pMasterServer; // 2.3.1: 0x968bf8 str x21,[x0,#0x30]
    HttpRequester* pHttpReq1; // 2.3.1: 0x968c10 bl NewHttpRequester(4,..) then 0x968c18 str x0,[x19,#0x38]
    uint32_t dwField_0x40; // 2.3.1: 0x968c1c str wzr,[x19,#0x40]
    uint8_t p_pad[4]; // alignment; no store, next field at 0x48
    HttpRequester* pHttpReq2; // 2.3.1: 0x968c30 bl NewHttpRequester(5,..) then 0x968c34 stp x0,xzr,[x19,#0x48]
    void* pField_0x50; // 2.3.1: same stp high half (xzr)
    uint8_t UNKNOWN_0x58[16]; // 2.3.1: 0x968c3c stp xzr,xzr,[x19,#0x58]
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cMasterServerRequest(); // 2.3.1 D1 0x968c70 / D0 0x968d88
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto StopSearch(); // _ZN20cMasterServerRequest10StopSearchEv @0x96a1b0
    auto StartSearch(); // _ZN20cMasterServerRequest11StartSearchEv @0x969628
    auto ReceiveServerDetails(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN20cMasterServerRequest20ReceiveServerDetailsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x9695a0
    auto DownloadServerDetails(char const*, char const*); // _ZN20cMasterServerRequest21DownloadServerDetailsEPKcS1_ @0x9693ec
    auto ReceiveServerListChunk(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN20cMasterServerRequest22ReceiveServerListChunkERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x969a34
    auto ReceiveServerMinimalDetails(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN20cMasterServerRequest27ReceiveServerMinimalDetailsERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x969364
    auto DownloadServerMinimalDetails(char const*, char const*); // _ZN20cMasterServerRequest28DownloadServerMinimalDetailsEPKcS1_ @0x968db0
    auto Update(); // _ZN20cMasterServerRequest6UpdateEv @0x968dac
};

// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct cSteamRichPresence { // MISSING_ON_ANDROID: never instantiated in this build; flat C form kept
    void* pVtable;
    NdkTreeHead pM_presence; // R5: 24B map/tree blob -> NdkTreeHead 24B (baseline blob 24B, may be set/map not std::map - REVIEW)
    uint8_t bDirty;
    cNetID2 m_serverNetId;
    uint8_t pM_connectString[4];
    uint8_t p_gap_0x50[2];
    uint8_t bHasConnectString;
};

struct LocalFileSystem {
    FileSystem base; // vtable store + base field pattern 0x00a75f9c-0x00a75fb0
    cStdString pM_strRoot; // 0x00a75fac strh wzr,[x0,#0x110] clears SSO; Mount 0x00a76198 basic_string::assign(this+0x110,...)+append x2; dtor 0x00a75fb8: ((byte)this[0x110]&1) long-string test, operator_delete(*(void**)(this+0x120)) frees heap ptr @+0x120
};

// ---------------------------------------------------------------------------
// System / Service / File
// ---------------------------------------------------------------------------
struct cResourceManagerFileManager : public cResourceManager { // cResourceManager<char, BaseResourceRecord<char>, unsigned int, CriticalSection> specialization data (2.3.1); inherited vptr@0x00 + criticalSection@0x08..0x37 from cResourceManager
    uint8_t UNKNOWN_0x38[16]; // 2.3.1: 0x708aa4 zeroes qword +0x38, 0x70e234/0x70e240/0x70e244 compare it with GetCurrentThreadID(); 0x708aa8 zeroes dword +0x40; next pointer at +0x48
    void* pRecords_begin; // 2.3.1: 0x70d468 ldr x27,[x20,#0x48]; 0x70d500 ldp x22,x8,[x20,#0x48] (stride 0x30 BaseResourceRecord)
    void* pRecords_end; // 2.3.1: 0x70d500 ldp second register (+0x50); 0x70d5ec str x21,[x20,#0x50]
    void* pRecords_cap; // 2.3.1: 0x708ab4 stp xzr,x8,[x23,#0x58] first item cleared; Load_Regular 0x70d8a0 add x0,this,#0x48 + 0x70d8a4 ldr x9,[x0,#0x10], expands via 0x70d8f0
    NdkTreeHead nameMap; // 2.3.1: __tree<__value_type<cHashedString,unsigned_int>>::destroy: begin@0x60 (0x70d438 ldr x25,[x20,#0x60]), root@0x68 (0x70d43c/0x70d59c, destroy 0xf8b680), count@0x70 (0x70d3e4 ldr x8,[x20,#0x70])
    void* vecFreeRecords_begin; // 2.3.1: renamed from orphanList_next -- free-record index vector begin (4B indices); 0x70dbb8/0x70dbc8 pop 4B index from tail, 0x70dbe0 indexes 0x30-byte records, 0x70decc writes new begin/end
    void* vecFreeRecords_end; // 2.3.1: renamed from orphanList_prev -- vector end; 0x70dbd8 stores end after pop, 0x70de50/0x70de54 appends a 4B index and updates end
    void* vecFreeRecords_cap; // 2.3.1: renamed from UNKNOWN_0x88 -- vector cap; 0x70de44 ldp x8,x9,[x20,#0x80] takes end/cap, 0x70deac computes new cap, 0x70ded0 str x25,[x20,#0x88] writes back
    cStdString strName; // 2.3.1: 0x70d3fc ldrb w25,[x21,#0x90]! (SSO flag) + 0x70d404 ldr x24,[x20,#0xa0] (data ptr)
}; // extent 0xa8

struct FileManager : public cResourceManagerFileManager { // 2.3.1: _ZTV11FileManager 0xfbde80, derived address point 0xfbde90 (13 slots); own object size 0xa8 (allocation immediate 0x708a80)
    // --- virtuals (vtable slot order; Phase H; vtable 0xfbde90..0xfbdef0, 13 slots) ---
    virtual __ret DoLoad(char const*, bool, bool, float) override; // slot1 _ZN11FileManager6DoLoadEPKcbbf @0x70d110 (vtable 0xfbde98); slots 0,2-5,8-12 inherited from cResourceManager
    virtual ~FileManager(); // slots6/7 D1 0x70d3a8 / D0 0x70d650 (base entities; vtable 0xfbdec0/0xfbdec8)
};

// ---------------------------------------------------------------------------
// UI / Widgets / Screens
// ---------------------------------------------------------------------------
struct Input_SDLInputManager {
    uint8_t oThread[160]; // 0x00..0x9f: 0x8f5cf0 Thread ctor; RTTI chain at +0 is IInputManager->Thread (0xfc8e60/0xfc8e78); next field +0xa0
    uint32_t dwDeviceMask; // 0xa0: 0x8f5d08 str wzr,[x19,#0xa0]
    uint32_t nLastDevice; // 0xa4: 0x8f5d0c str w9,[x19,#0xa4] (w9 = 0xffffffff)
    uint8_t UNKNOWN_0xa8[48]; // 0xa8..0xd7: 0x8f5d14/0x8f5d18 clear +0xa8..+0xbf, 0x8f5d1c clears first byte of +0xc0; +0xc1..+0xd7 lack full evidence // 2.3.1: unverified
    Mutex criticalSection; // 0xd8: 0x8f5d3c sets x20 = this+0xd8, 0x8f5d44 CriticalSection ctor; next member +0x108 (0x8f5d4c)
    uint8_t oAlarm[24]; // 0x108: 0x8f5d4c/0x8f5d54 Alarm ctor; 2.3.1 resized 56->24, device records start +0x120 (0x8f5d94) => 0x18 spacing
    uint8_t pDeviceSlots[1280]; // 0x120..0x61f: 2.3.1 native start +0x120 (baseline hpp declared +0x140); 16 records stride 0x50, end +0x620 (0x8f5e88)
    uint8_t pDeviceTrees[384]; // 0x620..0x79f: 2.3.1 resized 392->384; D1 0x8f61a8/0x8f61b4 take +0x620/+0x7a0, 0x8f61d0 decrements 0x18 => 16 x 24B
    uint32_t nSampleCount; // 0x7a0: 2.3.1 shifted -0x330; 0x8f5fd0 fcvtzs w8,s0, 0x8f5fd8 str w8,[x19,#0x7a0]; SetSampleRate 0x8f682c same address
    uint8_t pad_0x7a4[4]; // 0x7a4..0x7a7: alignment before pTailVectors (0x8f6024 uses +0x7a8) // 2.3.1: unverified
    uint8_t pTailVectors[128]; // 0x7a8..0x827: 0x8f6024 sets address +0x7a8, then four stp q0,q0 cover 128B; member division undetermined
    uint8_t bFlags[4]; // 0x828..0x82b: 2.3.1 resized 8->4; 0x8f5fc0 writes 4B, immediately followed by nParam2 at +0x82c
    uint32_t nParam2; // 0x82c: 2.3.1 shifted -0x338; 0x8f5fc4 str w22,[x19,#0x82c] (baseline ctor 0x8fed88 same address)
    uint32_t nParam3; // 0x830: 2.3.1 shifted -0x338; 0x8f5fd4 str w21,[x19,#0x830] (baseline ctor 0x8fed98 same address)
    uint8_t pad_0x834[4]; // 0x834..0x837: tail pad to allocation size 0x838 (CreateInputManager 0x8f5c20 sets 0x838, 0x8f5c30 allocates)
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct MOTDImageLoader {
    void* pRequestList; // ctor: str qword 0 @0; dtor 0x0076bcd0: ldr x0,[x19] loop {ldp x8,x19,[x0]; blr [x8+0x20]} — intrusive list of polymorphic request nodes
    char* pURLBuf; // ctor: stp xzr,x9,[x0] stores (this+0x10) @8 — pointer to inline buffer
    uint8_t inlineBuf[16]; // ctor: str xzr,[x0,#0x10] + @0x18 zero (16B inline char buffer, pointed to by pURLBuf)
    cGame* pGame; // ctor: stp xzr,x1,[x0,#0x18] stores ctor param (cGame*) @0x20; retypeJ-B
    uint32_t dwField_0x28; // ctor: str w8=0xfffffffe,[x0,#0x28] (-2 initial)
    uint8_t UNKNOWN_0x2C[4]; // pad (baseline dwAtlasHandle not observed in ctor)
    cStdString strURL; // dtor 0x0076bce4: ldrb w8,[x19,#0x30] long-flag, delete [x19,#0x40] — 24B string 0x30..0x47
    uint8_t UNKNOWN_0x48[8]; // allocation new(0x50) exceeds ctor/dtor footprint by 8B
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto OnSimReset(); // _ZN15MOTDImageLoader10OnSimResetEv @0x76bd6c
    auto LoadMOTDImage(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN15MOTDImageLoader13LoadMOTDImageENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x76d340
    auto SetQueryTarget(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN15MOTDImageLoader14SetQueryTargetENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x76c13c
    auto MOTDImageExists(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >); // _ZN15MOTDImageLoader15MOTDImageExistsENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x76bfa4
    auto DownloadMOTDImage(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >, int); // _ZN15MOTDImageLoader17DownloadMOTDImageENSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES6_i @0x76cc44
    auto OnDownloadImageComplete(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN15MOTDImageLoader23OnDownloadImageCompleteERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x76c4fc
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
// 2.3.1: MapLayer specialization of the cResourceManager family — the secondary base contributes only an 8B
// vtable interface at +0x20 (no record data; the MapLayer flat fields follow from +0x28). Modeled separately so the
// shared cResourceManager data extent is not stacked onto MapLayerManagerComponent. Table read 22 primary / 13 secondary.
struct cMapLayerResourceManagerBase {
    // --- virtuals (secondary vtable slot order; Phase H; 13 slots, same ordering as cResourceManager) ---
    virtual __ret GetResourceNameType() const; // slot 0
    virtual __ret DoLoad(char const*, bool, bool, float) = 0; // slot 1 pure __cxa_pure_virtual @0x11c9110
    virtual __ret DoUnload(unsigned int); // slot 2 0x7c83a0 (_ZN24MapLayerManagerComponent8DoUnloadEj)
    virtual __ret OnAdd(void*); // slot 3
    virtual __ret OnLoad(void*); // slot 4
    virtual __ret OnUnload(void*); // slot 5
    virtual ~cMapLayerResourceManagerBase(); // slots 6-7 (dtor adjustment entries 0x7c73ac/0x7c745c)
    virtual __ret Load_Regular(char const*, bool, bool, float, bool); // slot 8
    virtual __ret Load_LowLocking(char const*, bool, bool, float, bool); // slot 9
    virtual __ret GetResourceByHash(cHashedString); // slot 10
    virtual __ret GetResource(unsigned int, bool, bool); // slot 11
    virtual __ret GetResourceUnlocked(unsigned int, bool, bool); // slot 12
};

struct MapLayerManagerComponent : public cEntityComponent, public cMapLayerResourceManagerBase { // secondary base (8B vtable interface) @+0x20 (thunks in its vtable group)
    // (secondary base subobject at +0x20 per RTTI typeinfo; base contributes only the 8B vptr, flat fields from +0x28)
    uint8_t UNKNOWN_0x28[48]; // 0x28-0x57 ctor 0x7c72a8 add x0,x20,#0x8 (x20=this+0x20) + 0x7c72ac calls manager core ctor; bounded by 0x7c72b8 str xzr,[x19,#0x58]
    uint64_t nField_0x58; // 0x58 ctor 0x7c72b8 str xzr,[x19,#0x58]
    uint32_t nField_0x60; // 0x60 ctor 0x7c72c0 str wzr,[x19,#0x60]
    uint8_t UNKNOWN_0x64[4]; // 0x64 alignment pad; bounded by 0x60 (4B) and 0x7c72c4 stp xzr,xzr,[x19,#0x68]
    uint64_t nField_0x68; // 0x68 ctor 0x7c72c4 stp xzr,xzr,[x19,#0x68]
    uint64_t nField_0x70; // 0x70 high half of the same stp
    uint8_t UNKNOWN_0x78[8]; // 0x78 ctor 0x7c72d4 stp xzr,x8,[x19,#0x78] writes 0x78=0 and 0x80=this+0x88; +0x78 is not the tree begin // 2.3.1: unverified
    NdkTreeHead tree_0x80; // 0x80-0x97 tree begin/root/count at 0x80/0x88/0x90; ctor 0x7c72d4 self-ref (0x80=this+0x88), 0x7c72cc clears 0x88; dtor 0x7c912c/0x7c9130/0x7c90d8
    uint8_t UNKNOWN_0x98[24]; // 0x98-0xaf ctor 0x7c72e4 stur q0,[x19,#0x98] + 0x7c72e8 stur q0,[x19,#0xa8] (0x98-0xb7 zero)
    cStdString str_0xB0; // 0xb0-0xc7 ctor 0x7c72bc add x0,x19,#0xb0 + 0x7c7304 adrp x1,0x50a000 + 0x7c7308 add x1,x1,#0xee7 + 0x7c730c bl 0xf8b180 (assign literal); 0x7c72e8 stur q0,[x19,#0xa8] covers 0xb0-0xb7
    uint8_t UNKNOWN_0xC8[32]; // 0xc8-0xe7 ctor 0x7c72f8 stur q0,[x19,#0xc8] + 0x7c72fc stur q0,[x19,#0xd8] (0xc8-0xe7 zero)
    uint8_t UNKNOWN_0xE8[16]; // 0xe8-0xf7 ctor 0x7c7300 stur q0,[x19,#0xe4] (0xe8-0xf3 zero); 0xf4-0xf7 no access; bounded by 0xe8/class size 0xf8
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~MapLayerManagerComponent(); // 2.3.1: D1 0x7c7358 / D0 0x7c7400 (vtable 0xfc35e8, slot @1/2)
    virtual __ret GetComponentID() const; // _ZNK24MapLayerManagerComponent14GetComponentIDEv @0x7d6f10
    virtual __ret GetComponentName() const; // _ZNK24MapLayerManagerComponent16GetComponentNameEv @0x7d6f1c
    virtual __ret OnSetEntity(); // _ZN24MapLayerManagerComponent11OnSetEntityEv @0x7d5fe4
    virtual __ret DoLoad(char const*, bool, bool, float); // _ZN24MapLayerManagerComponent6DoLoadEPKcbbf @0x7d6f28
    virtual __ret DoUnload(unsigned int); // _ZN24MapLayerManagerComponent8DoUnloadEj @0x7d6c84
    // secondary vtable group v0g1 @0xec9320 (offset-to-top -32, 13 slots - thunks; inherited)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN24MapLayerManagerComponent11ComponentIDEv @0x7d6000
    auto RegisterLua(lua_State*); // _ZN24MapLayerManagerComponent11RegisterLuaEP9lua_State @0x7d6450
    // [dropped: signature failed clang] auto BuildDynamicVBs(GameRenderer*, TileGrid const*, TileGrid const*, std::__ndk1::vector<unsigned int, std::__ndk1::allocator<unsigned int> > const&, KleiMath::Vector3<float>, std::__ndk1::vector<KleiMath::Vector2<float>, std::__ndk1::allocator<KleiMath::Vector2<float> > > const&, eastl_hash_map<unsigned short, int, eastl_hash<unsigned short>, eastl_equal_to<unsigned short>, eastl_allocator, false> const*); // _ZN24MapLayerManagerComponent15BuildDynamicVBsEP12GameRendererPK8TileGridS4_RKNSt6__ndk16vectorIjNS5_9allocatorIjEEEEN8KleiMath7Vector3IfEERKNS6_INSC_7Vector2IfEENS7_ISG_EEEEPKN5eastl8hash_mapItiNSL_4hashItEENSL_8equal_toItEENSL_9allocatorELb0EEE @0x7d67d0
    // [dropped: signature failed clang] auto BuildWaterfallVBs(GameRenderer*, MapLayerRenderData_Waterfall::FileContent const*); // _ZN24MapLayerManagerComponent17BuildWaterfallVBsEP12GameRendererPKN18MapLayerRenderData9Waterfall11FileContentE @0x7d68b0
    auto CreateRenderLayer(unsigned short, char const*, char const*, char const*); // _ZN24MapLayerManagerComponent17CreateRenderLayerEtPKcS1_S1_ @0x7d6508
    auto ReleaseRenderLayer(unsigned int); // _ZN24MapLayerManagerComponent18ReleaseRenderLayerEj @0x7d6738
    auto ReleaseWaterfallVBs(); // _ZN24MapLayerManagerComponent19ReleaseWaterfallVBsEv @0x7d6a34
    // [dropped: signature failed clang] auto BuildVBs(GameRenderer*, TileGrid const*, TileGrid const*, std::__ndk1::vector<unsigned int, std::__ndk1::allocator<unsigned int> > const&, eastl_hash_map<unsigned short, int, eastl_hash<unsigned short>, eastl_equal_to<unsigned short>, eastl_allocator, false> const*); // _ZN24MapLayerManagerComponent8BuildVBsEP12GameRendererPK8TileGridS4_RKNSt6__ndk16vectorIjNS5_9allocatorIjEEEEPKN5eastl8hash_mapItiNSC_4hashItEENSC_8equal_toItEENSC_9allocatorELb0EEE @0x7d6740
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct SoundProjectManager : public cResourceManager {
    // 2.3.1: sizeof fixed per adjudicate-size-G2 — the 0x08..0x37 CriticalSection is cResourceManager's; derived region starts at 0x38.
    uint8_t UNKNOWN_0x38[16]; // CS 区至 0x48(vector @0x48 定界)
    void* pRecords_begin; // dtor: *(this+0x48)/0x50 遍历,stride 0x30(BaseResourceRecord<EventProject*>)
    void* pRecords_end; // dtor 遍历终指针
    void* pRecords_cap; // vector 三元组
    NdkTreeHead nameMap; // dtor: __tree<__value_type<cHashedString,unsigned_int>>::destroy(this+0x60, *(this+0x68))
    void* orphanList_next; // dtor: delete *(this+0x78) 且 *(this+0x80)=*(this+0x78)
    void* orphanList_prev; // dtor 解链 @0x80
    uint8_t UNKNOWN_0x88[8]; // 0x90 前缘
    cStdString strName; // dtor: (byte)this[0x90]&1 → delete *(this+0xa0);数据 @0x91
    cSoundSystem* pSoundSystem; // SoundProjectManager::DoLoad 0x0075cc8c: ldr x0,[x20,#0xa8] 传 FMOD 系统; retypeJ-D
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret DoLoad(char const*, bool, bool, float); // _ZN19SoundProjectManager6DoLoadEPKcbbf @0x75cc68
    virtual ~SoundProjectManager(); // dtor D2 0x75cebc / D0 next slot
};

struct cEventDispatcher {
    NdkTreeHead mEventMap; // RegisterListener: begin @0 updated on leftmost insert (*(long*)this = **(long**)this); root @8 (balance_after_insert(*(this+8),node)); count @0x10 incremented (*(this+0x10)+=1); tree of map<SystemEvent::Type, vector<cEventListener*>> nodes new(0x40) {left@0,right@8,parent@0x10,color@0x18,key@0x20,vec begin@0x28/end@0x30/cap@0x38}
    Mutex* pMutex; // DispatchEvent/RegisterListener: if (*(Mutex**)(this+0x18)) { Lock/Unlock } — optional external mutex pointer (null for game-internal dispatchers); retypeJ-D
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto DispatchEvent(cGameEvent const&); // _ZN16cEventDispatcherI10cGameEventE13DispatchEventERKS0_ @0x75a4f0
    auto UnregisterListener(cEventListener<cGameEvent>*); // _ZN16cEventDispatcherI10cGameEventE18UnregisterListenerEP14cEventListenerIS0_E @0x75eb10
    auto DispatchEvent(SystemEvent const&); // _ZN16cEventDispatcherI11SystemEventE13DispatchEventERKS0_ @0x7575b8
    auto UnregisterListener(cEventListener<SystemEvent>*); // _ZN16cEventDispatcherI11SystemEventE18UnregisterListenerEP14cEventListenerIS0_E @0x763f60
};

struct tCheshireCat_Network {
    RakNetGUID m_guid; // Clear 0x00950104: *(u64*)this=DAT_00f8e9d8 + *(u16*)(this+8)=wSystemIndex — 即 RakNetGUID{g@0,systemIndex@8}(0x10)
    SystemAddress m_systemAddress; // Clear: SystemAddress::operator= @this+0x10(0x18) → 0x28
    SystemAddress m_clientAddress; // Clear: SystemAddress::operator= @this+0x28 → 0x40
    tServerListing m_serverListing; // Clear: tServerListing::operator= @this+0x40(0x2d0,Phase E)→ 0x310
    NdkTreeHead m_clients; // Clear: __tree<__value_type<RakNetGUID,cNetworkClientObject2*>>::destroy(this+0x310, *(this+0x318));begin= this+0x318 自指,root@0x318=0,count@0x320=0
    uint32_t dwField_0x328; // Clear 0x00950150: *(u64*)(this+0x328)=0(基线 nField_0x158/0x15C 双 u32)
    uint32_t dwField_0x32c; // 同上 8B 清零高半
};

struct tCheshireCat_Shard {
    RakNetGUID m_guid; // cShardManager ctor 0x009ac5d0: bl RakNet::RakNetGUID::RakNetGUID(this_00)
    SystemAddress m_systemAddress; // ctor 0x009ac5d4-8: add x0,x26,#0x10; bl SystemAddress::SystemAddress → 0x28
    uint8_t UNKNOWN_0x28[8]; // ctor 0x009ac5e8: stp xzr,xzr,[x26,#0x38] 前缘;基线 bField_0x20+pad
    cStdString m_strName; // ctor 0x009ac5f0: str xzr,[x19,#0x30]!(x19=x26 → @0x30)24B 清零 → 0x48;GetShardLogName 0x009b65f4 读 SecondaryShardInfo 名串同构
    NdkTreeHead m_shardSlaves; // ctor 0x009ac5f4/f8: str xzr @0x50(root); str x22(&0x50),[x25,#0x48]!(begin 自指);count@0x58=0;GetShardLogName 走 root@cat+0x50 证实
};

// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct tCheshireCat_Twitch {
    uint8_t pUNKNOWN_0x00[128];
    uint8_t pUNKNOWN_0x80[544];
    uint8_t pUNKNOWN_0x2A0[384];
    uint8_t pUNKNOWN_0x420[132];
    void* pChatStatusCallback;
    void* pChatMembershipCallback;
    void* pChatUserCallback;
    void* pChatMessageCallback;
    void* pChatTokenizedMessageCallback;
    void* pChatClearCallback;
    void* pField_0x4BC;
    TwitchAuthThread m_authThread;
};

struct JobThread_ThreadPhysics {
    Thread base; // JobThread<ThreadPhysics> ctor 0x0088f1c0: bl Thread::Thread(0xe93890) x0=this; base 0x00-0x9f
    uint8_t UNKNOWN_0xa0[16]; // between Thread base and Semaphore@0xb0; not touched by ctor
    Semaphore semSignal1; // ctor 0x0088f2a4: bl Semaphore::Semaphore(0xe93530) on this+0xb0
    Semaphore semSignal2; // ctor 0x0088f2ac: Semaphore on this+0xc0
    uint8_t UNKNOWN_0xd0[1]; // no ctor store
    bool bField_0xd1; // ctor 0x0088f2b4: strb wzr,[x19,#0xd1]
    bool bField_0xd2; // ctor 0x0088f2b8: strb w8(1),[x19,#0xd2]
    uint8_t pad_0xd3[1];
    int32_t nPriority; // ctor 0x0088f2bc: stp w22,w21,[x19,#0xd4] (param_2,param_3)
    int32_t nField_0xd8; // same stp pair second slot
    int32_t nCpuMask; // ctor 0x0088f2c0: str w20,[x19,#0xdc] (param_4)
    uint8_t UNKNOWN_0xe0[8]; // size 0xe8 = new(0xe8) anchor (cSimulation ctor 0x00885f58, Phase J2); tail allocator-zeroed
};

struct cAccountCommunication { // polymorphic: implicit vptr @0x00; AsyncCallbackRecipient subobject @0x08 (RTTI 0xfca970 base descriptor 0x802)
    uint8_t callbackChain_0x08[8]; // 2.3.1: AsyncCallbackRecipient 8B list head @0x08; dtor 0x9c9c30 confirms it
    cNetID2 m_netId; // 2.3.1: cNetID2 @0x10 (64B); cNetID2::Clear on this+0x10 @0x9c9a64/0x9c9a80; nested string @0x38 with data ptr @0x48 (dtor 0x9c9c14/0x9c9c1c)
    uint8_t pad_0x50[8]; // 2.3.1: pad unverified; halfword clear @0x50
    cStdString str_0x58; // 2.3.1: 0x9c9a88 strh wzr,[x20,#0x58]
    cStdString str_0x70; // 2.3.1: 0x9c9a8c strh wzr,[x20,#0x70]
    cStdString str_0x88; // 2.3.1: 0x9c9a90 strh wzr,[x20,#0x88]
    cStdString str_0xa0; // 2.3.1: 0x9c9a94 strh wzr,[x20,#0xa0]
    uint32_t nField_0xb8; // 2.3.1: 0x9c9a9c str wzr,[x20,#0xb8]
    uint8_t UNKNOWN_0xbc[4]; // ctor silent; next field at 0xc0
    HttpRequester* pHttpRequester; // 2.3.1: 0x9c9aa8 bl NewHttpRequester(0,..) then 0x9c9ab4 str x0,[x20,#0xc0]
    Mutex Mutex; // 2.3.1: 0x9c9ab0 add x22,x20,#0xc8 + 0x9c9abc bl Mutex ctor; 48B -> 0xf7
    uint8_t UNKNOWN_0xf8[48]; // 2.3.1: 0x9c9ac8 str q0,[x23,#0xf8]! + 0x9c9ad0 stp q0,q0,[x23,#0x10] zeroed (0xf8-0x127)
    cAccountManager* pAccountManager; // 2.3.1: 0x9c9ad4 str x21,[x23,#0x30] (=0x128, param_1)
    uint32_t nField_0x130; // 2.3.1: 0x9c9ad8 str wzr,[x23,#0x38] (=0x130)
    uint32_t nField_0x134; // 2.3.1: unverified; 0x9c9adc stur wzr,[x23,#0x3b] (=0x133, unaligned 4B store covering 0x133-0x136)
    Timer Timer; // 2.3.1: Timer ctor @this+0x138 (0x9c9acc/0x9c9ae0); 16B covers 0x138-0x147
    int32_t nField_0x148; // 2.3.1: 0x9c9ae4 str wzr,[x20,#0x148]
    bool bBusy; // 2.3.1: 0x9c9ae8 strb wzr,[x20,#0x14c]
    uint8_t pad_0x14d[3]; // 2.3.1: unverified; NewAccountCommunication allocates 0x158, first derived store @0x150; no observed access here
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cAccountCommunication(); // 2.3.1 D1 0x9c9bb0 / D0 0x9c9cb0
    virtual __ret Update(); // 2.3.1 slot 2 @0x9cc4ec
    virtual __ret Slot3_Unknown() = 0; // 2.3.1 slot 3 __cxa_pure_virtual (name unrecoverable)
    virtual __ret Slot4_Unknown() = 0; // 2.3.1 slot 4 __cxa_pure_virtual (name unrecoverable)
    virtual __ret Slot5_Unknown() = 0; // 2.3.1 slot 5 __cxa_pure_virtual (name unrecoverable)
    virtual __ret Slot6_Unknown() = 0; // 2.3.1 slot 6 __cxa_pure_virtual (name unrecoverable)
    virtual __ret Login(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, unsigned int); // _ZN21cAccountCommunication5LoginERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_S8_S8_j @0x9c8790
    virtual __ret Logout(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN21cAccountCommunication6LogoutERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x9c8978
    virtual __ret LogoutAll(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN21cAccountCommunication9LogoutAllERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_ @0x9c8980
    virtual __ret CreateAccount(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN21cAccountCommunication13CreateAccountERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_S8_ @0x9c8124
    virtual __ret ChangePassword(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN21cAccountCommunication14ChangePasswordERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_S8_ @0x9c8b0c
    virtual __ret TokenPurpose(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN21cAccountCommunication12TokenPurposeERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEE @0x9c8988
    virtual __ret RecoverPassword(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN21cAccountCommunication15RecoverPasswordERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_ @0x9c8c58
    virtual __ret RegisterGameKey(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN21cAccountCommunication15RegisterGameKeyERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_S8_S8_ @0x9c8b34
    virtual __ret ReportListing(tServerListing const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN21cAccountCommunication13ReportListingERK14tServerListingRKNSt6__ndk112basic_stringIcNS3_11char_traitsIcEENS3_9allocatorIcEEEE @0x9caa04
    virtual __ret GenerateGameSessionToken(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&); // _ZN21cAccountCommunication24GenerateGameSessionTokenERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEES8_ @0x9c8a38
    virtual __ret ValidateGameSessionToken(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, SystemAddress const&, RakNetGUID const&); // 2.3.1 slot 17: second std::string const& precedes SystemAddress (review); base name _ZN21cAccountCommunication24ValidateGameSessionTokenE... @0x9cb064
    virtual __ret IsWaitingForResponse() const; // _ZNK21cAccountCommunication20IsWaitingForResponseEv @0x9cb9fc
    virtual __ret CancelLogin(); // 2.3.1 slot 19 @0x9cad1c
    virtual __ret SetLastError(eAccountError); // 2.3.1 slot 20 @0x9c9970 _ZN21cAccountCommunication12SetLastErrorE13eAccountError
    virtual __ret GetLastError() const; // 2.3.1 slot 21 @0x9c9974 _ZNK21cAccountCommunication12GetLastErrorEv
    virtual __ret GetEnvironmentString() const; // 2.3.1 slot 22 @0x9cd7a0
    virtual __ret SetEnvironment(char const*); // 2.3.1 slot 23 @0x9cd7bc
    virtual __ret GetEnvironment() const; // 2.3.1 slot 24 @0x9cd798
    virtual __ret ShowPremiumUpsell(GameService_PlayerId const&); // 2.3.1 slot 25 @0x9cd7c0
    virtual __ret GetAccountActionString(eAccountAction const&) const; // 2.3.1 slot 26 @0x9cd768 (derefs x1 for eAccountAction)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto CheckValue(char const*, json_t_TYPE*); // _ZN21cAccountCommunication10CheckValueEPKcP11json_t_TYPE @0x9ca130
    auto ResetLogin(); // _ZN21cAccountCommunication10ResetLoginEv @0x9cae00
    auto CheckWorked(json_t_TYPE*); // _ZN21cAccountCommunication11CheckWorkedEP11json_t_TYPE @0x9ca09c
    auto ParseResponse(json_t_TYPE*, int, char const*); // _ZN21cAccountCommunication13ParseResponseEP11json_t_TYPEiPKc @0x9c8d2c
    auto ValidateEmail(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&); // _ZN21cAccountCommunication13ValidateEmailERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERS6_ @0x9c82d0
    auto AccountResponse(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN21cAccountCommunication15AccountResponseERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x9cab30
    auto ValidatePassword(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&); // _ZN21cAccountCommunication16ValidatePasswordERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERS6_ @0x9c83d4
    auto ValidateUsername(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> >&); // _ZN21cAccountCommunication16ValidateUsernameERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEERS6_ @0x9c8420
    auto OnSaveClusterTokenFile(bool, char const*, char const*, unsigned int, unsigned int, void*); // _ZN21cAccountCommunication22OnSaveClusterTokenFileEbPKcS1_jjPv @0x9ca670
    auto ValidateGameSessionTokenResponse(std::__ndk1::basic_string<char, std::__ndk1::char_traits<char>, std::__ndk1::allocator<char> > const&, bool, int, void*); // _ZN21cAccountCommunication32ValidateGameSessionTokenResponseERKNSt6__ndk112basic_stringIcNS0_11char_traitsIcEENS0_9allocatorIcEEEEbiPv @0x9cb4a8
    auto OnDedicatedServerTokenPurposeError(); // _ZN21cAccountCommunication34OnDedicatedServerTokenPurposeErrorEv @0x9ca2a8
};

struct cLightEmitterComponent : public cSerializableEntityComponent {
    float flRadius; // ctor `fmov v0.4S,#0x3f800000; str q0,[x19,#0x20]` (4x 1.0f); UpdateRadius 0x007bf568 `*(float*)pLightParams` recomputed + compared vs mMaxRadius
    float flFalloff; // SetFalloff 0x007bf628 `*(float*)(pLightParams+4)`
    float flFalloffLog; // SetFalloff/UpdateRadius `logf(*(float*)(pLightParams+8))`; Serialize 0x007bf898 writes pLightParams+8 on dirty bit 3
    float flMultiplier; // SetFalloff/UpdateRadius `fVar4 = *(float*)(pLightParams+0xc); fVar3 *= fVar4`; Serialize writes +0xc on dirty bit 2
    uint32_t nColour; // ctor `stp w8,w9,[x19,#0x30]` w8 = Colour::Black; Serialize bit 5 -> SerializeColour(&this->nColour)
    bool bEnabled; // ctor 0x101 -> byte0=1; Enable 0x007bf330 `*(bool*)&this->nFlagsEnabled = param_1`
    uint8_t bFlag_0x35; // Serialize `*(char*)(&nFlagsEnabled+1)` gates trailing Write1 (dirty bit 6)
    bool bClientModulation; // ctor 0x101 -> byte2=1; EnableClientModulation 0x007bf454 writes `&nFlagsEnabled+2`
    uint8_t bPristineFlag_0x37; // Serialize 0x007bf898 `*(byte*)(&nFlagsEnabled+3)` ORs into base dirty mask when pristine
    uint8_t bDirtyFlags; // ctor `strb wzr,[x19,#0x38]`; EnableClientModulation `bDirtyFlags ^= 2 / |= 0x3c`; Enable `^= 1`; SetFalloff `|= 0x10`
    uint8_t UNKNOWN_0x39[7]; // pad to pool stride 0x40; never accessed
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cLightEmitterComponent(); // dtor D2 0x7bf27c / D0 next slot
    virtual __ret GetComponentID() const; // _ZNK22cLightEmitterComponent14GetComponentIDEv @0x7bfedc
    virtual __ret GetComponentName() const; // _ZNK22cLightEmitterComponent16GetComponentNameEv @0x7bfee8
    virtual __ret BuildDebugString(cStringBuilder&) const; // _ZNK22cLightEmitterComponent16BuildDebugStringER14cStringBuilder @0x7bfe2c
    virtual __ret OnSleep(); // _ZN22cLightEmitterComponent7OnSleepEv @0x7bf844
    virtual __ret OnWake(); // _ZN22cLightEmitterComponent6OnWakeEv @0x7bf81c
    virtual __ret OnSetEntity(); // _ZN22cLightEmitterComponent11OnSetEntityEv @0x7bf2c4
    virtual __ret Serialize(BitStream&, bool); // _ZN22cLightEmitterComponent9SerializeERN6RakNet9BitStreamEb @0x7bf898
    virtual __ret Deserialize(BitStream&); // _ZN22cLightEmitterComponent11DeserializeERN6RakNet9BitStreamE @0x7bfad8
    virtual __ret OnPostSerialize(); // _ZN22cLightEmitterComponent15OnPostSerializeEv @0x7bfdf8
    virtual __ret SetPristine_Server(); // _ZN22cLightEmitterComponent18SetPristine_ServerEv @0x7bfe24
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetFalloff(float); // _ZN22cLightEmitterComponent10SetFalloffEf @0x7bf628
    auto ComponentID(); // _ZN22cLightEmitterComponent11ComponentIDEv @0x7bf220
    auto RegisterLua(lua_State*); // _ZN22cLightEmitterComponent11RegisterLuaEP9lua_State @0x7c0448
    auto UpdateRadius(); // _ZN22cLightEmitterComponent12UpdateRadiusEv @0x7bf568
    auto SetControlRadius(float); // _ZN22cLightEmitterComponent16SetControlRadiusEf @0x7bf484
    auto SetControlIntensity(float); // _ZN22cLightEmitterComponent19SetControlIntensityEf @0x7bf70c
    auto UpdateMaxLightRadius(); // _ZN22cLightEmitterComponent20UpdateMaxLightRadiusEv @0x7bf434
    auto EnableClientModulation(bool); // _ZN22cLightEmitterComponent22EnableClientModulationEb @0x7bf454
    auto SetDisableOnSceneRemoval(bool); // _ZN22cLightEmitterComponent24SetDisableOnSceneRemovalEb @0x7bf874
    auto Enable(bool); // _ZN22cLightEmitterComponent6EnableEb @0x7bf330
    auto SetColour(Colour const&); // _ZN22cLightEmitterComponent9SetColourERK6Colour @0x7bf7ec
};

struct cLightWatcherComponent : public cSerializableEntityComponent {
    bool bIsInLight; // 2.3.1: 0x7b21e0 strb w9(1),[x19,#0x20]
    uint8_t pad_0x21[3]; // 0x21-0x23 not stored (stur xzr,[x19,#0x24] starts at 0x24)
    uint32_t nLightAlpha; // 2.3.1: 0x7b21d8 stur xzr,[x19,#0x24] (8B covering 0x24-0x2b)
    float nLightValue; // 2.3.1: 0x7b2428 ldur s0,[x20,#-0x28] (x20=this+0x50) + float compare @0x7b2434
    uint8_t UNKNOWN_0x2c[4]; // not written; aligns simTime to 0x30
    cSimTime simTime; // 2.3.1: 0x7b21b4/0x7b21c0 cSimTime ctor @this+0x30; 24B -> 0x30-0x47
    float flLightThresh; // 2.3.1: 0x7b21dc ldr d0,[0x4c89d8] + 0x7b21e8 str d0,[x19,#0x48]; 0.1f
    float flDarkThresh; // 2.3.1: same d0 high half @0x4c
    float UNKNOWN_0x50; // 2.3.1: 0x7b21d4 cleared; Update 0x7b23fc/0x7b241c loads and compares as float
    uint16_t wFlags; // 2.3.1: 0x7b21e4 strh wzr,[x19,#0x54]
    uint8_t UNKNOWN_0x56[2]; // 2.3.1: unverified; pool stride 0x58 anchored in 1.1.28 only
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cLightWatcherComponent(); // 2.3.1 D1 0x7b2374 / D0 0x7b23a8
    virtual __ret Update(float); // 2.3.1 slot 4 @0x7b23e4
    virtual __ret GetComponentID() const; // 2.3.1 slot 8 @0x7b2830
    virtual __ret GetComponentName() const; // 2.3.1 slot 11 @0x7b283c
    virtual __ret BuildDebugString(cStringBuilder&) const; // 2.3.1 slot 12 @0x7b22bc
    virtual __ret Serialize(BitStream&, bool); // 2.3.1 slot 21 @0x7b24bc
    virtual __ret Deserialize(BitStream&); // 2.3.1 slot 22 @0x7b264c
    virtual __ret OnPostSerialize(); // 2.3.1 slot 23 @0x7b2810
    virtual __ret SetPristine_Server(); // 2.3.1 slot 24 @0x7b2828
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN22cLightWatcherComponent11ComponentIDEv @0x7b2190
    auto RegisterLua(lua_State*); // _ZN22cLightWatcherComponent11RegisterLuaEP9lua_State @0x7b2b4c
    auto SetDarkThresh(float); // _ZN22cLightWatcherComponent13SetDarkThreshEf @0x7b224c
    auto SetLightThresh(float); // 2.3.1 @0x7b220c
    auto SetMinLightThresh(float); // _ZN22cLightWatcherComponent17SetMinLightThreshEf @0x7b222c
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct MiniMapEntityComponent : public cSerializableEntityComponent {
    uint8_t nPriority; // ctor `strb wzr,[x19,#0x20]`; SetPriority(signed char) 0x007d8e88 writes byte @0x20
    uint8_t UNKNOWN_0x21[3]; // align pad; not accessed
    uint32_t nIconHash; // ctor `str wzr,[x19,#0x24]`
    bool bEnabled; // ctor `strb w9(1),[x19,#0x28]`; SetEnabled 0x007d8f54 writes ndkString[0]
    uint8_t UNKNOWN_0x29; // ctor `stur wzr,[x19,#0x29]` zeroes; no accessor
    uint8_t bDirtyFlags; // SetPriority |=8 / SetRestriction |=0x10 / SetEnabled ^1 / SetIsFogRevealer ^2 (all via ndkString[2])
    uint8_t UNKNOWN_0x2b[2]; // ctor zeroed; no accessor
    bool bCanUseCache; // ctor `sturh w9(1),[x19,#0x2d]` (=1); SetCanUseCache 0x007d8f78 writes ndkString[5]
    bool bIsProxy; // ctor halfword 1 @0x2d (=1,1); SetIsProxy 0x007d8f80 writes ndkString[6]
    bool bIsFogRevealer; // ctor `strb wzr,[x19,#0x2f]`; SetIsFogRevealer 0x007d8f88 / OnIsFogRevealer 0x007d8dc4 / dtor 0x007d8cfc all read ndkString[7]
    uint32_t nRestrictionHash; // ctor `str wzr,[x19,#0x30]`; SetRestriction 0x007d9060 compares/stores cHashedString hash @ndkString+8
    uint8_t UNKNOWN_0x34[4]; // not written by ctor
    cSimulation* pSimulation; // ctor `str xzr,[x19,#0x38]`; OnSetEntity 0x007d8e70 copies entity+0xa0; SetIsFogRevealer/OnIsFogRevealer deref +0x68; retypeJ-D
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~MiniMapEntityComponent(); // dtor D2 0x7d8cfc / D0 next slot
    virtual __ret GetComponentID() const; // _ZNK22MiniMapEntityComponent14GetComponentIDEv @0x7daa44
    virtual __ret GetComponentName() const; // _ZNK22MiniMapEntityComponent16GetComponentNameEv @0x7daa50
    virtual __ret OnSetEntity(); // _ZN22MiniMapEntityComponent11OnSetEntityEv @0x7d8e70
    virtual __ret Serialize(BitStream&, bool); // _ZN22MiniMapEntityComponent9SerializeERN6RakNet9BitStreamEb @0x7d9190
    virtual __ret Deserialize(BitStream&); // _ZN22MiniMapEntityComponent11DeserializeERN6RakNet9BitStreamE @0x7d9324
    virtual __ret OnPostSerialize(); // _ZN22MiniMapEntityComponent15OnPostSerializeEv @0x7d957c
    virtual __ret SetPristine_Server(); // _ZN22MiniMapEntityComponent18SetPristine_ServerEv @0x7d95a0
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto SetEnabled(bool); // _ZN22MiniMapEntityComponent10SetEnabledEb @0x7d8f54
    auto SetIsProxy(bool); // _ZN22MiniMapEntityComponent10SetIsProxyEb @0x7d8f80
    auto ComponentID(); // _ZN22MiniMapEntityComponent11ComponentIDEv @0x7d8c9c
    auto RegisterLua(lua_State*); // _ZN22MiniMapEntityComponent11RegisterLuaEP9lua_State @0x7db5e4
    auto SetPriority(signed char); // _ZN22MiniMapEntityComponent11SetPriorityEa @0x7d8e88
    auto SetCanUseCache(bool); // _ZN22MiniMapEntityComponent14SetCanUseCacheEb @0x7d8f78
    auto SetRestriction(char const*); // _ZN22MiniMapEntityComponent14SetRestrictionEPKc @0x7d9060
    auto OnIsFogRevealer(); // _ZN22MiniMapEntityComponent15OnIsFogRevealerEv @0x7d8dc4
    auto SetIsFogRevealer(bool); // _ZN22MiniMapEntityComponent16SetIsFogRevealerEb @0x7d8f88
    auto EntityHasRestriction(unsigned int); // _ZN22MiniMapEntityComponent20EntityHasRestrictionEj @0x7d90e8
    auto OnMiniMapRendererDestroyed(); // _ZN22MiniMapEntityComponent26OnMiniMapRendererDestroyedEv @0x7d8e80
    auto SetIcon(char const*); // _ZN22MiniMapEntityComponent7SetIconEPKc @0x7d8ea8
    auto SetIcon(cHashedString const&); // _ZN22MiniMapEntityComponent7SetIconERK13cHashedString @0x7d8f30
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
struct DynamicShadowComponent : public ShadowEntityComponent {
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~DynamicShadowComponent(); // dtor D2 0x779b90 / D0 next slot
    virtual __ret GetComponentID() const; // _ZNK22DynamicShadowComponent14GetComponentIDEv @0x779bcc
    virtual __ret GetComponentName() const; // _ZNK22DynamicShadowComponent16GetComponentNameEv @0x779bd8
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN22DynamicShadowComponent11ComponentIDEv @0x8018e8
    auto RegisterLua(lua_State*); // _ZN22DynamicShadowComponent11RegisterLuaEP9lua_State @0x802184
};

// ---------------------------------------------------------------------------
// Entity / Sim / Game
// ---------------------------------------------------------------------------
struct RoadManagerComponent : public cEntityComponent, public SceneGraphNode, public RoadBuilder { // secondary base SceneGraphNode @+0x20 (thunks in its vtable group) // secondary base RoadBuilder @+0xd8 (thunks in its vtable group)
    // (secondary base subobject at +0x20 per RTTI typeinfo)
    // (secondary base subobject at +0xd8 per RTTI typeinfo)
    void* pRenderer; // 0x130 OnSetEntity 0x7ec5c0 str x8,[x0,#0x130]; 0x7ec60c ldr x8,[x19,#0x130] / 0x7ec614 ldr x0,[x8,#0x1b8] fetches the vertex-description resource manager
    uint32_t dwVertDescHandle; // 0x138 0x7ec618 bl 0xf92c90 (Add<VertexDescription>) -> 0x7ec61c str w0,[x19,#0x138]; RenderRoads 0x7ec870 ldr w1,[x19,#0x138] binds the vertex description
    uint8_t UNKNOWN_0x13c[4]; // 0x13c-0x13f bounded only (pad) // 2.3.1: pad
    void* pQuadTree_0x140; // 0x140 GenerateQuadTree 0x7ee420-0x7ee42c allocates 0x68, 0x7ee48c calls QuadTreeNode<RoadTri>::AddElements, 0x7ee494 stp x20,x23,[x19,#0x140] low slot; IsOnRoad 0x7edc24 ldr x0,[x19,#0x140] then Visit
    void* pDataCacheNode_0x148; // 0x148 GenerateQuadTree 0x7ee44c-0x7ee45c allocates 0x18, 0x7ee464 str x20,[x0,#0x10] stores quadtree ref, 0x7ee494 stp x20,x23,[x19,#0x140] high slot
    NdkVector vec_0x150; // 0x150-0x167 GenerateQuadTree 0x7ee0cc stp x0,x0,[x19,#0x150] + 0x7ee0d0 str x8,[x19,#0x160] writes three slots; 0x7ee18c add x10,x20,#0x18 then 0x7ee1a4 str x10,[x19,#0x158] proves 24B elements
    NdkVector vecRoads_0x168; // 0x168-0x17f OnBeginRoad 0x7ecd04 ldp x8,x10,[x0,#0x168], 0x7ecd34 add x0,x0,#0x168 -> vector<RoadRenderData>::__append; 0x7ecd44 mov w10,#0xb0 and 0x7ecd4c str x8,[x0,#0x170] prove stride and end; ctor clear covers 0x178
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~RoadManagerComponent(); // 2.3.1: D1 0x7ec324 / D0 0x7ec52c (vtable 0xfc49c0, slot @1/2)
    virtual __ret Update(float); // _ZN20RoadManagerComponent6UpdateEf @0x7fb05c
    virtual __ret GetComponentID() const; // _ZNK20RoadManagerComponent14GetComponentIDEv @0x7fd578
    virtual __ret GetComponentName() const; // _ZNK20RoadManagerComponent16GetComponentNameEv @0x7fd584
    virtual __ret OnSetEntity(); // _ZN20RoadManagerComponent11OnSetEntityEv @0x7faf44
    virtual __ret OnBeginRoad(); // _ZN20RoadManagerComponent11OnBeginRoadEv @0x7fb6a8
    virtual __ret DoRender(GameRenderer*, KleiMath::Matrix4 const&, Camera const&) const; // _ZNK20RoadManagerComponent8DoRenderEP12GameRendererRKN8KleiMath7Matrix4IfEERK6Camera @0x7fb0d8
    virtual __ret RendersAlpha() const; // _ZNK20RoadManagerComponent12RendersAlphaEv @0x7fd590
    virtual __ret ManualSortOrder() const; // _ZNK20RoadManagerComponent15ManualSortOrderEv @0x7fd598
    virtual __ret CalculateAABB(KleiMath::Matrix4 const&, KleiMath::Matrix4 const&) const; // _ZNK20RoadManagerComponent13CalculateAABBERKN8KleiMath7Matrix4IfEES4_ @0x7fcf80
    // secondary vtable group v0g1 @0xeca6f8 (offset-to-top -32, 16 slots - thunks; inherited)
    // secondary vtable group v0g2 @0xeca788 (offset-to-top -216, 3 slots - thunks; inherited)
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto GenerateVB(unsigned int, float, float, float, float, float, bool); // _ZN20RoadManagerComponent10GenerateVBEjfffffb @0x7fbb3c
    auto ComponentID(); // _ZN20RoadManagerComponent11ComponentIDEv @0x7fbccc
    auto RegisterLua(lua_State*); // _ZN20RoadManagerComponent11RegisterLuaEP9lua_State @0x7fc340
    auto GenerateQuadTree(); // _ZN20RoadManagerComponent16GenerateQuadTreeEv @0x7fc95c
    auto Release(GameRenderer*); // _ZN20RoadManagerComponent9StripData7ReleaseEP12GameRenderer @0x7facb8
};

struct cShardClientComponent : public cSerializableEntityComponent {
    void* pSubObject_0x20; // ctor 0x00803f5c-0x00803f64: new(0x18) {self-pair @0/@8, zero @0x10} stored [x19,#0x20]
    cShardClientComponent* pListNext; // ctor 0x00803f4c: str x20(self+0x28),[x19,#0x28] — intrusive list head self-ref; retypeJ-B: ctor 0x00803f4c: str x20(self+0x28),[x19,#0x28] — intrusive-list head self-ref; nodes are cShardClientComponen
    cShardClientComponent* pListPrev; // ctor 0x00803f48: stp x20,xzr,[x19,#0x30] — [0x30]=self+0x28, [0x38]=0; retypeJ-B: ctor 0x00803f48: stp x20(self+0x28),xzr,[x19,#0x30] — intrusive-list prev sentinel into own next field
    uint8_t UNKNOWN_0x38[8]; // ctor stp x20,xzr,[x19,#0x30] zeroes [0x38]; str xzr,[x19,#0x48] tail — list size/count, zeroed
    uint16_t wField_0x40; // ctor 0x00803f50: strh wzr,[x19,#0x40] (baseline wField_0x1C)
    uint8_t UNKNOWN_0x42[14]; // ctor 0x00803f6c: str xzr,[x19,#0x48] zeroes 0x48..0x4f; 0x42..0x47 untouched padding to pool stride 0x50
    // --- virtuals (vtable slot order; Phase H) ---
    virtual ~cShardClientComponent(); // dtor D2 0x803fa0 / D0 next slot
    virtual __ret PostConstruction(); // _ZN21cShardClientComponent16PostConstructionEv @0x8040c0
    virtual __ret GetComponentID() const; // _ZNK21cShardClientComponent14GetComponentIDEv @0x8051ac
    virtual __ret GetComponentName() const; // _ZNK21cShardClientComponent16GetComponentNameEv @0x8051b8
    virtual __ret OnSetEntity(); // _ZN21cShardClientComponent11OnSetEntityEv @0x8040b0
    virtual __ret Serialize(BitStream&, bool); // _ZN21cShardClientComponent9SerializeERN6RakNet9BitStreamEb @0x804a30
    virtual __ret Deserialize(BitStream&); // _ZN21cShardClientComponent11DeserializeERN6RakNet9BitStreamE @0x804bec
    virtual __ret OnPostSerialize(); // _ZN21cShardClientComponent15OnPostSerializeEv @0x8050f0
    virtual __ret SetPristine_Server(); // _ZN21cShardClientComponent18SetPristine_ServerEv @0x8051c4
    // --- non-virtual member functions (dynsym, addr = Ghidra) ---
    auto ComponentID(); // _ZN21cShardClientComponent11ComponentIDEv @0x803f18
    auto RegisterLua(lua_State*); // _ZN21cShardClientComponent11RegisterLuaEP9lua_State @0x805534
    auto UpdatePlayers(); // _ZN21cShardClientComponent13UpdatePlayersEv @0x8040d4
};

// ---------------------------------------------------------------------------
// Misc / Events / Components
// ---------------------------------------------------------------------------
// 2.3.1: unresolved (1.1.28 layout retained; see type-recovery-2.3.1/INDEX.md)
struct cSteamAccountCommunication { // MISSING_ON_ANDROID: never instantiated in this build; flat C form kept
    uint8_t base_0x00[0x150]; // cAccountCommunication flat 0x150 (abstract base cannot be embedded by value)
    NdkTreeHead pCcallback1; // R5: 24B map/tree blob -> NdkTreeHead 24B (baseline blob 24B, may be set/map not std::map - REVIEW)
    NdkTreeHead pCcallback2; // R5: 24B map/tree blob -> NdkTreeHead 24B (baseline blob 24B, may be set/map not std::map - REVIEW)
    NdkTreeHead pCcallback3; // R5: 24B map/tree blob -> NdkTreeHead 24B (baseline blob 24B, may be set/map not std::map - REVIEW)
    void* pAuthTicketBuffer;
    uint32_t dwAuthTicket;
    int32_t nTicketBufferSize;
    int32_t nField_0x118;
};

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------
struct TDataCacheShadowRenderer : public TDataCacheSceneNode {
    uint8_t mRows[24]; // stp x0,x9,[x20,#0x10] (vcall row + host+0x70 row); ldr d0,[x21,#0xb8]; str d0,[x20,#0x20]
    uint32_t dwField_28; // ldr w11,[x21,#0xb4]; str w11,[x20,#0x28] (=ShadowRenderer+0xb4 vertDescHandle region)
    uint8_t pad_0x2c[4]; // gap
    ShadowManagerComponent* pShadowManagerComponent; // ldr x8,[x21,#0xc0]; str x8,[x20,#0x30] (ShadowRenderer+0xc0 per Phase D layout); ends 0x38 = alloc; retypeJ-D
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret DrawCacheRender(GameRenderer*, Camera const&, TRenderCache*) const; // _ZNK24TDataCacheShadowRenderer15DrawCacheRenderEP12GameRendererRK6CameraP12TRenderCache @0x801ad8
    virtual ~TDataCacheShadowRenderer(); // dtor D2 0x801e58 / D0 next slot
};

struct TDataCacheVFXParticleBufferRenderer : public TDataCacheSceneNode {
    uint8_t mRow_10[16]; // 2.3.1 ctor 0x847204: stp x0,x9,[x19,#0x10]
    void* pVfxSubObject_20; // 2.3.1 ctor 0x847280: stp x10,x9,[x19,#0x20] (host+0xb8 value)
    uint64_t hostState_28; // 2.3.1 ctor 0x847264/0x847280: sub-object +0x68 read, stored @+0x28 (added)
    uint64_t hostState_30; // 2.3.1 ctor 0x847248/0x847298: sub-object +0x70 read, stored @+0x30 (added)
    uint8_t mTail_28[40]; // 2.3.1 ctor 0x847238/0x847244/0x847250: identity const block + param floats @+0x38..+0x5f (1.1.28 +0x28)
    uint32_t dwField_50; // 2.3.1 ctor 0x847274: global const low half @+0x60 (1.1.28 @0x50)
    uint32_t dwField_54; // 2.3.1 ctor 0x84729c: param+0x2c float @+0x64 (1.1.28 @0x54)
    uint64_t qwField_58; // 2.3.1 ctor 0x847254: 16B global block low half @+0x68 (1.1.28 @0x58)
    uint64_t qwField_60; // 2.3.1 ctor 0x847254: high half @+0x70 (1.1.28 @0x60)
    uint32_t nActiveCount_68; // 2.3.1 ctor 0x8472a0: str w9,[x19,#0x78] (w9=ldrh [buffer+8]); 1.1.28 @0x68)
    uint8_t UNKNOWN_0x7c[4]; // 2.3.1: unverified gap 0x7c..0x7f
    uint32_t* pColourData_70; // 2.3.1 ctor 0x8472c8: str x0,[x19,#0x80] (alloc count*4); 1.1.28 @0x70
    uint32_t* pData4B_78; // 2.3.1 ctor 0x8472ec: str x0,[x19,#0x88] (alloc count*4); 1.1.28 @0x78
    float* pData12B_80; // 2.3.1 ctor 0x847314: str x0,[x19,#0x90] (alloc count*12); 1.1.28 @0x80
    uint64_t* pData8B_88; // 2.3.1 ctor 0x84733c: str x0,[x19,#0x98] (alloc count*8); 1.1.28 @0x88
    uint32_t* pData4B_2_90; // 2.3.1 ctor 0x847360: str x0,[x19,#0xa0] (alloc count*4); 1.1.28 @0x90
    float* pData12B_2_98; // 2.3.1 ctor 0x847388: str x0,[x19,#0xa8]; alloc 0xb0 @0x847094; 1.1.28 @0x98
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret DrawCacheRender(GameRenderer*, Camera const&, TRenderCache*) const; // _ZNK35TDataCacheVFXParticleBufferRenderer15DrawCacheRenderEP12GameRendererRK6CameraP12TRenderCache @0x851a0c
    virtual ~TDataCacheVFXParticleBufferRenderer(); // dtor D2 0x853084 / D0 next slot
};

struct TDataCacheGameRender {
    float renderFloat0; // 2.3.1 CacheRender 0x759a80: str s8,[x20] (float arg) (added)
    float renderFloat4; // 2.3.1 CacheRender 0x759a94/0x759ac8: str s0,[x20,#0x4] (added)
    TDataCacheWorld cacheWorld; // 2.3.1 CacheRender 0x759a9c/0x759aa4: CacheWorld(this+0x08); World data range 0x08..0x467, size 0x460
    uint8_t orthoSceneGraphCache[0x150]; // 2.3.1 CacheRender 0x759b20/0x759b40: embedded TDataCacheOrthoScene @+0x468; UI vector at ortho+0x130, next field +0x5b8 (added)
    void* pDebugLayerCache_9; // 2.3.1 CacheRender 0x759b58/0x759b68: layer 9 result @+0x5b8 (1.1.28 +0x5a8)
    void* pDebugLayerCache_7; // 2.3.1 CacheRender 0x759abc/0x759ad8: layer 7 result @+0x5c0; stride 0x5c8 @0x752a64/0x752a70
};

struct TDataCacheParticleBufferRenderer : public TDataCacheSceneNode {
    uint8_t pad_0x10[16]; // 2.3.1 ctor 0x7db2d4: +0x10..+0x1f hold vcall result + host+0x70; Matrix4 begins 0x20
    Matrix4 matrix; // 2.3.1 ctor 0x7db2d4: rows at +0x20/+0x30/+0x40/+0x50 (64B); same as 1.1.28 0x7e9c78
    uint32_t dwField_60; // 2.3.1 ctor 0x7db2a8: stp x10,x9,[x19,#0x60] (host+0xb8)
    uint32_t dwField_64; // 2.3.1 ctor 0x7db2a8: high half (host+0xc0)
    void* pHostEmitter_68; // 2.3.1 ctor 0x7db2a8: 0x68 = host+0xc0
    uint32_t dwField_70; // 2.3.1 ctor 0x7db2c4: stp w13,w8,[x19,#0x70] (host+0xc8)
    uint32_t nActiveCount_74; // 2.3.1 ctor 0x7db2b4/0x7db2c4: zero-extended u16 count @+0x74; 4B (resized from 2B)
    void* pColourData_78; // 2.3.1 ctor 0x7db2ec: str x0,[x19,#0x78] (alloc count*4 + memcpy)
    void* pData4B_80; // 2.3.1 ctor 0x7db310: str x0,[x19,#0x80]
    void* pData12B_88; // 2.3.1 ctor 0x7db338: str x0,[x19,#0x88]
    void* pData8B_90; // 2.3.1 ctor 0x7db360: str x0,[x19,#0x90]
    void* pData4B_2_98; // 2.3.1 ctor 0x7db384/0x7db3c0: str x0,[x19,#0x98]; alloc 0xa0
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret DrawCacheRender(GameRenderer*, Camera const&, TRenderCache*) const; // _ZNK32TDataCacheParticleBufferRenderer15DrawCacheRenderEP12GameRendererRK6CameraP12TRenderCache @0x7e8be8
    virtual ~TDataCacheParticleBufferRenderer(); // dtor D2 0x7e9dd0 / D0 next slot
};

struct TDataCacheRoadManagerNode : public TDataCacheSceneNode {
    uint8_t pad_0x10[16]; // 2.3.1 DrawCacheRender 0x7ee684/0x7ee690: +0x10..+0x1f unverified; Matrix4 begins 0x20
    Matrix4 matrix; // 2.3.1 DrawCacheRender 0x7ee684/0x7ee690: this+0x20 passed to matrix multiply (64B); 1.1.28 0x7fd028/0x7fd034 same
    NdkVector vecStripData; // 2.3.1 RenderRoads 0x7ee72c/0x7ee880: {begin@0x60,end@0x68}, elements stride 0xb0 (0x7ee898 mov w28,#0xb0)
    uint32_t dwVertDescHandle; // 2.3.1 RenderRoads 0x7ee754: ldr w1,[x19,#0x78]
    uint32_t nAABBCount; // 2.3.1 RenderRoads 0x7ee784: ldrsw x1,[x19,#0x7c]
    NdkVector vecAABBData; // 2.3.1 RenderRoads 0x7ee798/0x7ee7c4: begin@0x80/end@0x88, elements stride 0x18 (0x7ee7c0 add x23,x23,#0x18)
    Renderer* pRenderer; // 2.3.1 RenderRoads 0x7eea60/0x7eea70: renderer arg/compare @+0x98; retypeJ-D
    uint8_t UNKNOWN_0xa0[8]; // 2.3.1: unverified (no access)
    // --- virtuals (vtable slot order; Phase H) ---
    virtual __ret DrawCacheRender(GameRenderer*, Camera const&, TRenderCache*) const; // _ZNK25TDataCacheRoadManagerNode15DrawCacheRenderEP12GameRendererRK6CameraP12TRenderCache @0x7fcfc0
    virtual ~TDataCacheRoadManagerNode(); // dtor D2 0x7fd4d4 / D0 next slot
};

