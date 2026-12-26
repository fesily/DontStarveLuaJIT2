// Base DST engine SDK contract (scheme A).
//
// All engine addresses, signatures, vtables and object layouts live here or in
// platform binding files; business plugins only include the generated headers.
//
// Category A (17 hook/locate-only placeholder symbols; never call the original
// function, placeholders are NOT callable; annotated inline below):
// FrameProfiler::Push, FrameProfiler::PushSingleton, FrameProfiler::Pop,
// cNetworkClientObject2::UpdateNetStats, CoreVm::lua_module,
// CoreVm::register_debug_getsize, lua_setexecutionerror,
// FpsRender::notebook_mode, FpsRender::notebook_config,
// cNetworkComponent::Serialize, RakNet::RPC4::Signal,
// RakNet::ReliabilityLayer::InitializeVariables,
// NetworkComponentReplica3::NetworkComponentReplica3,
// NetworkComponentReplica3::~NetworkComponentReplica3,
// NetworkTick::reset_value, NetworkTick::client_tick_time,
// NetworkTick::update_fps.

enum class eUsageType : unsigned int {
    STATIC_DRAW = 9,
    STREAM_DRAW = 10,
    DYNAMIC_DRAW = 12,
    STATIC_READ = 17,
    STREAM_READ = 18,
    DYNAMIC_READ = 20,
    STATIC_COPY = 33,
    STREAM_COPY = 34,
    DYNAMIC_COPY = 36
}

// Hook replacement anchors only: the profiler hooks install a raw jump to the
// replacement with no original-function trampoline, so the original is never
// called. All three placeholder prototypes (Push, PushSingleton, Pop) are NOT
// callable. Real member ABI was verified on the current Linux/Windows targets
// (Push: this + 3 args; Pop: this-only). PushSingleton is bound on Linux only.
class FrameProfiler {
    static void Push();
    static void PushSingleton();
    static void Pop();
}

// Locate-only anchor for decode_net_stats and an attach listener. The original
// function is never called through this declaration; the placeholder prototype
// is NOT callable.
class cNetworkClientObject2 {
    static void UpdateNetStats();
}

// Locate-only anchors; the placeholder prototypes are NOT callable.
//
// lua_module: address used only as the lua_module_base offset origin. In the
// symbol-bearing reference builds the real function at this address is
// index2adr(lua_State*, int); it is not invoked through this SDK. Note the
// imac (macOS) binding currently has 0 hits on the available macOS sample.
//
// register_debug_getsize: address passed to FastHook::Install for a whole-
// function replacement with no callback to the original. Linux/Windows bind
// luaopen_getsize(lua_State*); the imac binding hits a different real symbol,
// debug_getsize(lua_State*).
namespace CoreVm {
    void lua_module();
    void register_debug_getsize();
}

// Locate-only anchor: the address is passed to DecodeExecutionErrorStorage to
// decode an instruction window; the function is never called. Real C prototype
// is void(const char*); the placeholder prototype is NOT callable.
void lua_setexecutionerror();

namespace AppVersion {
    const char* GetBranch();
    const char* GetRevisionString();
}

// Windows-only locate anchors; the placeholder prototypes are NOT callable.
// notebook_mode: address used for a runtime rip-relative MOVSS displacement
// patch. notebook_config: address replaced with a no-op gate (no original
// trampoline).
namespace FpsRender {
    void notebook_mode();
    void notebook_config();
}

class cNetworkComponent {
    // Offset 0x20 is actually the secondary Replica3/cNetworkReplica subobject
    // vptr (the primary vtable lives at offset 0), not the main object vtable.
    unsigned long long vtablePtr;
    // Windows-only in-function probe anchor (not the function entry). Used only
    // to attach a probe listener; the original is never called. Real member is
    // Serialize(SerializeParameters*); this placeholder prototype is NOT callable.
    static void Serialize();
}

namespace RakNet {
    class Replica3 {
        unsigned long long vtablePtr;
        // Field actually belongs to base class RakNet::NetworkIDObject; offset 8
        // is correct as modeled in this flat layout.
        unsigned long long networkID;
    }

    class RPC4 {
        // Windows-only attach probe anchor; the original is never called.
        // ResetNextRpcInfo rewrites explicit arguments 3/4/5 (priority,
        // reliability, channel) via the invocation context. Verified on the
        // current Windows target: this + 8 explicit args, with no
        // cNetworkManager* (older Android sample has one extra arg). Placeholder
        // prototype is NOT callable.
        static void Signal();
    }

    class ReliabilityLayer {
        // Windows-only in-function address (inside the enclosing function's
        // this-offset clear sequence), used only for a non-null/order check
        // anchor, never attached or called. Placeholder prototype is NOT callable.
        static void InitializeVariables();
        // Actual call point on Windows via the original trampoline: 6 total
        // parameters (this + 5 explicit) verified against the current Windows
        // target. The Android sample has one fewer explicit parameter
        // (no RakNetRandom*) and is not a supported target.
        static void SendBitStream(void* self, void* socket, void* sysAddress, void* bitStream,
                                  void* rnRandom, unsigned long long currentTime);
        ~ReliabilityLayer();
    }

    // RakNet BitStream prefix + internal stack buffer (complete layout).
    value BitStream {
        unsigned int numberOfBitsUsed;
        unsigned int numberOfBitsAllocated;
        unsigned int readOffset;
        unsigned int reserved0;
        unsigned char* data;
        unsigned char copyData;
        unsigned char stackData[256];
        unsigned char tailPad[7];
    }
}

// No such C++ class exists. The ctor binding is an in-function probe inside
// cNetworkComponent::cNetworkComponent() that loads the secondary Replica3
// vtable; the provider disassembles that instruction to read the vtable. The
// ctor and dtor bindings resolve to the same address and the dtor alias has no
// consumers. Both placeholder prototypes (NetworkComponentReplica3 ctor and
// dtor) are NOT callable.
class NetworkComponentReplica3 {
    NetworkComponentReplica3();
    ~NetworkComponentReplica3();
}

class HWBuffer {
    unsigned long long vtablePtr;
    unsigned int stride;
    unsigned int count;
    unsigned int glBufferID;
    eUsageType usageType;
    static void Init(void* self, const void* data);
    ~HWBuffer();
}

// Windows MSVC ABI: [2] is the actual TargetType slot ([0] deleting dtor, [1]
// Init); consumed on Windows only. Under Itanium/macOS ABI the slot is [3].
vtable HWBuffer {
    [2] unsigned int TargetType();
}

class Batcher {
    static void Flush(void* self);
}

// Windows-only in-function immediate/instruction-window patch points, not
// function entries. The placeholder prototypes (reset_value,
// client_tick_time, update_fps) are NOT callable.
namespace NetworkTick {
    void reset_value();
    void client_tick_time();
    void update_fps();
}

// Bullet 2.82 physics locate-only anchors for the SDK provider.
// Placeholder prototypes are NOT callable: the provider only uses these
// function addresses to find the btDiscreteDynamicsWorld vtable and decode
// the gContactProcessedCallback location. Bindings exist for Linux x86_64
// (Itanium) and Windows x64 (MSVC); iMac bindings are not added yet.
// Linux 768999 vtable slots are 11/13/35..39; MSVC Windows slots are
// 10/12/34..38 (one scalar deleting dtor at slot 0); btPersistentManifold::
// refreshContactPoints is the contact-callback site on both platforms.
class btDiscreteDynamicsWorld {
    static void stepSimulation();
    static void performDiscreteCollisionDetection();
    static void predictUnconstraintMotion();
    static void integrateTransforms();
    static void calculateSimulationIslands();
    static void solveConstraints();
    static void updateActivationState();
}

class btPersistentManifold {
    static void refreshContactPoints();
}

class cEntity {
    float worldPosX;
    float worldPosY;
    float worldPosZ;
}

class EntityLuaProxy {
    // SDK models only entity @0. The complete real type also has fields at +8,
    // +0x10 and +0x14, which no consumer reads.
    cEntity* entity;
}
