// Base DST engine SDK contract (scheme A).
//
// All engine addresses, signatures, vtables and object layouts live here or in
// platform binding files; business plugins only include the generated headers.

enum class eUsageType : unsigned int {
    STATIC_DRAW = 9,
    STREAM_DRAW = 10,
    STATIC_COPY = 12,
    STATIC_READ = 17,
    STREAM_READ = 18,
    STREAM_COPY = 20,
    DYNAMIC_READ = 33,
    DYNAMIC_DRAW = 34,
    DYNAMIC_COPY = 36
}

class FrameProfiler {
    static void Push();
    static void PushSingleton();
    static void Pop();
}

class cNetworkClientObject2 {
    static void UpdateNetStats();
}

namespace CoreVm {
    void lua_module();
    void register_debug_getsize();
}

void lua_setexecutionerror();

namespace AppVersion {
    const char* GetBranch(void* self);
    const char* GetRevisionString();
}

namespace FpsRender {
    void notebook_mode();
    void notebook_config();
}

class cNetworkComponent {
    unsigned long long vtablePtr;
    static void Serialize();
}

namespace RakNet {
    class Replica3 {
        unsigned long long vtablePtr;
        unsigned long long networkID;
    }

    class RPC4 {
        static void Signal();
    }

    class ReliabilityLayer {
        static void InitializeVariables();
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

vtable HWBuffer {
    [2] unsigned int TargetType();
}

class Batcher {
    static void Flush(void* self);
}

namespace NetworkTick {
    void reset_value();
    void client_tick_time();
    void update_fps();
}

class cEntity {
    float worldPosX;
    float worldPosY;
    float worldPosZ;
}

class EntityLuaProxy {
    cEntity* entity;
}
