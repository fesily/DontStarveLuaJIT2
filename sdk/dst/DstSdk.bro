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
}

address function FrameProfiler::Push as FrameProfilerPush;
address function FrameProfiler::PushSingleton as FrameProfilerPushSingleton;
address function FrameProfiler::Pop as FrameProfilerPop;

class cNetworkClientObject2 {
}

address function cNetworkClientObject2::UpdateNetStats as UpdateNetStats;

namespace CoreVm {
}

address function CoreVm::lua_module as CoreVm_lua_module;
address function CoreVm::register_debug_getsize as CoreVm_register_debug_getsize;
address function CoreVm::execution_error as CoreVm_execution_error;
address function CoreVm::build_type as CoreVm_build_type;
address function CoreVm::macos_version as CoreVm_macos_version;

namespace FpsRender {
}

address function FpsRender::notebook_mode as FpsRender_notebook_mode;
address function FpsRender::notebook_config as FpsRender_notebook_config;

class NetworkComponent {
    unsigned long long vtablePtr;
}

address function NetworkComponent::Serialize as NetworkComponent_Serialize;

class Replica3 {
    unsigned long long vtablePtr;
    unsigned long long networkID;
}

class RPC4 {
}

address function RPC4::Signal as RPC4_Signal;

class ReliabilityLayer {
    ~ReliabilityLayer();
}

address function ReliabilityLayer::InitializeVariables as ReliabilityLayer_InitializeVariables;
address function ReliabilityLayer::SendBitStream as ReliabilityLayer_SendBitStream;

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
    ~HWBuffer();
}

address function HWBuffer::Init as HWBuffer_Init;

vtable HWBuffer {
    [2] unsigned int TargetType();
}

class Batcher {
}

address function Batcher::Flush as Batcher_Flush;

namespace NetworkTick {
}

address function NetworkTick::reset_value as NetworkTick_reset_value;
address function NetworkTick::client_tick_time as NetworkTick_client_tick_time;
address function NetworkTick::update_fps as NetworkTick_update_fps;

class cEntity {
    float worldPosX;
    float worldPosY;
    float worldPosZ;
}

class EntityLuaProxy {
    cEntity* entity;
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
