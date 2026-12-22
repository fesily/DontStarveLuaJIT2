class Lunar<AnimStateLuaProxy> {
    static int thunk(lua_State*);
}
class AnimStateLuaProxy {
    static const char* className;
}
class cLuaNetworkVariableType<int> {
    void set(lua_State*);
}
class cSpatialHash<cEntity> {
    void RemoveItem(cEntity*);
}
class PairView<cSpatialHash<cEntity>, int> {
    static cSpatialHash<cEntity>* current;
    dynamic int index;
    int count;
}
address function Lunar<OtherProxy>::thunk as OtherThunk;
address data OtherProxy::className;

void lua_pushcclosure(lua_State*, lua_CFunction, int);
using lua_CFunction = LuaCallback;
using LuaCallback = int (*)(lua_State* state);
using EntityId = unsigned int;
class CallbackView {
    EntityId id;
    lua_CFunction callbackFn;
}
