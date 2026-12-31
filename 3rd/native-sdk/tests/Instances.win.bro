layout PairView<cSpatialHash<cEntity>, int> { count = 0; }
bind Lunar<AnimStateLuaProxy>::thunk(lua_State*) = symbol("lua_thunk");
bind AnimStateLuaProxy::className = symbol("proxy_name");
bind lua_pushcclosure(lua_State*, lua_CFunction, int) = symbol("lua_pushcclosure");
layout CallbackView { id = 0; callbackFn = 8; }
bind Controller::Controller() [ctor] = symbol("controller_ctor");
bind Controller::~Controller() [dtor] = symbol("controller_dtor");
bind Controller::~Controller() [scalar_deleting] as DeleteController = symbol("controller_delete");
