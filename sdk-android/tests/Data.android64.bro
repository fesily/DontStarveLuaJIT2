layout Colour { size = 16; align = 4; a = 12; }
layout KleiMath::Vector2<float> { size = 8; align = 4; x = 0; y = 4; }
bind Simulation::Tint(Colour, Mode) = symbol("tint");
bind current = symbol("current_object");
bind Simulation::vtable = symbol("table");
bind Tick() = symbol("tick");
bind Lunar<Proxy>::thunk = symbol("entry");
bind Proxy::className = symbol("label");
bind Simulation::count = offset(0x240);
bind Simulation::Simulation(int) [C1] as CreateSimulation = symbol("create");
bind Simulation::Simulation(int) [C2] = symbol("unused_base_ctor");
bind Simulation::~Simulation() [D0] = symbol("delete_sim");
bind Simulation::~Simulation() [D1] = symbol("destroy_sim");
bind Simulation::~Simulation() [D2] = symbol("destroy_base");
bind Partial<(unsigned char) 3>::className = symbol("name3");
bind Partial<(unsigned char)6>::className = symbol("name6");
bind Partial<(unsigned char)3>::~Partial() [D0] as Partial3_D0 = symbol("delete3");
bind Partial<(unsigned char)6>::~Partial() [D0] as Partial6_D0 = symbol("delete6");
bind Lunar<Partial<(unsigned char)3>>::thunk(lua_State*) = symbol("thunk3");
bind Lunar<Partial<(unsigned char)6>>::thunk(lua_State*) = symbol("thunk6");
bind Partial<(unsigned char)3>::vtable = symbol("partial_table");
bind Variable<bool>::vtable = symbol("bool_table");
bind Variable<int>::vtable = symbol("int_table");
bind Map<RakNet::Replica3*,int,&DataStructures::compare<RakNet::Replica3*>>::count() const = symbol("map_count");
layout cEntityManager { count = 8; }
bind cEntityManager::GetComponent<RoadManagerComponent>() = symbol("_ZN14cEntityManager12GetComponentI20RoadManagerComponentEEPT_v");
bind cSpatialHash<cEntity>::ApplyPred<QueryPred>(float, QueryPred&) const = symbol("apply_float");
bind cSpatialHash<cEntity>::ApplyPred<QueryPred>(int, QueryPred&) const = symbol("apply_int");
bind operator*<float>(float, float) as Multiply = symbol("multiply");
layout cHashedString { size = 4; align = 4; hash = 0; }
bind cHashedString::cHashedString(const char*) [C1] = symbol("hash_init");
bind cHashedString::cHashedString(const cHashedString&) [C1] = symbol("hash_copy");
bind cHashedString::cHashedString(const cHashedString&) [C2] = symbol("unused_hash_base");
bind cHashedString::~cHashedString() [D1] = symbol("hash_destroy");
bind TagSet::ContainsTag(cHashedString) const = symbol("_ZNK6TagSet11ContainsTagE13cHashedString");
