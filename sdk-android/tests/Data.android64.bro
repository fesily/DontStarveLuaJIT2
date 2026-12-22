layout Colour { size = 16; align = 4; a = 12; }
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
