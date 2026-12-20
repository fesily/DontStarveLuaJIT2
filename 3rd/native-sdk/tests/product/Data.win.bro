bind current = symbol("current_object");
bind scales = resolve(FindScales);
bind Simulation::vtable = symbol("table").offset(16);
bind Opaque::vtable = sig("AB CD").map(FindTable);
