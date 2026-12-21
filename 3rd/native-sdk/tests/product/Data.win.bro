bind current = symbol("current_object");
bind scales = resolve(FindScales);
bind Simulation::vtable = symbol("table").offset(16);
bind Opaque::vtable = sig("AB CD").map(FindTable);
layout FieldView { samples = 0x10; serial = 0; }
bind FieldView::owner = offset(0x20);
