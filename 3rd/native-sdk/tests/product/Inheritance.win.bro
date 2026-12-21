layout Root { id = 0; }
layout Secondary { index = 0; }
layout Composite { base(Secondary) = 0x10; value = 0x14; }
bind Composite::state = offset(0x20);
bind Composite::vtable = symbol("primary_table");
bind Composite::vtable_as_Secondary = symbol("secondary_table");
