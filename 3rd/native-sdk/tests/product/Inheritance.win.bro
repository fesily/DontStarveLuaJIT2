layout Root { size = 8; align = 8; id = 0; }
layout Primary { size = 0x10; align = 8; }
layout Secondary { size = 4; align = 4; index = 0; }
layout Composite { base(Secondary) = 0x10; value = 0x14; }
bind Composite::state = offset(0x20);
bind Composite::vtable = symbol("primary_table");
bind Composite::vtable_as_Secondary = symbol("secondary_table");
