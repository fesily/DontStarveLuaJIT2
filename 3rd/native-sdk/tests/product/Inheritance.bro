class Composite : Primary, Secondary {
    int value;
    dynamic int state;
}

class Secondary {
    int index;
}

class Primary : Root {
}

class Root {
    int id;
}

vtable Composite : Primary {
    [2] int Read() const;
    [5] void Tick(float);
}
vtable Composite as Secondary : Secondary;
vtable Primary : Root;
vtable Root {
    [2] int Read() const;
    [3] void Reset();
}
vtable Secondary {
    [1] bool Ready() const;
}
