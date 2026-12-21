// global int ignored;
global Simulation* current;
global float scales[3];
vtable Simulation {
    [2] bool Enabled() const;
    [5] void Update(float);
}
vtable Opaque;
void Tick();

class FieldView {
    int serial;
    int samples[2];
    dynamic Simulation* owner;
}
