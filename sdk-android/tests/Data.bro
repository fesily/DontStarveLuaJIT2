class Simulation {}
global Simulation* current;
vtable Simulation {
    [2] void Update(float);
}
void Tick();
