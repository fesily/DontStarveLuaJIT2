class Simulation {
    dynamic int count;
}
global Simulation* current;
vtable Simulation {
    [0] ~Simulation();
    [1] void Update(float);
}
void Tick();
