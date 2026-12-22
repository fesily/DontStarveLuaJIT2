value Colour {
    float r;
    float g;
    float b;
    float a;
}
enum class Mode : uint8_t { Normal = 0, Highlight = 1 }
class Simulation {
    Colour Tint(Colour, Mode);
    Simulation(int);
    virtual ~Simulation();
    dynamic int count;
}
global Simulation* current;
vtable Simulation {
    [0] ~Simulation();
    [1] void Update(float);
}
void Tick();
address function Lunar<Proxy>::thunk;
address data Proxy::className;
