namespace KleiMath {
    value Vector2<float> {
        float x;
        float y;
    }
}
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

class Partial<(unsigned char)3> {
    static const char* className;
    ~Partial();
}
class Partial<(unsigned char)6> {
    static const char* className;
    ~Partial();
}
class Lunar<Partial<(unsigned char)3>> { static int thunk(lua_State*); }
class Lunar<Partial<(unsigned char)6>> { static int thunk(lua_State*); }
vtable Partial<(unsigned char)3>;
vtable Variable<bool> {
    [7] int set_local(lua_State*);
    [8] int set(lua_State*);
}
vtable Variable<int>;
class Map<RakNet::Replica3*, int, &DataStructures::compare<RakNet::Replica3*>> {
    int count() const;
}
class cEntityManager {
    int count;
    RoadManagerComponent* GetComponent<RoadManagerComponent>();
}
class cSpatialHash<cEntity> {
    void ApplyPred<QueryPred>(float, QueryPred&) const;
    void ApplyPred<QueryPred>(int, QueryPred&) const;
}
float operator*<float>(float, float);
complete class cHashedString {
    unsigned int hash;
    cHashedString(const char*);
    cHashedString(const cHashedString&);
    ~cHashedString();
}
class TagSet {
    bool ContainsTag(cHashedString) const;
}
