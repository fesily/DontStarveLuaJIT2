#include "NativeModule.hpp"
#include "DstSdk.hpp"

NATIVE_SDK_DESCRIBE("example.android.data", "1.0.0", AUTOMATIC);
static_assert(__builtin_offsetof(fixture::SimulationVTable, Update) == 2 * sizeof(void *));

#ifdef FIXTURE_mixed
using Vec = fixture::KleiMath::Vector2<float>;
static_assert(Vec::Dimensions == 2 && Vec{3, 4}.LengthSquared() == 25);
extern "C" const Vec *unit_vector(bool zero) { return zero ? &Vec::Zero : &Vec::One; }

extern "C" bool contains_tag(const fixture::TagSet *tags, const char *name) {
    fixture::cHashedString tag(name);
    return tags->ContainsTag(tag);
}
extern "C" fixture::RoadManagerComponent *road(fixture::cEntityManager *manager) {
    return manager->GetComponent<fixture::RoadManagerComponent>();
}
extern "C" void apply(const fixture::cSpatialHash<fixture::cEntity> *hash, fixture::QueryPred &pred) {
    hash->ApplyPred<fixture::QueryPred>(fixture::Multiply(1.f, 2.f), pred);
    hash->ApplyPred<fixture::QueryPred>(1, pred);
}

using Key = fixture::RakNet::Replica3 *;
using ReplicaMap = fixture::Map<Key, int, &fixture::DataStructures::compare<Key>>;
extern "C" int map_count(const ReplicaMap *map) { return map->count(); }

using BoolTable = fixture::VariableVTable<bool>;
static_assert(__builtin_offsetof(BoolTable, set_local) == 0x38);
static_assert(__builtin_offsetof(BoolTable, set) == 0x40);
extern "C" int set_local(fixture::Variable<bool> *self, fixture::lua_State *state) {
    return fixture::Variable<bool>::vtable.set_local(self, state);
}
extern "C" const void *int_table() { return &fixture::Variable<int>::vtable; }
extern "C" const void *partial_table() { return &fixture::Partial<3>::vtable; }
extern "C" const char *name3() { return fixture::Partial<3>::className; }
extern "C" const char *name6() { return fixture::Partial<6>::className; }
extern "C" const void *delete3() { return fixture::address_of(fixture::symbols::Partial3_D0); }
extern "C" const void *delete6() { return fixture::address_of(fixture::symbols::Partial6_D0); }
extern "C" int thunks(fixture::lua_State *state) {
    return fixture::Lunar<fixture::Partial<3>>::thunk(state) + fixture::Lunar<fixture::Partial<6>>::thunk(state);
}

extern "C" void tint(fixture::Simulation *sim, fixture::Colour *out) {
    *out = sim->Tint({1.f, 0.f, 0.f, 1.f}, fixture::Mode::Highlight);
}

// Separate references keep Clang from folding a switch into an ABS64 address table.
extern "C" const void *create_entry() { return fixture::address_of(fixture::symbols::CreateSimulation); }
extern "C" const void *delete_entry() { return fixture::address_of(fixture::symbols::Simulation_D0); }
extern "C" const void *destroy_entry() { return fixture::address_of(fixture::symbols::Simulation_D1); }
extern "C" const void *base_entry() { return fixture::address_of(fixture::symbols::Simulation_D2); }

extern "C" const void *address(bool code) {
    return code ? fixture::address_of(fixture::symbols::thunk) : fixture::address_of(fixture::symbols::className);
}
#endif

extern "C" fixture::Simulation **storage() {
#ifdef FIXTURE_mixed
    fixture::Tick();
#endif
    return &fixture::current;
}

extern "C" const void *table() {
    return &fixture::Simulation::vtable;
}

extern "C" int count(const fixture::Simulation *sim) {
    return sim->count();
}
