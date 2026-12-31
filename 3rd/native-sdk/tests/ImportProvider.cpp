#include "DstSdk.hpp"

namespace dst {
    static int inspections;

    void Simulation::Inspect(const Entity *) { ++inspections; }
    bool Controller::HasSimulation() const { return true; }
}// namespace dst

int dst::Add(int a, int b) { return a + b + inspections; }
