// Example rules only; no game binary is required.
bind Simulation::Update(float)
    = sig("48 89 5C 24 ?? 57")
        .offset(-0x3E)
        .where(VerifyUpdate);

bind Simulation::IsPaused() const = resolve(sim::FindPaused);
bind Simulation::Inspect(const Entity*) = sig("E8 ?? ?? ?? ??").map(FindEntry);
