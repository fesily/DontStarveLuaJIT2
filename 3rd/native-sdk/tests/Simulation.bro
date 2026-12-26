class Simulation {
    void Update(float dt);
    void Update(double dt);
    bool IsPaused() const;
    static void Inspect(const Entity* entity);
    int mCount;
}
