class Controller {
    Controller();
    virtual ~Controller();
    virtual Simulation* GetSimulation();
    bool HasSimulation() const;
    int values[3];
}

void LogEvent(const char* message, ...) = win 0x0, mac 0x20;
int LocalOnly() = inline;
int Add(int lhs, int rhs) = win 0x0, mac 0x2;
