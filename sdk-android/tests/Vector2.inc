static const Vector2<float> Zero = {0.f, 0.f};
static const Vector2<float> One = {1.f, 1.f};
static constexpr int Dimensions = 2;
constexpr float LengthSquared() const { return x * x + y * y; }
