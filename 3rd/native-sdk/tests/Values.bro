value ColourPair {
    Colour colours[2];
    Mode mode;
}

value Colour {
    float r;
    float g;
    float b;
    float a;
}

enum class Mode : unsigned char { Once = 0, Loop = 0x02, }
enum class UnknownMode : int;
using TintCallback = Colour (*)(Colour, Mode);
Colour Tint(Colour, Mode);
ColourPair Blend(ColourPair, UnknownMode);
