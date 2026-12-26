#pragma once

namespace demo {
    struct Opaque;
    struct Left {
        int first;
    };
    struct Right {
        int second;
    };
    struct Combined : Left, Right {
        int values[2];
    };
    struct Derived : virtual Right {
        int next;
    };
    struct Bits {
        unsigned flag : 1;
        unsigned : 0;
        int count;
    };
    struct Pointer {
        Opaque *object;
    };
    static_assert(sizeof(Combined) == 16 && alignof(Combined) == 4);
    static_assert(sizeof(Pointer) == 8);
}// namespace demo
