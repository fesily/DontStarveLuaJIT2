namespace Game {
    complete class Pair {
        int z;
        float a;
        static int count;
    }
    complete class Hash {
        unsigned int hash;
        Hash(const Hash&);
        ~Hash();
    }
    class Registry {
        Pair Read(Hash) const;
    }
}
