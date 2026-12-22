template<unsigned char> class Partial;
template<unsigned char> class PartialVTable;

namespace RakNet { class Replica3; }
namespace DataStructures {
    template<class T> int compare(T, T);
}
template<class Key, class Value, int (*Compare)(Key, Key)> class Map;

class cEntity;
template<class Entity> class cSpatialHash {
public:
    template<class P> void ApplyPred(float, P&) const;
    template<class P> void ApplyPred(int, P&) const;
};
