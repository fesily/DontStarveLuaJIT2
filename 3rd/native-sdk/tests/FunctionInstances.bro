class cEntityManager {
    RoadManagerComponent* GetComponent<RoadManagerComponent>();
    OtherComponent* GetComponent<OtherComponent>();
}
class cSpatialHash<cEntity> {
    void ApplyPred<QueryPred>(KleiMath::Vector2<float>, float, QueryPred&) const;
    void ApplyPred<QueryPred>(float, QueryPred&) const;
}
namespace Math {
    float operator*<float>(float, float);
    int Read<Box<(unsigned char) 3>>(int);
}
