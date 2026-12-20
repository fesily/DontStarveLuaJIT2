// DST Android 2.3.1 Bullet contract subset.
// Parameters and mangled symbols are taken from
// 3rd/dst/game_decompiler/types_android_2.3.1.hpp (bt* section, lines 3944-4055).
// Return types are contract declarations; the generated header records `auto`.

class btCollisionShape {
}

class btDynamicsWorld {
}

class btRigidBody {
    void setDamping(float, float);
    void setGravity(btVector3 const&);
    void applyDamping(float);
    void applyGravity();
    void applyImpulse(btVector3 const&, btVector3 const&);
    void setMassProps(float, btVector3 const&);
    void setupRigidBody(btRigidBodyConstructionInfo const&);
    void addConstraintRef(btTypedConstraint*);
    void proceedToTransform(btTransform const&);
    void saveKinematicState(float);
    void integrateVelocities(float);
    void removeConstraintRef(btTypedConstraint*);
    void updateInertiaTensor();
    void setCenterOfMassTransform(btTransform const&);
    void predictIntegratedTransform(float, btTransform&);
}

class btDbvtBroadphase {
    void printStats();
    btBroadphaseProxy* createProxy(btVector3 const&, btVector3 const&, int, void*, short, short, btDispatcher*, void*);
    void destroyProxy(btBroadphaseProxy*, btDispatcher*);
    void setAabbForceUpdate(btBroadphaseProxy*, btVector3 const&, btVector3 const&, btDispatcher*);
    void performDeferredRemoval(btDispatcher*);
    btOverlappingPairCache* getOverlappingPairCache();
    void calculateOverlappingPairs(btDispatcher*);
    void collide(btDispatcher*);
    void rayTest(btVector3 const&, btVector3 const&, btBroadphaseRayCallback&, btVector3 const&, btVector3 const&);
    void setAabb(btBroadphaseProxy*, btVector3 const&, btVector3 const&, btDispatcher*);
    void aabbTest(btVector3 const&, btVector3 const&, btBroadphaseAabbCallback&);
    void optimize();
    void benchmark(btBroadphaseInterface*);
    void resetPool(btDispatcher*);
}

class btDefaultCollisionConfiguration {
    btVoronoiSimplexSolver* getSimplexSolver();
    btPoolAllocator* getCollisionAlgorithmPool();
    btPoolAllocator* getPersistentManifoldPool();
    btCollisionAlgorithmCreateFunc* getCollisionAlgorithmCreateFunc(int, int);
    void setPlaneConvexMultipointIterations(int, int);
    void setConvexConvexMultipointIterations(int, int);
}

class btCollisionDispatcher {
    void clearManifold(btPersistentManifold*);
    btCollisionAlgorithm* findAlgorithm(btCollisionObjectWrapper const*, btCollisionObjectWrapper const*, btPersistentManifold*);
    bool needsResponse(btCollisionObject const*, btCollisionObject const*);
    btPersistentManifold* getNewManifold(btCollisionObject const*, btCollisionObject const*);
    bool needsCollision(btCollisionObject const*, btCollisionObject const*);
    void releaseManifold(btPersistentManifold*);
    static void defaultNearCallback(btBroadphasePair&, btCollisionDispatcher&, btDispatcherInfo const&);
    void freeCollisionAlgorithm(void*);
    btPoolAllocator* getInternalManifoldPool();
    void dispatchAllCollisionPairs(btOverlappingPairCache*, btDispatcherInfo const&, btDispatcher*);
    void* allocateCollisionAlgorithm(int);
    btPersistentManifold** getInternalManifoldPointer();
    btPersistentManifold* getManifoldByIndexInternal(int);
    void registerCollisionCreateFunc(int, int, btCollisionAlgorithmCreateFunc*);
}

class btSequentialImpulseConstraintSolver {
    void reset();
    int btRandInt2(int);
    unsigned int btRand2();
    float restitutionCurve(float, float);
    void initSolverBody(btSolverBody*, btCollisionObject*, float);
    void convertContact(btPersistentManifold*, btContactSolverInfo const&);
    void convertContacts(btPersistentManifold**, int, btContactSolverInfo const&);
    void solveGroup(btCollisionObject**, int, btPersistentManifold**, int, btTypedConstraint**, int, btContactSolverInfo const&, btIDebugDraw*, btDispatcher*);
    btSolverBody& getOrInitSolverBody(btCollisionObject&, float);
    void solveSingleIteration(int, btCollisionObject**, int, btPersistentManifold**, int, btTypedConstraint**, int, btContactSolverInfo const&, btIDebugDraw*);
    int addFrictionConstraint(btVector3 const&, int, int, int, btManifoldPoint&, btVector3 const&, btVector3 const&, btCollisionObject*, btCollisionObject*, float, float, float);
    void setupContactConstraint(btSolverConstraint&, int, int, btManifoldPoint&, btContactSolverInfo const&, float&, btVector3 const&, btVector3 const&);
    void setupFrictionConstraint(btSolverConstraint&, btVector3 const&, int, int, btManifoldPoint&, btVector3 const&, btVector3 const&, btCollisionObject*, btCollisionObject*, float, float, float);
    static void applyAnisotropicFriction(btCollisionObject*, btVector3&, int);
    void resolveSplitPenetrationSIMD(btSolverBody&, btSolverBody&, btSolverConstraint const&);
    int addRollingFrictionConstraint(btVector3 const&, int, int, int, btManifoldPoint&, btVector3 const&, btVector3 const&, btCollisionObject*, btCollisionObject*, float, float, float);
    void setFrictionConstraintImpulse(btSolverConstraint&, int, int, btManifoldPoint&, btContactSolverInfo const&);
    float solveGroupCacheFriendlySetup(btCollisionObject**, int, btPersistentManifold**, int, btTypedConstraint**, int, btContactSolverInfo const&, btIDebugDraw*);
    float solveGroupCacheFriendlyFinish(btCollisionObject**, int, btContactSolverInfo const&);
    void setupRollingFrictionConstraint(btSolverConstraint&, btVector3 const&, int, int, btManifoldPoint&, btVector3 const&, btVector3 const&, btCollisionObject*, btCollisionObject*, float, float, float);
    void resolveSingleConstraintRowGeneric(btSolverBody&, btSolverBody&, btSolverConstraint const&);
    float solveGroupCacheFriendlyIterations(btCollisionObject**, int, btPersistentManifold**, int, btTypedConstraint**, int, btContactSolverInfo const&, btIDebugDraw*);
    void resolveSingleConstraintRowLowerLimit(btSolverBody&, btSolverBody&, btSolverConstraint const&);
    void resolveSingleConstraintRowGenericSIMD(btSolverBody&, btSolverBody&, btSolverConstraint const&);
    void resolveSingleConstraintRowLowerLimitSIMD(btSolverBody&, btSolverBody&, btSolverConstraint const&);
    void resolveSplitPenetrationImpulseCacheFriendly(btSolverBody&, btSolverBody&, btSolverConstraint const&);
    void solveGroupCacheFriendlySplitImpulseIterations(btCollisionObject**, int, btPersistentManifold**, int, btTypedConstraint**, int, btContactSolverInfo const&, btIDebugDraw*);
}

class btMotionState {
    virtual ~btMotionState();
}

class MyMotionState : btMotionState {
    uint8_t UNKNOWN_0x08[8];
    uint8_t mGraphicsWorldTrans[64];
    virtual ~MyMotionState();
    virtual void getWorldTransform(btTransform&) const;
    virtual void setWorldTransform(btTransform const&);
}
