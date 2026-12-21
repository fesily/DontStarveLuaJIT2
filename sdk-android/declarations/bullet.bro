// DST Android 2.3.1 Bullet contract subset.
// Parameters and mangled symbols are taken from
// 3rd/dst/game_decompiler/types_android_2.3.1.hpp (bt* section, lines 3944-4055).
// Return types are contract declarations; the generated header records `auto`.

class btCollisionShape {
}

class btTransform {
    float m_basis[12];
    float m_origin[3];
    float m_pad;
}

class btPersistentManifoldArray {
    int m_size;
    int m_capacity;
    btPersistentManifold** m_data;
    bool m_ownsMemory;
}

class btRigidBodyArray {
    int m_size;
    int m_capacity;
    btRigidBody** m_data;
    bool m_ownsMemory;
}

class btTypedConstraintArray {
    int m_size;
    int m_capacity;
    btTypedConstraint** m_data;
    bool m_ownsMemory;
}

class btDispatcherInfo {
    bool m_useContinuous;
}

class btCollisionWorld {
    btCollisionDispatcher* m_dispatcher1;
    btDispatcherInfo m_dispatchInfo;
}

class btDynamicsWorld : btCollisionWorld {
    btContactSolverInfo m_solverInfo;
}

class btDiscreteDynamicsWorld : btDynamicsWorld {
    btTypedConstraintArray m_constraints;
    btRigidBodyArray m_nonStaticRigidBodies;
    bool m_applySpeculativeContactRestitution;
    btPersistentManifoldArray m_predictiveManifolds;
}

class btRigidBody {
    btTransform m_interpolationWorldTransform;
    int m_collisionFlags;
    int m_activationState1;
    float m_ccdMotionThreshold;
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
    btPersistentManifoldArray m_manifoldsPtr;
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

class MyMotionState : btMotionState { // sizeof 0x50
    cTransformComponent* mTrans; // @0x08 cTransformComponent* (OnSetEntity 0x6e3b28; setWorldTransform 0x6e6ec8)
    uint8_t mGraphicsWorldTrans[64]; // @0x10 btTransform; getWorldTransform 0x6e6ea4 copies 64B
    virtual ~MyMotionState();
    virtual void getWorldTransform(btTransform&) const;
    virtual void setWorldTransform(btTransform const&);
}

global unsigned char gMotionStates;
global unsigned char gMyMotionStateVtableAddress;
global unsigned char gFlushMotionStatesFunction;
global unsigned char gAppendMotionStateFunction;
global unsigned char gMyMotionStateSetTransformFunction;

class btContactSolverInfo {
    int m_numIterations;
    int m_solverMode;
    int m_minimumSolverBatchSize;
}

vtable btDiscreteDynamicsWorld {
    [11] void performDiscreteCollisionDetection();
    [13] int stepSimulation(float, int, float);
    [35] void predictUnconstraintMotion(float);
    [36] void integrateTransforms(float);
    [37] void calculateSimulationIslands();
    [38] void solveConstraints(btContactSolverInfo&);
}
