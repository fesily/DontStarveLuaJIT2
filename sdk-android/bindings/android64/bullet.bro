// Android 64-bit (arm64, Itanium C++ ABI) Bullet locators.
// The names below are ELF dynamic-symbol names recorded in
// 3rd/dst/game_decompiler/types_android_2.3.1.hpp. The platform loader supplies
// Callbacks::lookup_symbol from the loaded libDontStarve.so symbol table.

layout btTransform { size = 0x40; align = 4; m_basis = 0; m_origin = 0x30; m_pad = 0x3c; }
layout btPersistentManifoldArray {
    size = 0x20; align = 8;
    m_size = 4;
    m_capacity = 8;
    m_data = 0x10;
    m_ownsMemory = 0x18;
}
layout btRigidBodyArray {
    size = 0x20; align = 8;
    m_size = 4;
    m_capacity = 8;
    m_data = 0x10;
    m_ownsMemory = 0x18;
}
layout btTypedConstraintArray {
    size = 0x20; align = 8;
    m_size = 4;
    m_capacity = 8;
    m_data = 0x10;
    m_ownsMemory = 0x18;
}
layout btDispatcherInfo { size = 0x30; align = 8; m_useContinuous = 0x10; }
layout btContactSolverInfo {
    size = 0x54; align = 4;
    m_numIterations = 0x14;
    m_solverMode = 0x40;
    m_minimumSolverBatchSize = 0x48;
}
layout btCollisionWorld {
    size = 0x78; align = 8;
    m_dispatcher1 = 0x28;
    m_dispatchInfo = 0x30;
}
layout btDynamicsWorld { size = 0xe8; align = 8; m_solverInfo = 0x90; }
layout btCollisionDispatcher { size = 0x2900; align = 8; m_manifoldsPtr = 0x10; }
layout btRigidBody {
    size = 0x298; align = 8;
    m_interpolationWorldTransform = 0x48;
    m_collisionFlags = 0xe0;
    m_activationState1 = 0xec;
    m_ccdMotionThreshold = 0x118;
}
layout MyMotionState {
    size = 0x50; align = 8;
    mTrans = 0x08;
    mGraphicsWorldTrans = 0x10;
}
layout btDiscreteDynamicsWorld {
    size = 0x1c8; align = 8;
    m_constraints = 0x120;
    m_nonStaticRigidBodies = 0x140;
    m_applySpeculativeContactRestitution = 0x17b;
    m_predictiveManifolds = 0x1a8;
}

bind btRigidBody::setDamping(float, float) = symbol("_ZN11btRigidBody10setDampingEff");
bind btRigidBody::setGravity(btVector3 const&) = symbol("_ZN11btRigidBody10setGravityERK9btVector3");
bind btRigidBody::applyDamping(float) = symbol("_ZN11btRigidBody12applyDampingEf");
bind btRigidBody::applyGravity() = symbol("_ZN11btRigidBody12applyGravityEv");
bind btRigidBody::applyImpulse(btVector3 const&, btVector3 const&) = symbol("_ZN11btRigidBody12applyImpulseERK9btVector3S2_");
bind btRigidBody::setMassProps(float, btVector3 const&) = symbol("_ZN11btRigidBody12setMassPropsEfRK9btVector3");
bind btRigidBody::setupRigidBody(btRigidBodyConstructionInfo const&) = symbol("_ZN11btRigidBody14setupRigidBodyERKNS_27btRigidBodyConstructionInfoE");
bind btRigidBody::addConstraintRef(btTypedConstraint*) = symbol("_ZN11btRigidBody16addConstraintRefEP17btTypedConstraint");
bind btRigidBody::proceedToTransform(btTransform const&) = symbol("_ZN11btRigidBody18proceedToTransformERK11btTransform");
bind btRigidBody::saveKinematicState(float) = symbol("_ZN11btRigidBody18saveKinematicStateEf");
bind btRigidBody::integrateVelocities(float) = symbol("_ZN11btRigidBody19integrateVelocitiesEf");
bind btRigidBody::removeConstraintRef(btTypedConstraint*) = symbol("_ZN11btRigidBody19removeConstraintRefEP17btTypedConstraint");
bind btRigidBody::updateInertiaTensor() = symbol("_ZN11btRigidBody19updateInertiaTensorEv");
bind btRigidBody::setCenterOfMassTransform(btTransform const&) = symbol("_ZN11btRigidBody24setCenterOfMassTransformERK11btTransform");
bind btRigidBody::predictIntegratedTransform(float, btTransform&) = symbol("_ZN11btRigidBody26predictIntegratedTransformEfR11btTransform");

bind btDbvtBroadphase::printStats() = symbol("_ZN16btDbvtBroadphase10printStatsEv");
bind btDbvtBroadphase::createProxy(btVector3 const&, btVector3 const&, int, void*, short, short, btDispatcher*, void*) = symbol("_ZN16btDbvtBroadphase11createProxyERK9btVector3S2_iPvssP12btDispatcherS3_");
bind btDbvtBroadphase::destroyProxy(btBroadphaseProxy*, btDispatcher*) = symbol("_ZN16btDbvtBroadphase12destroyProxyEP17btBroadphaseProxyP12btDispatcher");
bind btDbvtBroadphase::setAabbForceUpdate(btBroadphaseProxy*, btVector3 const&, btVector3 const&, btDispatcher*) = symbol("_ZN16btDbvtBroadphase18setAabbForceUpdateEP17btBroadphaseProxyRK9btVector3S4_P12btDispatcher");
bind btDbvtBroadphase::performDeferredRemoval(btDispatcher*) = symbol("_ZN16btDbvtBroadphase22performDeferredRemovalEP12btDispatcher");
bind btDbvtBroadphase::getOverlappingPairCache() = symbol("_ZN16btDbvtBroadphase23getOverlappingPairCacheEv");
bind btDbvtBroadphase::calculateOverlappingPairs(btDispatcher*) = symbol("_ZN16btDbvtBroadphase25calculateOverlappingPairsEP12btDispatcher");
bind btDbvtBroadphase::collide(btDispatcher*) = symbol("_ZN16btDbvtBroadphase7collideEP12btDispatcher");
bind btDbvtBroadphase::rayTest(btVector3 const&, btVector3 const&, btBroadphaseRayCallback&, btVector3 const&, btVector3 const&) = symbol("_ZN16btDbvtBroadphase7rayTestERK9btVector3S2_R23btBroadphaseRayCallbackS2_S2_");
bind btDbvtBroadphase::setAabb(btBroadphaseProxy*, btVector3 const&, btVector3 const&, btDispatcher*) = symbol("_ZN16btDbvtBroadphase7setAabbEP17btBroadphaseProxyRK9btVector3S4_P12btDispatcher");
bind btDbvtBroadphase::aabbTest(btVector3 const&, btVector3 const&, btBroadphaseAabbCallback&) = symbol("_ZN16btDbvtBroadphase8aabbTestERK9btVector3S2_R24btBroadphaseAabbCallback");
bind btDbvtBroadphase::optimize() = symbol("_ZN16btDbvtBroadphase8optimizeEv");
bind btDbvtBroadphase::benchmark(btBroadphaseInterface*) = symbol("_ZN16btDbvtBroadphase9benchmarkEP21btBroadphaseInterface");
bind btDbvtBroadphase::resetPool(btDispatcher*) = symbol("_ZN16btDbvtBroadphase9resetPoolEP12btDispatcher");

bind btDefaultCollisionConfiguration::getSimplexSolver() = symbol("_ZN31btDefaultCollisionConfiguration16getSimplexSolverEv");
bind btDefaultCollisionConfiguration::getCollisionAlgorithmPool() = symbol("_ZN31btDefaultCollisionConfiguration25getCollisionAlgorithmPoolEv");
bind btDefaultCollisionConfiguration::getPersistentManifoldPool() = symbol("_ZN31btDefaultCollisionConfiguration25getPersistentManifoldPoolEv");
bind btDefaultCollisionConfiguration::getCollisionAlgorithmCreateFunc(int, int) = symbol("_ZN31btDefaultCollisionConfiguration31getCollisionAlgorithmCreateFuncEii");
bind btDefaultCollisionConfiguration::setPlaneConvexMultipointIterations(int, int) = symbol("_ZN31btDefaultCollisionConfiguration34setPlaneConvexMultipointIterationsEii");
bind btDefaultCollisionConfiguration::setConvexConvexMultipointIterations(int, int) = symbol("_ZN31btDefaultCollisionConfiguration35setConvexConvexMultipointIterationsEii");

bind btCollisionDispatcher::clearManifold(btPersistentManifold*) = symbol("_ZN21btCollisionDispatcher13clearManifoldEP20btPersistentManifold");
bind btCollisionDispatcher::findAlgorithm(btCollisionObjectWrapper const*, btCollisionObjectWrapper const*, btPersistentManifold*) = symbol("_ZN21btCollisionDispatcher13findAlgorithmEPK24btCollisionObjectWrapperS2_P20btPersistentManifold");
bind btCollisionDispatcher::needsResponse(btCollisionObject const*, btCollisionObject const*) = symbol("_ZN21btCollisionDispatcher13needsResponseEPK17btCollisionObjectS2_");
bind btCollisionDispatcher::getNewManifold(btCollisionObject const*, btCollisionObject const*) = symbol("_ZN21btCollisionDispatcher14getNewManifoldEPK17btCollisionObjectS2_");
bind btCollisionDispatcher::needsCollision(btCollisionObject const*, btCollisionObject const*) = symbol("_ZN21btCollisionDispatcher14needsCollisionEPK17btCollisionObjectS2_");
bind btCollisionDispatcher::releaseManifold(btPersistentManifold*) = symbol("_ZN21btCollisionDispatcher15releaseManifoldEP20btPersistentManifold");
bind btCollisionDispatcher::defaultNearCallback(btBroadphasePair&, btCollisionDispatcher&, btDispatcherInfo const&) = symbol("_ZN21btCollisionDispatcher19defaultNearCallbackER16btBroadphasePairRS_RK16btDispatcherInfo");
bind btCollisionDispatcher::freeCollisionAlgorithm(void*) = symbol("_ZN21btCollisionDispatcher22freeCollisionAlgorithmEPv");
bind btCollisionDispatcher::getInternalManifoldPool() = symbol("_ZN21btCollisionDispatcher23getInternalManifoldPoolEv");
bind btCollisionDispatcher::dispatchAllCollisionPairs(btOverlappingPairCache*, btDispatcherInfo const&, btDispatcher*) = symbol("_ZN21btCollisionDispatcher25dispatchAllCollisionPairsEP22btOverlappingPairCacheRK16btDispatcherInfoP12btDispatcher");
bind btCollisionDispatcher::allocateCollisionAlgorithm(int) = symbol("_ZN21btCollisionDispatcher26allocateCollisionAlgorithmEi");
bind btCollisionDispatcher::getInternalManifoldPointer() = symbol("_ZN21btCollisionDispatcher26getInternalManifoldPointerEv");
bind btCollisionDispatcher::getManifoldByIndexInternal(int) = symbol("_ZN21btCollisionDispatcher26getManifoldByIndexInternalEi");
bind btCollisionDispatcher::registerCollisionCreateFunc(int, int, btCollisionAlgorithmCreateFunc*) = symbol("_ZN21btCollisionDispatcher27registerCollisionCreateFuncEiiP30btCollisionAlgorithmCreateFunc");

bind btSequentialImpulseConstraintSolver::reset() = symbol("_ZN35btSequentialImpulseConstraintSolver5resetEv");
bind btSequentialImpulseConstraintSolver::btRandInt2(int) = symbol("_ZN35btSequentialImpulseConstraintSolver10btRandInt2Ei");
bind btSequentialImpulseConstraintSolver::btRand2() = symbol("_ZN35btSequentialImpulseConstraintSolver7btRand2Ev");
bind btSequentialImpulseConstraintSolver::restitutionCurve(float, float) = symbol("_ZN35btSequentialImpulseConstraintSolver16restitutionCurveEff");
bind btSequentialImpulseConstraintSolver::initSolverBody(btSolverBody*, btCollisionObject*, float) = symbol("_ZN35btSequentialImpulseConstraintSolver14initSolverBodyEP12btSolverBodyP17btCollisionObjectf");
bind btSequentialImpulseConstraintSolver::convertContact(btPersistentManifold*, btContactSolverInfo const&) = symbol("_ZN35btSequentialImpulseConstraintSolver14convertContactEP20btPersistentManifoldRK19btContactSolverInfo");
bind btSequentialImpulseConstraintSolver::convertContacts(btPersistentManifold**, int, btContactSolverInfo const&) = symbol("_ZN35btSequentialImpulseConstraintSolver15convertContactsEPP20btPersistentManifoldiRK19btContactSolverInfo");
bind btSequentialImpulseConstraintSolver::solveGroup(btCollisionObject**, int, btPersistentManifold**, int, btTypedConstraint**, int, btContactSolverInfo const&, btIDebugDraw*, btDispatcher*) = symbol("_ZN35btSequentialImpulseConstraintSolver10solveGroupEPP17btCollisionObjectiPP20btPersistentManifoldiPP17btTypedConstraintiRK19btContactSolverInfoP12btIDebugDrawP12btDispatcher");
bind btSequentialImpulseConstraintSolver::getOrInitSolverBody(btCollisionObject&, float) = symbol("_ZN35btSequentialImpulseConstraintSolver19getOrInitSolverBodyER17btCollisionObjectf");
bind btSequentialImpulseConstraintSolver::solveSingleIteration(int, btCollisionObject**, int, btPersistentManifold**, int, btTypedConstraint**, int, btContactSolverInfo const&, btIDebugDraw*) = symbol("_ZN35btSequentialImpulseConstraintSolver20solveSingleIterationEiPP17btCollisionObjectiPP20btPersistentManifoldiPP17btTypedConstraintiRK19btContactSolverInfoP12btIDebugDraw");
bind btSequentialImpulseConstraintSolver::addFrictionConstraint(btVector3 const&, int, int, int, btManifoldPoint&, btVector3 const&, btVector3 const&, btCollisionObject*, btCollisionObject*, float, float, float) = symbol("_ZN35btSequentialImpulseConstraintSolver21addFrictionConstraintERK9btVector3iiiR15btManifoldPointS2_S2_P17btCollisionObjectS6_fff");
bind btSequentialImpulseConstraintSolver::setupContactConstraint(btSolverConstraint&, int, int, btManifoldPoint&, btContactSolverInfo const&, float&, btVector3 const&, btVector3 const&) = symbol("_ZN35btSequentialImpulseConstraintSolver22setupContactConstraintER18btSolverConstraintiiR15btManifoldPointRK19btContactSolverInfoRfRK9btVector3SA_");
bind btSequentialImpulseConstraintSolver::setupFrictionConstraint(btSolverConstraint&, btVector3 const&, int, int, btManifoldPoint&, btVector3 const&, btVector3 const&, btCollisionObject*, btCollisionObject*, float, float, float) = symbol("_ZN35btSequentialImpulseConstraintSolver23setupFrictionConstraintER18btSolverConstraintRK9btVector3iiR15btManifoldPointS4_S4_P17btCollisionObjectS8_fff");
bind btSequentialImpulseConstraintSolver::applyAnisotropicFriction(btCollisionObject*, btVector3&, int) = symbol("_ZN35btSequentialImpulseConstraintSolver24applyAnisotropicFrictionEP17btCollisionObjectR9btVector3i");
bind btSequentialImpulseConstraintSolver::resolveSplitPenetrationSIMD(btSolverBody&, btSolverBody&, btSolverConstraint const&) = symbol("_ZN35btSequentialImpulseConstraintSolver27resolveSplitPenetrationSIMDER12btSolverBodyS1_RK18btSolverConstraint");
bind btSequentialImpulseConstraintSolver::addRollingFrictionConstraint(btVector3 const&, int, int, int, btManifoldPoint&, btVector3 const&, btVector3 const&, btCollisionObject*, btCollisionObject*, float, float, float) = symbol("_ZN35btSequentialImpulseConstraintSolver28addRollingFrictionConstraintERK9btVector3iiiR15btManifoldPointS2_S2_P17btCollisionObjectS6_fff");
bind btSequentialImpulseConstraintSolver::setFrictionConstraintImpulse(btSolverConstraint&, int, int, btManifoldPoint&, btContactSolverInfo const&) = symbol("_ZN35btSequentialImpulseConstraintSolver28setFrictionConstraintImpulseER18btSolverConstraintiiR15btManifoldPointRK19btContactSolverInfo");
bind btSequentialImpulseConstraintSolver::solveGroupCacheFriendlySetup(btCollisionObject**, int, btPersistentManifold**, int, btTypedConstraint**, int, btContactSolverInfo const&, btIDebugDraw*) = symbol("_ZN35btSequentialImpulseConstraintSolver28solveGroupCacheFriendlySetupEPP17btCollisionObjectiPP20btPersistentManifoldiPP17btTypedConstraintiRK19btContactSolverInfoP12btIDebugDraw");
bind btSequentialImpulseConstraintSolver::solveGroupCacheFriendlyFinish(btCollisionObject**, int, btContactSolverInfo const&) = symbol("_ZN35btSequentialImpulseConstraintSolver29solveGroupCacheFriendlyFinishEPP17btCollisionObjectiRK19btContactSolverInfo");
bind btSequentialImpulseConstraintSolver::setupRollingFrictionConstraint(btSolverConstraint&, btVector3 const&, int, int, btManifoldPoint&, btVector3 const&, btVector3 const&, btCollisionObject*, btCollisionObject*, float, float, float) = symbol("_ZN35btSequentialImpulseConstraintSolver30setupRollingFrictionConstraintER18btSolverConstraintRK9btVector3iiR15btManifoldPointS4_S4_P17btCollisionObjectS8_fff");
bind btSequentialImpulseConstraintSolver::resolveSingleConstraintRowGeneric(btSolverBody&, btSolverBody&, btSolverConstraint const&) = symbol("_ZN35btSequentialImpulseConstraintSolver33resolveSingleConstraintRowGenericER12btSolverBodyS1_RK18btSolverConstraint");
bind btSequentialImpulseConstraintSolver::solveGroupCacheFriendlyIterations(btCollisionObject**, int, btPersistentManifold**, int, btTypedConstraint**, int, btContactSolverInfo const&, btIDebugDraw*) = symbol("_ZN35btSequentialImpulseConstraintSolver33solveGroupCacheFriendlyIterationsEPP17btCollisionObjectiPP20btPersistentManifoldiPP17btTypedConstraintiRK19btContactSolverInfoP12btIDebugDraw");
bind btSequentialImpulseConstraintSolver::resolveSingleConstraintRowLowerLimit(btSolverBody&, btSolverBody&, btSolverConstraint const&) = symbol("_ZN35btSequentialImpulseConstraintSolver36resolveSingleConstraintRowLowerLimitER12btSolverBodyS1_RK18btSolverConstraint");
bind btSequentialImpulseConstraintSolver::resolveSingleConstraintRowGenericSIMD(btSolverBody&, btSolverBody&, btSolverConstraint const&) = symbol("_ZN35btSequentialImpulseConstraintSolver37resolveSingleConstraintRowGenericSIMDER12btSolverBodyS1_RK18btSolverConstraint");
bind btSequentialImpulseConstraintSolver::resolveSingleConstraintRowLowerLimitSIMD(btSolverBody&, btSolverBody&, btSolverConstraint const&) = symbol("_ZN35btSequentialImpulseConstraintSolver40resolveSingleConstraintRowLowerLimitSIMDER12btSolverBodyS1_RK18btSolverConstraint");
bind btSequentialImpulseConstraintSolver::resolveSplitPenetrationImpulseCacheFriendly(btSolverBody&, btSolverBody&, btSolverConstraint const&) = symbol("_ZN35btSequentialImpulseConstraintSolver43resolveSplitPenetrationImpulseCacheFriendlyER12btSolverBodyS1_RK18btSolverConstraint");
bind btSequentialImpulseConstraintSolver::solveGroupCacheFriendlySplitImpulseIterations(btCollisionObject**, int, btPersistentManifold**, int, btTypedConstraint**, int, btContactSolverInfo const&, btIDebugDraw*) = symbol("_ZN35btSequentialImpulseConstraintSolver45solveGroupCacheFriendlySplitImpulseIterationsEPP17btCollisionObjectiPP20btPersistentManifoldiPP17btTypedConstraintiRK19btContactSolverInfoP12btIDebugDraw");

bind btDiscreteDynamicsWorld::vtable = symbol("_ZTV23btDiscreteDynamicsWorld");

layout btMotionState { size = 8; align = 8; }
bind MyMotionState::getWorldTransform(btTransform&) const = symbol("_ZNK13MyMotionState17getWorldTransformER11btTransform");
bind MyMotionState::setWorldTransform(btTransform const&) = symbol("_ZN13MyMotionState17setWorldTransformERK11btTransform");

// Motion batch bindings used by tests/android/bullet/bullet_dst_batch.h.
bind gMotionStates = symbol("_ZN22cPhysicsWakerComponent17sMaxPhysicsRadiusE").offset(-0x40);
bind gMyMotionStateVtableAddress = symbol("_ZTV13MyMotionState").offset(0x10);
bind gFlushMotionStatesFunction = sig("fd 7b bd a9 f5 0b 00 f9 fd 03 00 91 f4 4f 02 a9 a8 43 00 d0 ea f3 01 b2 08 61 28 91 6a 55 95 f2");
bind gAppendMotionStateFunction = sig("fd 7b bb a9 f9 0b 00 f9 fd 03 00 91 f8 5f 02 a9 f6 57 03 a9 f4 4f 04 a9 14 a0 40 a9 e9 f3 01 b2");
bind gMyMotionStateSetTransformFunction = sig("ff 43 01 d1 fd 7b 02 a9 fd 83 00 91 f6 57 03 a9 f4 4f 04 a9 56 d0 3b d5 f3 03 00 aa ?? ?? ?? ?? a8 83 1f f8 00 04 40 f9");
