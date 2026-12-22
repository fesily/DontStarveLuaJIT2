// Android 64-bit (arm64, Itanium C++ ABI) Bullet locators.
// The names below are ELF dynamic-symbol names recorded in
// 3rd/dst/game_decompiler/types_android_2.3.1.hpp. The platform loader supplies
// Callbacks::lookup_symbol from the loaded libDontStarve.so symbol table.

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

layout btMotionState { size = 8; align = 8; }
bind MyMotionState::getWorldTransform(btTransform&) const = symbol("_ZNK13MyMotionState17getWorldTransformER11btTransform");
bind MyMotionState::setWorldTransform(btTransform const&) = symbol("_ZN13MyMotionState17setWorldTransformERK11btTransform");
