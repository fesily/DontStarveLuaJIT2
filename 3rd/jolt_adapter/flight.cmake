# Instrument private build copies only. Reject a changed upstream hook site.
get_target_property(jolt_sources Jolt SOURCES)
function(flight_hook name anchor hook)
    set(matches ${jolt_sources})
    list(FILTER matches INCLUDE REGEX "/${name}\\.cpp$")
    list(LENGTH matches n)
    if (NOT n EQUAL 1)
        message(FATAL_ERROR "Expected one ${name}.cpp")
    endif ()
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${matches}")
    file(READ "${matches}" source)
    # All anchors for a source are applied to the same upstream text, not to
    # another generated copy (which would also become a configure dependency).
    math(EXPR final_arg "${ARGC} - 1")
    foreach(index RANGE 1 ${final_arg} 2)
        math(EXPR replacement "${index} + 1")
        set(anchor "${ARGV${index}}")
        set(hook "${ARGV${replacement}}")
        string(FIND "${source}" "${anchor}" first)
        string(FIND "${source}" "${anchor}" last REVERSE)
        if (first LESS 0 OR NOT first EQUAL last)
            message(FATAL_ERROR "Ambiguous flight hook in ${name}")
        endif ()
        string(REPLACE "${anchor}" "${hook}" source "${source}")
    endforeach()
    string(REPLACE "#include <Jolt/Jolt.h>" "#include <Jolt/Jolt.h>\n#include \"${hook_header}\"" source "${source}")
    set(copy "${CMAKE_CURRENT_BINARY_DIR}/${name}.cpp")
    file(WRITE "${copy}" "${source}")
    list(REMOVE_ITEM jolt_sources "${matches}")
    list(APPEND jolt_sources "${copy}")
    set(jolt_sources "${jolt_sources}" PARENT_SCOPE)
endfunction()
if (DJ_FLIGHT)
    set(hook_header flight_probe.hpp)
else ()
    set(hook_header warm_clear.hpp)
endif ()
if (DJ_FLIGHT)
flight_hook(PhysicsSystem "mp->ClampLinearVelocity();\n\t\t\t\tmp->ClampAngularVelocity();" [=[
                auto raw = mp->GetLinearVelocity();
                if (!(raw.LengthSq() < 40000))
                    dj_probe({body.GetUserData(), 0, {raw.GetX(), raw.GetY(), raw.GetZ()}});
                mp->ClampLinearVelocity();
                mp->ClampAngularVelocity();]=])
set(store_anchor "wcp.mContactPoint->mFrictionLambda[1] = wcp.mFrictionConstraint2.GetTotalLambda();")
set(store_hook [=[
            wcp.mContactPoint->mFrictionLambda[1] = wcp.mFrictionConstraint2.GetTotalLambda();
            const auto &cp = *wcp.mContactPoint;
            auto n = constraint.GetWorldSpaceNormal();
            auto p = constraint.mBody1->GetCenterOfMassTransform() * Vec3::sLoadFloat3Unsafe(cp.mPosition1);
            auto q = constraint.mBody2->GetCenterOfMassTransform() * Vec3::sLoadFloat3Unsafe(cp.mPosition2);
            dj_probe({constraint.mBody1->GetUserData(), constraint.mBody2->GetUserData(),
                      {n.GetX(), n.GetY(), n.GetZ()}, {p.GetX(), p.GetY(), p.GetZ()},
                      (p - q).Dot(n), cp.mNonPenetrationLambda, cp.mFrictionLambda[0], cp.mFrictionLambda[1]});]=]
)
endif ()
set(warm_anchor [=[// Warm starting: Apply impulse from last frame
		if (wcp.mFrictionConstraint1.IsActive() || wcp.mFrictionConstraint2.IsActive())
		{
			wcp.mFrictionConstraint1.TemplatedWarmStart<Type1, Type2>(ioMotionProperties1, ioConstraint.mInvMass1, ioMotionProperties2, ioConstraint.mInvMass2, t1, inWarmStartImpulseRatio);
			wcp.mFrictionConstraint2.TemplatedWarmStart<Type1, Type2>(ioMotionProperties1, ioConstraint.mInvMass1, ioMotionProperties2, ioConstraint.mInvMass2, t2, inWarmStartImpulseRatio);
		}
		wcp.mNonPenetrationConstraint.TemplatedWarmStart<Type1, Type2>(ioMotionProperties1, ioConstraint.mInvMass1, ioMotionProperties2, ioConstraint.mInvMass2, ws_normal, inWarmStartImpulseRatio);]=]
)
set(warm_hook [=[// Warm starting: Apply impulse from last frame, optionally reduce its inherited ratio.
#ifdef DJ_FLIGHT
        const float ratio = dj_warm_start_ratio(ioConstraint.mBody1->GetUserData(),
            ioConstraint.mBody2->GetUserData(), wcp.mNonPenetrationConstraint.GetTotalLambda(),
            inWarmStartImpulseRatio, Type1 == EMotionType::Dynamic ? ioConstraint.mInvMass1 : 0.0f,
            Type2 == EMotionType::Dynamic ? ioConstraint.mInvMass2 : 0.0f);
#else
        const double risk = dj_contact_risk(wcp.mNonPenetrationConstraint.GetTotalLambda(),
            inWarmStartImpulseRatio, Type1 == EMotionType::Dynamic ? ioConstraint.mInvMass1 : 0.0f,
            Type2 == EMotionType::Dynamic ? ioConstraint.mInvMass2 : 0.0f);
        const float ratio = dj_clear100(risk, inWarmStartImpulseRatio);
#endif
		if (wcp.mFrictionConstraint1.IsActive() || wcp.mFrictionConstraint2.IsActive())
		{
			wcp.mFrictionConstraint1.TemplatedWarmStart<Type1, Type2>(ioMotionProperties1, ioConstraint.mInvMass1, ioMotionProperties2, ioConstraint.mInvMass2, t1, ratio);
			wcp.mFrictionConstraint2.TemplatedWarmStart<Type1, Type2>(ioMotionProperties1, ioConstraint.mInvMass1, ioMotionProperties2, ioConstraint.mInvMass2, t2, ratio);
		}
		wcp.mNonPenetrationConstraint.TemplatedWarmStart<Type1, Type2>(ioMotionProperties1, ioConstraint.mInvMass1, ioMotionProperties2, ioConstraint.mInvMass2, ws_normal, ratio);]=])
if (DS_JOLT_COMMIT STREQUAL "cf16769bb0ede9c45d57d06068ff0689e9702f5c")
    # 5.7 stores friction on the manifold, but still solves normals per point.
    set(warm_anchor "// Warm starting: Apply impulse from last frame")
    set(warm_hook [=[
        float point_ratios[MaxContactPoints];
        const float original_ratio = inWarmStartImpulseRatio;
        for (uint32 i = 0; i < constraint.mNumContactPoints; ++i)
        {
            const float history = constraint.mContactPoints[i].mNonPenetrationConstraint.GetTotalLambda();
            const float inv_a = Type1 == EMotionType::Dynamic ? constraint.mInvMass1 : 0.0f;
            const float inv_b = Type2 == EMotionType::Dynamic ? constraint.mInvMass2 : 0.0f;
#ifdef DJ_FLIGHT
            point_ratios[i] = dj_warm_start_ratio(constraint.mBody1->GetUserData(),
                constraint.mBody2->GetUserData(), history, original_ratio, inv_a, inv_b);
#else
            point_ratios[i] = dj_clear100(dj_contact_risk(history, original_ratio, inv_a, inv_b), original_ratio);
#endif
            inWarmStartImpulseRatio = std::min(inWarmStartImpulseRatio, point_ratios[i]);
        }]=])
    set(normal_anchor "constraint.mInvMass2, ws_normal, inWarmStartImpulseRatio)")
    set(normal_hook "constraint.mInvMass2, ws_normal, point_ratios[i])")
    if (DJ_FLIGHT)
        set(store_anchor "ccp.mNonPenetrationLambda = wcp.mNonPenetrationConstraint.GetTotalLambda();")
        string(REPLACE "wcp.mContactPoint->mFrictionLambda[1] = wcp.mFrictionConstraint2.GetTotalLambda();"
            "${store_anchor}" store_hook "${store_hook}")
        string(REPLACE "*wcp.mContactPoint" "ccp" store_hook "${store_hook}")
        string(REPLACE "cp.mFrictionLambda[0], cp.mFrictionLambda[1]"
            "i == 0 ? constraint.mFrictionConstraint1.GetTotalLambda() : 0.0f, i == 0 ? constraint.mFrictionConstraint2.GetTotalLambda() : 0.0f"
            store_hook "${store_hook}")
        flight_hook(ContactConstraintManager "${store_anchor}" "${store_hook}" "${warm_anchor}" "${warm_hook}" "${normal_anchor}" "${normal_hook}")
    else()
        flight_hook(ContactConstraintManager "${warm_anchor}" "${warm_hook}" "${normal_anchor}" "${normal_hook}")
    endif()
elseif (DJ_FLIGHT)
    flight_hook(ContactConstraintManager "${store_anchor}" "${store_hook}" "${warm_anchor}" "${warm_hook}")
else ()
    flight_hook(ContactConstraintManager "${warm_anchor}" "${warm_hook}")
endif ()
set_property(TARGET Jolt PROPERTY SOURCES "${jolt_sources}")
target_include_directories(Jolt PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
if (NOT DJ_FLIGHT)
    return()
endif ()
target_compile_definitions(Jolt PUBLIC DJ_FLIGHT)
find_package(ZLIB REQUIRED)
target_link_libraries(dj_backend PRIVATE ZLIB::ZLIB)
