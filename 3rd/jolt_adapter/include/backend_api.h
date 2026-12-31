#ifndef DST_JOLT_BACKEND_API_H
#define DST_JOLT_BACKEND_API_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum { DJ_ABI_VERSION = 2 }; /* v2: DJBody/DJCommand kinematic+sensor fields, query flags/sweeps */
enum { DJ_PLANE, DJ_SPHERE, DJ_CAPSULE, DJ_BOX, DJ_CYLINDER, DJ_BOAT_RIM, DJ_TERRAIN };
enum { DJ_RAY_FILTER_BACKFACES = 1u << 0, DJ_RAY_KEEP_UNFLIPPED_NORMAL = 1u << 1 };
enum { DJ_CREATE, DJ_DESTROY, DJ_TELEPORT, DJ_VELOCITY, DJ_DAMPING, DJ_FILTER,
       DJ_BIND_FIXED, DJ_UNBIND_FIXED, DJ_FORCE };
enum { DJ_OK, DJ_INVALID, DJ_BUSY, DJ_FAILED };

typedef struct DJHandle { uint32_t slot, generation; } DJHandle;
typedef struct DJVec3 { float x, y, z; } DJVec3;
typedef struct DJMesh {
    uint32_t command_index, triangle_count;
    const DJVec3 *vertices; /* 3 local vertices per face, borrowed for this call */
} DJMesh;
typedef struct DJQuat { float x, y, z, w; } DJQuat;
typedef struct DJMotion {
    DJHandle handle;
    DJVec3 position;
    DJQuat rotation;
    DJVec3 linear, angular;
    uint32_t active;
} DJMotion;

typedef struct DJBody {
    DJMotion motion; /* body origin, not shape center */
    uint32_t shape, group, mask, lock_rotation;
    DJVec3 offset, half_extent;
    float radius, half_height; /* capsule cylinder half height */
    float mass; /* zero means static */
    float friction, restitution, linear_damping, angular_damping;
    uint32_t kinematic; /* nonzero: Jolt kinematic rather than static/dynamic */
    uint32_t sensor;    /* nonzero: CF_NO_CONTACT_RESPONSE sensor */
} DJBody;

typedef struct DJCommand {
    uint32_t op, velocity_axes; /* xyz bits 1,2,4; angular always supplied */
    DJBody body; /* FIXED: group/mask = partner. FORCE: motion.linear = world force for one substep. */
} DJCommand;

typedef struct DJContact {
    DJHandle a, b;
    DJVec3 point, normal; /* B to A */
} DJContact;
typedef struct DJOutput {
    const DJMotion *motions;
    const DJContact *contacts;
    uint32_t motion_count, contact_count;
} DJOutput;
typedef struct DJRayHit {
    DJHandle handle;
    DJVec3 point, normal; /* world-space hit point and surface normal */
    float fraction;       /* 0..1 along the segment */
} DJRayHit;
typedef struct DJConfig {
    uint32_t capacity, threads;
    DJVec3 gravity;
} DJConfig;

typedef struct DJProfile {
    double update, gather, extract, merge, sort, pack;
    uint32_t points[4], contacts, steps;
} DJProfile;

typedef struct DJTiming {
    double input_us, update_us, output_us;
} DJTiming;

/* Single caller per world. Commands borrowed until return. On success the
 * backend owns both output arrays until release. On DJ_FAILED destroy world. */
typedef struct DJApi {
    uint32_t version, size;
    void *(*create)(const DJConfig *);
    void (*destroy)(void *);
    int (*step)(void *, const DJCommand *, uint32_t count, float fixed_dt,
                uint32_t substeps, DJOutput *);
    void (*release)(void *);
    /* Optional v1 suffix, check size. Valid only while output is sealed. */
    DJTiming (*timing)(void *); /* Zero timings without DJ_EXPERIMENTS. */
    /* Optional scheduler extension, check size before use. */
    void *(*create_adaptive)(const DJConfig *);
    uint32_t (*update_budget)(void *);
    uint32_t supports_boats; /* DJ_BOAT_RIM and both fixed-pair commands */
    /* One entry per DJ_TERRAIN create in command order. */
    int (*step_mesh)(void *, const DJCommand *, uint32_t, float, uint32_t, DJOutput *,
                     const DJMesh *, uint32_t);
    /* Optional v1 suffix. Borrow capacity generations through return (0 = no interest).
     * physical_points counts contacts before event filtering. */
    int (*step_sparse)(void *, const DJCommand *, uint32_t, float, uint32_t, DJOutput *,
                       const DJMesh *, uint32_t, const uint32_t *generations, uint32_t capacity,
                       uint32_t *physical_points);
    /* Diagnostic window only. begin returns the selected A-F mode. */
    /* Both experiment callbacks are NULL in runtime builds. */
    int (*profile)(void *, DJProfile *end);
    /* Optional diagnostic suffix: fixed budget from the host environment. */
    uint32_t (*block_budget)(void);
    uint32_t supports_force;
    /* Optional query suffix (added by the Linux Native SDK port). Both return
     * the number of results written and never exceed max_hits/max_handles.
     * group/mask == 0 means no filter; otherwise Bullet's two-way group/mask
     * test is applied to the live body slots. */
    int (*ray_test)(void *, DJVec3 from, DJVec3 to, uint32_t group, uint32_t mask,
                    DJRayHit *hits, uint32_t max_hits, uint32_t *hit_count);
    int (*aabb_test)(void *, DJVec3 min, DJVec3 max, uint32_t group, uint32_t mask,
                     DJHandle *handles, uint32_t max_handles, uint32_t *handle_count);
    /* Streaming query suffix. The game callback is evaluated during traversal:
     * ray_filter returns nonzero to allow a body; ray_visitor returns nonzero
     * to continue after a hit. aabb_visitor / broadphase_visitor return
     * nonzero to continue after a candidate. All callbacks are borrowed for
     * the call. Return DJ_OK when the traversal completed, or a negative/error
     * status to fall back to native Bullet. */
    int (*ray_test_stream)(void *, DJVec3 from, DJVec3 to, float max_fraction,
                           uint32_t ray_flags, uint32_t group, uint32_t mask,
                           int (*filter)(void *, DJHandle), void *filter_user,
                           int (*on_hit)(void *, const DJRayHit *), void *hit_user);
    int (*aabb_test_stream)(void *, DJVec3 min, DJVec3 max, uint32_t group, uint32_t mask,
                            int (*visitor)(void *, DJHandle), void *user);
    int (*broadphase_ray_test_stream)(void *, DJVec3 from, DJVec3 to,
                                      DJVec3 sweep_min, DJVec3 sweep_max,
                                      int (*visitor)(void *, DJHandle), void *user);
} DJApi;

const DJApi *dj_get_api(uint32_t version);

#ifdef __cplusplus
}
#endif
#endif
