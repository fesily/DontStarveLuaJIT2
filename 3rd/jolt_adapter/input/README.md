# Bullet 2.82 shadow input

Use one `dj::InputSync` per live world, on the caller thread. Configure the
backend with the same capacity and initial gravity. `prepare` replaces the
command vector. After successful submission and the Bullet step, call `commit`
before gameplay callbacks. Neither method writes to Bullet. Do not change
membership or configuration between them. `commit` accepts solver motion and
activation as the new baseline, not as input to the next shadow step.

On failure stop the shadow run. A rejected scan emits no commands and disables
lookup until a successful scan; a rejected `prepare` before submission can be
retried after correcting the input. Recreate both instances after backend
failure. `resolve` borrows a live body, never ownership. Registration identity
uses the address and broadphase UID (DBVT). Do not reset the broadphase pool
or use a broadphase that recycles UIDs between scans: identical address and UID
reuse is unobservable. Recreate before generation or UID wrap.

## ABI v1 limits

- Single precision, ordinary rigid bodies, static local +Y plane at constant
  zero, sphere or Y capsule. One unrotated compound child with Y translation
  is allowed. Dynamic offsets require all angular factors zero. Only unit
  shape scale (or the plane's default zero), unit linear factors and all-free
  or all-locked angular factors. Use stock shapes and rigid transforms.
- Reject unsupported collision flags, constraints, CCD thresholds, rolling
  or anisotropic friction, nonzero accumulated force/torque, custom dynamic
  gravity and world gravity changes. Impulses already reflected in velocities
  are sampled. Do not use actions, custom callbacks, custom inertia or extra
  damping: scanning cannot establish their semantics or detect all of them.
  Jolt derives inertia and uses its own sleep thresholds and solver.
- Change shape, mass, rotation lock or material by removing and registering
  again. Live updates cover full pose, changed linear velocity axes plus
  **all** angular velocity, both dynamic damping values and 16-bit filters.
  Sleep/wake alone cannot be submitted. Pose and velocity commands wake
  dynamic bodies. Repeated writes of identical values are not observable.
- `input_sync_test.cpp` is a standalone executable. Compile it together with
  `input_sync.cpp` as C++17 using `3rd/jolt_adapter/include` and
  `3rd/bullet282/src`, then link BulletDynamics, BulletCollision and LinearMath.
