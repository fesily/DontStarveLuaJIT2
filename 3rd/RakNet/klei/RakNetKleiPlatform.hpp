// Klei platform-backend seam of DST's vendored RakNet.
//
// Evidence: every `namespace RakNet` symbol of DST Android libDontStarve.so 2.3.1
// (Ghidra program /android_libDontStarve_2.3.1.so); full list and per-symbol verdict in
// evidence/android_2.3.1_raknet_symbols.tsv, narrative in ../KLEI_DELTA.md.
//
// HEADER ONLY, ON PURPOSE. Two reasons, both hard limits rather than choices:
//   1. Epic Online Services / Steamworks / Xbox SDKs are out of scope by request -
//      their types stay opaque here, so nothing in this file can be called.
//   2. Itanium mangling does NOT encode return types. Every signature below is proven
//      except its return type, which KLEI_DELTA.md marks `(inv)` when inferred from the
//      name/role and `?` when genuinely unknown. Emitting invented return types into a
//      compilable header would make the tree look more real than the evidence allows.
//
// This file therefore declares types only. It is self-contained (includes nothing) and
// may be included next to the pristine upstream headers: every forward declaration below
// repeats an upstream keyword exactly (struct/class), so redeclaration stays legal.

#pragma once

// ---------------------------------------------------------------------------
// Opaque external SDK / engine types (definitions live outside RakNet)
// ---------------------------------------------------------------------------

// Epic Online Services handle passed across the RakNet seam. Mangles as the global
// `24EOS_ProductUserIdDetails`, i.e. no enclosing namespace. The Android build links the
// real SDK (25+ EOS_* imports: EOS_Initialize, EOS_Platform_Create/Tick/Release,
// EOS_P2P_*, EOS_Connect_Login); an incomplete type here is enough to name the seam.
struct EOS_ProductUserIdDetails;

// Steamworks. Present as a parameter type but NEVER instantiated on Android: there is no
// `Steam[A-Za-z]+0[0-9][0-9]` interface-version string and 0 of 593 imports contain
// "team". Kept because the setter/getter pair exists in the binary.
class ISteamNetworkingSockets;

// DST engine objects that RakPeer was taught to hold. Global scope in the mangled names.
class cGameBase;
class cNetworkManager;

// ---------------------------------------------------------------------------
// Forward declarations mirroring upstream RakNet 4.081 keywords
// ---------------------------------------------------------------------------

namespace RakNet {

class RakPeer;                 // Source/RakPeer.h        - class
class RakNetSocket2;           // Source/RakNetSocket2.h  - class
// RNS2Type (Source/RakNetSocket2.h) is an unscoped enum upstream and cannot be
// forward-declared in ISO C++; include that header instead when you need it.

struct SystemAddress;          // Source/RakNetTypes.h    - struct
struct AddressOrGUID;          // Source/RakNetTypes.h    - struct
struct PublicKey;              // Source/RakNetTypes.h    - struct
struct RNS2_SendParameters;    // Source/RakNetSocket2.h  - struct

// --- Klei-only: socket identity -------------------------------------------------
//
// `RakPeerSocket` has NO counterpart upstream (grep: absent from Source/ and
// DependentExtensions/). Both it and `RakNetSocket2` appear in the same binary, and
// `RakPeerSocket::Send(RNS2_SendParameters*, const char*, unsigned int)` is byte-for-byte
// the upstream `RakNetSocket2` virtual - so RakPeerSocket mirrors that interface, but
// whether it derives from, replaces or aliases RakNetSocket2 is NOT settled by symbols.
// Left incomplete rather than guessed; resolve by reading the ctor's vtable store.
class RakPeerSocket;

// Also Klei-only: the argument type of RakNet::CreateEOSSocket(..., RakNet::SocketType).
// Upstream has no such name (only the accessor RakNetSocket2::GetSocketType). Underlying
// type unknown, so it cannot be forward-declared here.
//   enum SocketType;   // needs a fixed underlying type - probe before declaring

} // namespace RakNet