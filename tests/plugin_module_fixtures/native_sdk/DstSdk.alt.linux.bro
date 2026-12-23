// Alternate SDK-side rules: same declarations/imports (unchanged digest), but
// GetStaticTick now resolves to fixture_alt_tick via a different signature.
bind GetBuildType() = sig("48 8D 05 ?? ?? ?? ?? C3")
    .where(VerifyReleaseString)
    .map(LinuxFdeEntry);
bind GetStaticTick() = sig("B8 89 67 45 23 C3").map(LinuxFdeEntry);
bind staticTick = symbol("fixture_static_tick");
