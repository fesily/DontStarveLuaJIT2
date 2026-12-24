// Alternate SDK-side rules: same declarations/imports (unchanged digest), but
// AppVersion::GetBranch now resolves to fixture_alt_build_type.
bind AppVersion::GetBranch(void*) = sig("F3 0F 1E FA 90 90 48 8D 05 ?? ?? ?? ?? C3")
    .map(LinuxFdeEntry);
bind CoreVm::lua_module() = sig("81 FE F1 D8 FF FF 7D ?? 81 FE EF D8 FF FF 74 ?? 81 FE F0 D8 FF FF")
    .map(LinuxFdeEntry);
