// Linux x86_64 location rules for the base DST engine contract.
//
// GetBuildType is a literal getter whose body is shared by every literal getter
// in the binary; VerifyReleaseString inspects the target .rodata string and
// LinuxFdeEntry walks the FDE back to the function entry (endbr64 included).
bind GetBuildType() = sig("48 8D 05 ?? ?? ?? ?? C3")
    .where(VerifyReleaseString)
    .map(LinuxFdeEntry);

// The pattern is inside the function body; the entry comes from its FDE range.
bind GetStaticTick() = sig("B8 78 56 34 12 C3").map(LinuxFdeEntry);

bind staticTick = symbol("fixture_static_tick");
