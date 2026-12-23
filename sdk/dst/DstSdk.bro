// Base DST engine contract (declarations). Native symbols are resolved by the
// host Native Provider from the main game image; see DstSdk.<platform>.bro.

const char* GetBuildType();
int GetStaticTick();
global int staticTick;
