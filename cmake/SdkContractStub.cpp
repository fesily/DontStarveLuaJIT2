// Trap implementation shared by the minimal <Contract>.dll stubs. The Windows
// loader uses these DLLs only to satisfy PE import descriptors during
// LoadLibraryExW; NativeModuleHost::link immediately overwrites every SDK
// contract IAT slot with the resolved ModuleRuntime plan target.
extern "C" void ds_sdk_contract_stub(void) {}
