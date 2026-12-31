# debug.dummy — log-only DynamicPluginLoader smoke plugin.
ds_add_dynamic_plugin(plugin_dummy
    plugin_dummy.cpp)
ds_sdk_link_contracts(plugin_dummy DstSDK InjectorHost)
