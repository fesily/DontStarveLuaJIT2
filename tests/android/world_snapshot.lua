-- Called only in the new hosted VM, before it consumes WorldSim's result.
local mode = assert(rawget(_G, "DST_SNAPSHOT_MODE"))
local name = "dst_bullet_world"
local serialize = SerializeWorldSession
local sandbox = RunInSandbox
local bytes, session
if mode == "replay" then
    TheSim:GetPersistentString(name, function(ok, data)
        assert(ok and data and #data > 0, "missing fixture snapshot")
        local valid, world = sandbox(data)
        assert(valid and world.map and world.ents and world.meta, "bad fixture snapshot")
        bytes, session = data, assert(world.meta.session_identifier)
        print("DS_WORLD_READY", session, #bytes)
    end)
end

rawset(_G, "SerializeWorldSession", function(data, id, callback, ...)
    rawset(_G, "SerializeWorldSession", serialize)
    if mode == "capture" then
        TheSim:SetPersistentString(name, data, false, function()
            print("DS_WORLD_CAPTURED", id, #data)
        end)
    else
        assert(bytes and session, "snapshot not ready before world initialization")
        -- The host may deserialize the original string again after saving.
        local generated = data
        rawset(_G, "RunInSandbox", function(text, ...)
            if text == generated or text == bytes then
                rawset(_G, "RunInSandbox", sandbox)
                print("DS_WORLD_REPLAYED", session, #bytes)
                return sandbox(bytes, ...)
            end
            return sandbox(text, ...)
        end)
        data, id = bytes, session
    end
    return serialize(data, id, callback, ...)
end)
