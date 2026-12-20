do
    local cls = require("components/complexprojectile")
    local launch = assert(cls.Launch)
    local observed = false
    function cls:Launch(...)
        if self.inst.prefab == "winona_catapult_projectile" then
            self.inst.entity:SetCanSleep(false)
            if not observed then
                observed = true
                print("JAWAKE_ROCK", self.inst.GUID)
            end
        end
        return launch(self, ...)
    end
end
