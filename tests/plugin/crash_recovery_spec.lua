local function stock_boot(marker, write_error)
    local result = { marker = marker }
    local function popup(title, _, buttons)
        return { title = title, buttons = buttons }
    end

    local g = setmetatable({
        io = {
            open = function(path, mode)
                assert(path == "unsafedata/luajit_crash.json")
                if mode == "r" then
                    if result.marker == nil then return nil end
                    return {
                        read = function() return result.marker end,
                        close = function() return true end,
                    }
                end
                assert(mode == "w")
                if write_error then return nil, "access denied" end
                result.marker = ""
                return { close = function() return true end }
            end,
        },
        require = function(name)
            assert(name == "screens/popupdialog")
            return popup
        end,
        TheFrontEnd = {
            PushScreen = function(_, screen) result.screen = screen end,
            PopScreen = function() result.screen = nil end,
        },
        TheSim = {
            Quit = function()
                assert(result.marker == "", "the marker must be cleared before quitting")
                result.quit = true
            end,
        },
        STRINGS = { UI = {
            MAINSCREEN = { RESTART = "Retry", CANCEL = "Cancel", OK = "OK", MODFAILTITLE = "Install" },
            MODSSCREEN = { RESTART_TITLE = "Restart" },
        } },
    }, { __index = _G })

    local post_init
    local owner = setmetatable({
        GLOBAL = g,
        AddGamePostInit = function(fn) post_init = fn end,
    }, { __index = g })
    setfenv(assert(loadfile("Mod/modmain.lua")), owner)()
    post_init()
    return result
end

for _, marker in ipairs({ "{1}", "{2}", "{crash}" }) do
    local result = stock_boot(marker)
    assert(result.screen.title == "Restart")
    assert(result.marker == marker and not result.quit)
    result.screen.buttons[2].cb()
    assert(result.screen == nil and result.marker == marker and not result.quit)

    result = stock_boot(result.marker)
    result.screen.buttons[1].cb()
    assert(result.marker == "" and result.quit)
end

local blocked = stock_boot("{1}", true)
blocked.screen.buttons[1].cb()
assert(blocked.screen.buttons[1].text == "OK")
assert(blocked.marker == "{1}" and not blocked.quit)

assert(stock_boot(nil).screen.title == "Install")
assert(stock_boot("").screen.title == "Install")
