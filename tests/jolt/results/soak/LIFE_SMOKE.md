# 投石机弹丸生命周期短测

2026-12-19，macOS 托管 Android DST 2.3.1，同一 1504 原点场景，预热
180 ticks 后连续两窗各 180 ticks。按表序串行运行。均 `validated_measurement=true`、
`inputs_unchanged=true`、无异常，测后均退出超时由夹具终止，不是正常退出。
这是生命周期诊断，不是正式性能比较。

| builds/ 下目录 | 开始活动 | 发射 | Hit | 末尾活动 | 末尾年龄 >=150 | 其中休眠 | 最大年龄 ticks |
|---|---:|---:|---:|---:|---:|---:|---:|
| life-jolt-smoke-20261219-a | 76 | 145 | 0 | 221 | 149 | 149 | 505 |
| life-stock-smoke-20261219-a | 69 | 131 | 0 | 200 | 139 | 139 | 505 |
| awake-jolt-smoke-20261219-a | 0 | 139 | 105 | 34 | 0 | 0 | 17 |

数据取自各 `summary.json` 的 `windows[].life.winona_catapult_projectile`。
前两局 `soak_compare.py` 通过。三局均用 `--measurement-only --protect-player
--life-probe --ticks 360 --span 180 --timeout 120`，模块与 C100_GAME 相同。
第三局另加 `--awake-rocks`，在预热之前安装，发射时仅对该 prefab 调用
`entity:SetCanSleep(false)`。三局短测早于 `animations` 字段，直接读已保存的
summary；长测另计这些弹丸引用的无名动画子实体，已含于 `<none>`，不可重复相加。

`tests/performance/stress_scenes.py` 的 ring 只对初始实体禁用休眠。
用户提供的 `scripts.zip` 中 `components/complexprojectile.lua` 默认更新会写
`Physics:SetMotorVel`，脚本竖直速度为负且 `Transform` 高度 <=0.05 才调用
`Hit`，后者内部调用 `Cancel`，两者不能相加。`prefabs/winona_catapult_projectile.lua`
的命中处理还要等动画结束才删除主体，因此按活动标签计飞行库存而非 prefab 总数。

默认两局末尾长龄弹丸全部高于 0.5，脚本竖直速度均为负，且实体休眠。
两局末尾活动差 21 = 预热差 7 + 发射差 14。保持唤醒后 Jolt 已命中样本
平均 2446/105 = 23.30 ticks，另 34 枚仍在飞行。支持游戏实体休眠与滞留有关，
并非 Jolt 独有；未直接测量休眠时刚体是否被移出物理世界。短测不能量化
18000 ticks 的整帧差异，也不能假定唤醒后双方保持相同的战斗工作量。
