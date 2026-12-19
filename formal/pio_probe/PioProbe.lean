/-
  Simbot Shan-IO-Probe (RP2040/RP2350 PIO) Gate Deadtime Formal Contract (Lean 4.22.0)

  直接对应：crates/simbot-core/src/pio_probe.rs（`decide_probe_facts`）
  证明门极死区/直通判卷器的核心充分必要条件：
  1. PASS_SAFE_DEADBAND 当且仅当：无直通重叠 ∧ 无不安全空闲 ∧ 至少存在一次有效死区边沿 ∧ 最小死区 >= 要求下限；
  2. 任一相存在直通重叠必然输出 VETO_SHOOT_THROUGH（绝不误放行）；
  3. MOE=0 或 BKIN 触发时仍导通必然被拒绝（绝不被大死区平均分抵消）；
  4. 空样本 / 无有效死区边沿绝不误放行；
  5. 110N8F6 经典 125 MHz / 750 ns (93 tick = 744 ns >= 500 ns) 通过，200 ns (25 tick) 与反接直通被否决。
-/

namespace Simbot.PioProbe

inductive Verdict where
  | passSafeDeadband
  | holdNoEdges
  | vetoShootThrough
  | vetoDeadbandTooShort
  | vetoIdleNotSafe
  deriving Repr, DecidableEq

structure ProbeFacts where
  overlapEvents : Nat
  idleUnsafeMask : Nat
  hasDeadbandEdge : Bool
  minDeadbandNs : Nat
  minRequiredDeadbandNs : Nat
  deriving Repr, DecidableEq

/-- 与 crates/simbot-core/src/pio_probe.rs 的 `decide_probe_facts` 分支顺序一致，由导出向量逐条对拍。 -/
def decide (f : ProbeFacts) : Verdict :=
  if f.overlapEvents > 0 then
    .vetoShootThrough
  else if f.idleUnsafeMask != 0 then
    .vetoIdleNotSafe
  else if !f.hasDeadbandEdge then
    .holdNoEdges
  else if f.minDeadbandNs < f.minRequiredDeadbandNs then
    .vetoDeadbandTooShort
  else
    .passSafeDeadband

def ticksToNs (ticks sampleRateMhz : Nat) : Nat :=
  if sampleRateMhz = 0 then 0 else (ticks * 1000) / sampleRateMhz

-- T1: PASS_SAFE_DEADBAND 充要条件定理
theorem pass_iff_all_guards (f : ProbeFacts) :
    decide f = .passSafeDeadband ↔
      f.overlapEvents = 0 ∧
      f.idleUnsafeMask = 0 ∧
      f.hasDeadbandEdge = true ∧
      f.minDeadbandNs ≥ f.minRequiredDeadbandNs := by
  unfold decide
  constructor
  · intro h
    by_cases hOv : f.overlapEvents > 0
    · simp [hOv] at h
    · by_cases hId : f.idleUnsafeMask != 0
      · simp [hOv, hId] at h
      · by_cases hEd : !f.hasDeadbandEdge
        · simp [hOv, hId, hEd] at h
        · by_cases hShort : f.minDeadbandNs < f.minRequiredDeadbandNs
          · simp [hOv, hId, hEd, hShort] at h
          · refine ⟨by omega, ?_, ?_, by omega⟩
            · revert hId; cases f.idleUnsafeMask <;> simp
            · revert hEd; cases f.hasDeadbandEdge <;> simp
  · rintro ⟨hOv, hId, hEd, hDb⟩
    have hNotLt : ¬ (f.minDeadbandNs < f.minRequiredDeadbandNs) := by omega
    simp [hOv, hId, hEd, hNotLt]

-- T2: 直通事件非零必触发 VETO_SHOOT_THROUGH（最高优先级，不可被其他条件覆盖）
theorem shoot_through_dominates (f : ProbeFacts) (h : f.overlapEvents > 0) :
    decide f = .vetoShootThrough := by
  simp [decide, h]

-- T3: 不安全空闲（MOE=0 或 BKIN 触发仍导通）在无直通时必被否决
theorem unsafe_idle_vetoed (f : ProbeFacts)
    (hOv : f.overlapEvents = 0) (hId : f.idleUnsafeMask ≠ 0) :
    decide f = .vetoIdleNotSafe := by
  unfold decide
  simp [hOv, hId]

-- T4: 无有效边沿样本绝不误判通过
theorem no_edges_never_passes (f : ProbeFacts)
    (hEd : f.hasDeadbandEdge = false) :
    decide f ≠ .passSafeDeadband := by
  intro h
  have := (pass_iff_all_guards f).mp h
  simp [hEd] at this

-- T5: 死区不足要求下限时必不通过（反证：即使无直通、空闲安全也否决）
theorem short_deadband_never_passes (f : ProbeFacts)
    (hShort : f.minDeadbandNs < f.minRequiredDeadbandNs) :
    decide f ≠ .passSafeDeadband := by
  intro h
  have := (pass_iff_all_guards f).mp h
  omega

-- T6: 125 MHz / 750 ns (93 tick -> 744 ns) 健康样本通过
theorem healthy_110n8f6_744ns_passes :
    decide { overlapEvents := 0, idleUnsafeMask := 0, hasDeadbandEdge := true,
             minDeadbandNs := ticksToNs 93 125, minRequiredDeadbandNs := 500 } =
      .passSafeDeadband := by
  decide

-- T7: 125 MHz / 200 ns (25 tick -> 200 ns) 过短死区必否决
theorem short_200ns_vetoed :
    decide { overlapEvents := 0, idleUnsafeMask := 0, hasDeadbandEdge := true,
             minDeadbandNs := ticksToNs 25 125, minRequiredDeadbandNs := 500 } =
      .vetoDeadbandTooShort := by
  decide

-- T8: 极性反接产生 2 次直通，即使死区宽达 30256 ns 也必否决
theorem polarity_flip_vetoed_despite_large_deadband :
    decide { overlapEvents := 2, idleUnsafeMask := 0, hasDeadbandEdge := true,
             minDeadbandNs := 30256, minRequiredDeadbandNs := 500 } =
      .vetoShootThrough := by
  decide

/-! 向量导出：`tools/export_pio_vectors.py` 读取下面 `#eval` 打印的表格，写入
`spec/vectors/pio_probe_decide_v1.csv`；Rust 测试 `crates/simbot-core/tests/pio_probe_vectors.rs`
逐行比对 `decide_probe_facts`。改动 `decide` 任一比较符都会让表格或 Rust 测试变化。 -/

def verdictCode : Verdict → String
  | .passSafeDeadband => "PASS_SAFE_DEADBAND"
  | .holdNoEdges => "HOLD_NO_EDGES"
  | .vetoShootThrough => "VETO_SHOOT_THROUGH"
  | .vetoDeadbandTooShort => "VETO_DEADBAND_TOO_SHORT"
  | .vetoIdleNotSafe => "VETO_IDLE_NOT_SAFE"

def vectorRows : List String := Id.run do
  let mut rows : List String := []
  for ov in [0, 1, 2] do
    for idm in [0, 1, 4] do
      for ed in [false, true] do
        for db in [0, 499, 500, 501, 744] do
          for rq in [0, 500] do
            let f : ProbeFacts := { overlapEvents := ov, idleUnsafeMask := idm, hasDeadbandEdge := ed,
                                    minDeadbandNs := db, minRequiredDeadbandNs := rq }
            let edge := if ed then 1 else 0
            rows := rows ++ [s!"{ov},{idm},{edge},{db},{rq},{verdictCode (Simbot.PioProbe.decide f)}"]
  return rows

#eval IO.println ("BEGIN_PIO_PROBE_VECTORS_V1\n" ++ String.intercalate "\n" vectorRows ++ "\nEND_PIO_PROBE_VECTORS_V1")

end Simbot.PioProbe
