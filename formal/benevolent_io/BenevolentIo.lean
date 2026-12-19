import Std

namespace BenevolentIo

/-- `Simbot-Link v0.1` 单端口上电协商实时输入（纯整数，零浮点，逐字段对齐 `crates/simbot-core/src/benevolent_io.rs`）。 -/
structure PortNegotiationInput where
  descCrcOk : Bool
  hostMinMv : Int
  hostMaxMv : Int
  portVReqMv : Int
  /-- `0` 表示缺测 / Unknown，禁止猜测上电。 -/
  senseMv : Int
  senseMaxMv : Int
  hostMaxMa : Int
  cableMaxMa : Int
  sinkMaxMa : Int
  currentLimitMa : Int
  roleConflict : Bool
  chargerFloatSuspect : Bool
  isPowerStage : Bool
  polarityContractMatched : Bool
  bkinHwHealthy : Bool
  deriving DecidableEq, Repr

/-- 单端口上电放行门禁裁决（穷尽枚举，拒绝任何隐式放行）。 -/
inductive PortPowerVerdict where
  | allowPowerEnable
  | vetoInvalidDescriptor
  | vetoFloatVoltage
  | vetoRoleConflict
  | holdUnknownCold
  | vetoVoltageDomain
  | vetoSenseOvervoltage
  | vetoCurrentLimit
  | vetoPolarityMismatch
  | vetoBkinUnhealthy
  deriving DecidableEq, Repr

/-- A1–A4 四公理联合判据：7 条独立硬约束同时成立，含边界等号，禁止平均分抵消。 -/
def allAxiomsHold (x : PortNegotiationInput) : Prop :=
  x.descCrcOk = true ∧
  x.chargerFloatSuspect = false ∧
  x.roleConflict = false ∧
  0 < x.senseMv ∧
  x.hostMinMv ≤ x.senseMv ∧
  x.hostMinMv ≤ x.portVReqMv ∧ x.portVReqMv ≤ x.hostMaxMv ∧
  x.senseMv ≤ x.senseMaxMv ∧
  x.currentLimitMa ≤ min x.hostMaxMa (min x.cableMaxMa x.sinkMaxMa) ∧
  (x.isPowerStage = true → x.polarityContractMatched = true ∧ x.bkinHwHealthy = true)

/-- 与 Rust `evaluate_port_power_gate` 逐行同构的纯决策函数。 -/
def evaluatePortPowerGate (x : PortNegotiationInput) : PortPowerVerdict :=
  if !x.descCrcOk then
    .vetoInvalidDescriptor
  else if x.chargerFloatSuspect then
    .vetoFloatVoltage
  else if x.roleConflict then
    .vetoRoleConflict
  else if x.senseMv == 0 then
    .holdUnknownCold
  else if x.senseMv < 0 then
    .holdUnknownCold
  else if x.senseMv < x.hostMinMv then
    .vetoVoltageDomain
  else if x.portVReqMv < x.hostMinMv || x.portVReqMv > x.hostMaxMv then
    .vetoVoltageDomain
  else if x.senseMv > x.senseMaxMv then
    .vetoSenseOvervoltage
  else if x.currentLimitMa > min x.hostMaxMa (min x.cableMaxMa x.sinkMaxMa) then
    .vetoCurrentLimit
  else if x.isPowerStage && !x.polarityContractMatched then
    .vetoPolarityMismatch
  else if x.isPowerStage && !x.bkinHwHealthy then
    .vetoBkinUnhealthy
  else
    .allowPowerEnable

/-- 可靠性定理（Soundness）：只要放行，全部 7 条独立硬件安全公理必同时成立。 -/
theorem allow_implies_all_axioms (x : PortNegotiationInput)
    (h : evaluatePortPowerGate x = .allowPowerEnable) :
    allAxiomsHold x := by
  unfold evaluatePortPowerGate at h
  unfold allAxiomsHold
  by_cases h1 : (!x.descCrcOk) = true
  · simp [h1] at h
  simp only [h1] at h
  by_cases h2 : x.chargerFloatSuspect = true
  · simp [h2] at h
  simp only [h2] at h
  by_cases h3 : x.roleConflict = true
  · simp [h3] at h
  simp only [h3] at h
  by_cases h4 : (x.senseMv == 0) = true
  · simp [h4] at h
  simp only [h4] at h
  by_cases h5 : x.senseMv < 0
  · simp [h5] at h
  simp only [h5, ↓reduceIte] at h
  by_cases h6 : x.senseMv < x.hostMinMv
  · simp [h6] at h
  simp only [h6, ↓reduceIte] at h
  by_cases h7 : (decide (x.portVReqMv < x.hostMinMv) || decide (x.portVReqMv > x.hostMaxMv)) = true
  · simp [h7] at h
  simp only [h7] at h
  by_cases h8 : x.senseMv > x.senseMaxMv
  · simp [h8] at h
  simp only [h8, ↓reduceIte] at h
  by_cases h9 : x.currentLimitMa > min x.hostMaxMa (min x.cableMaxMa x.sinkMaxMa)
  · simp [h9] at h
  simp only [h9, ↓reduceIte] at h
  by_cases h10 : (x.isPowerStage && !x.polarityContractMatched) = true
  · simp [h10] at h
  simp only [h10] at h
  by_cases h11 : (x.isPowerStage && !x.bkinHwHealthy) = true
  · simp [h11] at h
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · cases hc : x.descCrcOk <;> simp_all
  · cases hf : x.chargerFloatSuspect <;> simp_all
  · cases hr : x.roleConflict <;> simp_all
  · have hne : x.senseMv ≠ 0 := by intro heq; simp [heq] at h4
    omega
  · omega
  · simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at h7; omega
  · simp only [Bool.or_eq_true, decide_eq_true_eq, not_or] at h7; omega
  · omega
  · omega
  · intro hpwr
    constructor
    · cases hp : x.polarityContractMatched <;> simp_all
    · cases hb : x.bkinHwHealthy <;> simp_all

/-- 完备性定理（Completeness）：全部 7 条独立公理满足时必放行，无误拒。 -/
theorem all_axioms_imply_allow (x : PortNegotiationInput)
    (h : allAxiomsHold x) :
    evaluatePortPowerGate x = .allowPowerEnable := by
  unfold allAxiomsHold at h
  rcases h with ⟨hcrc, hfloat, hrole, hspos, hsmin, hvlo, hvhi, hsmax, hcur, hpwr⟩
  unfold evaluatePortPowerGate
  rw [hcrc, hfloat, hrole]
  simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
  have hne0 : (x.senseMv == 0) = false := by
    simp only [beq_eq_false_iff_ne]
    omega
  have hnl : ¬(x.senseMv < 0) := by omega
  have hnsmin : ¬(x.senseMv < x.hostMinMv) := by omega
  have hvok : (decide (x.portVReqMv < x.hostMinMv) || decide (x.portVReqMv > x.hostMaxMv)) = false := by
    simp only [Bool.or_eq_false_iff, decide_eq_false_iff_not]
    constructor <;> omega
  have hsok : ¬(x.senseMv > x.senseMaxMv) := by omega
  have hcok : ¬(x.currentLimitMa > min x.hostMaxMa (min x.cableMaxMa x.sinkMaxMa)) := by omega
  rw [hne0]
  simp only [Bool.false_eq_true, ↓reduceIte, hnl, hnsmin, hvok, hsok, hcok]
  cases hp : x.isPowerStage
  · simp
  · rcases hpwr hp with ⟨hpol, hbkin⟩
    simp [hpol, hbkin]

/-- 不可补偿否决：浮压疑点（如 SGM40567 空载 4015 mV）必被拒，任何余量均不能抵消。 -/
theorem float_voltage_always_vetoed (x : PortNegotiationInput)
    (hfloat : x.chargerFloatSuspect = true) :
    evaluatePortPowerGate x ≠ .allowPowerEnable := by
  intro hall
  have := (allow_implies_all_axioms x hall).2.1
  simp [hfloat] at this

/-- 不可补偿否决：缺测 (`senseMv ≤ 0`) 必保持冷态，严禁猜测上电。 -/
theorem missing_sense_never_allowed (x : PortNegotiationInput)
    (hm : x.senseMv ≤ 0) :
    evaluatePortPowerGate x ≠ .allowPowerEnable := by
  intro hall
  have hpos := (allow_implies_all_axioms x hall).2.2.2.1
  omega

/-- 不可补偿否决：功率级极性契约未匹配必被拒（封堵 110N8F6 下管低有效 `OISxN=0` 直通）。 -/
theorem polarity_mismatch_never_allowed (x : PortNegotiationInput)
    (hpwr : x.isPowerStage = true) (hpol : x.polarityContractMatched = false) :
    evaluatePortPowerGate x ≠ .allowPowerEnable := by
  intro hall
  have h := (allow_implies_all_axioms x hall).2.2.2.2.2.2.2.2.2 hpwr
  simp [hpol] at h

/-- 不可补偿否决：功率级硬件 `BKIN` 不健康必被拒（封堵固件 `BKE=0` 静默屏蔽）。 -/
theorem bkin_unhealthy_never_allowed (x : PortNegotiationInput)
    (hpwr : x.isPowerStage = true) (hbkin : x.bkinHwHealthy = false) :
    evaluatePortPowerGate x ≠ .allowPowerEnable := by
  intro hall
  have h := (allow_implies_all_axioms x hall).2.2.2.2.2.2.2.2.2 hpwr
  simp [hbkin] at h

/-- 教学基线：5 V / 2 A 受电端。 -/
def base5v : PortNegotiationInput := {
  descCrcOk := true
  hostMinMv := 3300
  hostMaxMv := 5000
  portVReqMv := 4999
  senseMv := 4999
  senseMaxMv := 5000
  hostMaxMa := 2000
  cableMaxMa := 3000
  sinkMaxMa := 2500
  currentLimitMa := 1999
  roleConflict := false
  chargerFloatSuspect := false
  isPowerStage := false
  polarityContractMatched := true
  bkinHwHealthy := true
}

theorem boundary_below_allowed :
    evaluatePortPowerGate base5v = .allowPowerEnable := by decide

theorem boundary_exact_allowed :
    evaluatePortPowerGate { base5v with portVReqMv := 5000, senseMv := 5000, currentLimitMa := 2000 }
      = .allowPowerEnable := by decide

theorem boundary_over_voltage_vetoed :
    evaluatePortPowerGate { base5v with portVReqMv := 5001 }
      = .vetoVoltageDomain := by decide

theorem boundary_over_current_vetoed :
    evaluatePortPowerGate { base5v with currentLimitMa := 2001 }
      = .vetoCurrentLimit := by decide

theorem counterexample_missing_cold :
    evaluatePortPowerGate { base5v with senseMv := 0 }
      = .holdUnknownCold := by decide

theorem counterexample_undervoltage_short_vetoed :
    evaluatePortPowerGate { base5v with senseMv := 15 }
      = .vetoVoltageDomain := by decide

theorem counterexample_ce1_role_conflict :
    evaluatePortPowerGate { base5v with roleConflict := true }
      = .vetoRoleConflict := by decide

theorem counterexample_ce2_bad_crc_and_overvoltage :
    evaluatePortPowerGate { base5v with descCrcOk := false } = .vetoInvalidDescriptor ∧
    evaluatePortPowerGate { base5v with senseMv := 5001 } = .vetoSenseOvervoltage := by decide

theorem counterexample_ce3_sgm40567_float :
    evaluatePortPowerGate { base5v with senseMv := 4015, chargerFloatSuspect := true }
      = .vetoFloatVoltage := by decide

theorem counterexample_ce4_110n8f6_polarity :
    evaluatePortPowerGate { base5v with isPowerStage := true, polarityContractMatched := false }
      = .vetoPolarityMismatch := by decide

theorem counterexample_ce5_bkin_silent :
    evaluatePortPowerGate { base5v with isPowerStage := true, polarityContractMatched := true, bkinHwHealthy := false }
      = .vetoBkinUnhealthy := by decide

#print axioms allow_implies_all_axioms
#print axioms all_axioms_imply_allow
#print axioms float_voltage_always_vetoed
#print axioms missing_sense_never_allowed
#print axioms polarity_mismatch_never_allowed
#print axioms bkin_unhealthy_never_allowed
#print axioms boundary_below_allowed
#print axioms boundary_exact_allowed
#print axioms boundary_over_voltage_vetoed
#print axioms boundary_over_current_vetoed
#print axioms counterexample_ce1_role_conflict
#print axioms counterexample_ce2_bad_crc_and_overvoltage
#print axioms counterexample_ce3_sgm40567_float
#print axioms counterexample_ce4_110n8f6_polarity
#print axioms counterexample_undervoltage_short_vetoed
#print axioms counterexample_ce5_bkin_silent

end BenevolentIo
