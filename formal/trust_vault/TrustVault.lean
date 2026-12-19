import Std

namespace TrustVault

/-- 协议参与主体（对齐 Apple 式端到端零知识加密模型）。 -/
inductive Role where
  | owner
  | otherUser
  | admin
  | cloudStorage
  deriving DecidableEq, Repr

/-- 上传至云端/PG/S3 的加密信封抽象元数据（零明文、零密钥字段）。 -/
structure EnvelopeMeta where
  isSealed : Bool
  hasUniqueIv : Bool
  hasAuthTag : Bool
  aadBound : Bool
  plaintextMarkerAbsent : Bool
  adminEscrowPresent : Bool
  ownerKeyWrappedOnly : Bool
  deriving DecidableEq, Repr

/-- 云端上传门禁裁决（穷尽枚举，无隐式放行）。 -/
inductive UploadVerdict where
  | allowEncryptedStore
  | vetoUnsealedPayload
  | vetoMissingIv
  | vetoMissingAuthTag
  | vetoMissingAad
  | vetoPlaintextLeak
  | vetoAdminEscrowForbidden
  | vetoNonOwnerKeyWrap
  deriving DecidableEq, Repr

/-- 上传必须同时满足的全部零知识硬公理。 -/
def uploadAxiomsHold (e : EnvelopeMeta) : Prop :=
  e.isSealed = true ∧
  e.hasUniqueIv = true ∧
  e.hasAuthTag = true ∧
  e.aadBound = true ∧
  e.plaintextMarkerAbsent = true ∧
  e.adminEscrowPresent = false ∧
  e.ownerKeyWrappedOnly = true

/-- 与 Rust `evaluate_upload_gate` 逐行同构的纯决策函数。 -/
def evaluateUploadGate (e : EnvelopeMeta) : UploadVerdict :=
  if !e.isSealed then .vetoUnsealedPayload
  else if !e.hasUniqueIv then .vetoMissingIv
  else if !e.hasAuthTag then .vetoMissingAuthTag
  else if !e.aadBound then .vetoMissingAad
  else if !e.plaintextMarkerAbsent then .vetoPlaintextLeak
  else if e.adminEscrowPresent then .vetoAdminEscrowForbidden
  else if !e.ownerKeyWrappedOnly then .vetoNonOwnerKeyWrap
  else .allowEncryptedStore

/-- 解密请求上下文（显式区分主体角色与是否持有主人设备解包密钥）。 -/
structure DecryptRequest where
  role : Role
  principalMatchesOwner : Bool
  hasOwnerDeviceKey : Bool
  hasValidOwnerGrant : Bool
  macValid : Bool
  aadMatches : Bool
  adminEscrowPresent : Bool
  deriving DecidableEq, Repr

/-- 解密门禁裁决。 -/
inductive DecryptVerdict where
  | allowDecrypt
  | denyAdminEscrowForbidden
  | denyTamperedOrBadAad
  | denyMissingKeyOrGrant
  | denyUnauthorizedRole
  deriving DecidableEq, Repr

/-- 合法解密的充要条件：信封无管理员托管、校验与 AAD 完整、且仅限持钥主人或持有效主人授权者。 -/
def decryptAxiomsHold (r : DecryptRequest) : Prop :=
  r.adminEscrowPresent = false ∧
  r.macValid = true ∧
  r.aadMatches = true ∧
  ((r.role = .owner ∧ r.principalMatchesOwner = true ∧ r.hasOwnerDeviceKey = true) ∨
   (r.role = .otherUser ∧ r.hasValidOwnerGrant = true ∧ r.hasOwnerDeviceKey = true))

/-- 与 Rust `evaluate_decrypt_gate` 逐行同构的纯决策函数。 -/
def evaluateDecryptGate (r : DecryptRequest) : DecryptVerdict :=
  if r.adminEscrowPresent then .denyAdminEscrowForbidden
  else if !r.macValid || !r.aadMatches then .denyTamperedOrBadAad
  else match r.role with
    | .admin => .denyUnauthorizedRole
    | .cloudStorage => .denyUnauthorizedRole
    | .owner =>
      if r.principalMatchesOwner && r.hasOwnerDeviceKey then .allowDecrypt
      else .denyMissingKeyOrGrant
    | .otherUser =>
      if r.hasValidOwnerGrant && r.hasOwnerDeviceKey then .allowDecrypt
      else .denyMissingKeyOrGrant

/-- 双 Agent 背靠背独立互审输入（如 `codex` ↔ `agy`）。 -/
structure DualAgentReceipt where
  /-- 0=unknown, 1=codex, 2=agy, 3=claude, 4=other -/
  agentA : Nat
  agentB : Nat
  sessionIdEq : Bool
  artifactShaMatches : Bool
  blindCommitA : Bool
  blindCommitB : Bool
  oraclePassA : Bool
  oraclePassB : Bool
  deriving DecidableEq, Repr

/-- 双 Agent 背靠背信任门禁裁决。 -/
inductive DualTrustVerdict where
  | dualTrusted
  | vetoSameAgent
  | vetoSameSession
  | vetoArtifactMismatch
  | vetoNonBlindReview
  | vetoMissingDeterministicOracle
  deriving DecidableEq, Repr

def dualTrustAxiomsHold (d : DualAgentReceipt) : Prop :=
  d.agentA ≠ 0 ∧
  d.agentB ≠ 0 ∧
  d.agentA ≠ d.agentB ∧
  d.sessionIdEq = false ∧
  d.artifactShaMatches = true ∧
  d.blindCommitA = true ∧
  d.blindCommitB = true ∧
  d.oraclePassA = true ∧
  d.oraclePassB = true

/-- 与 Rust `evaluate_dual_trust_gate` 逐行同构的纯决策函数。 -/
def evaluateDualTrustGate (d : DualAgentReceipt) : DualTrustVerdict :=
  if d.agentA == 0 || d.agentB == 0 || d.agentA == d.agentB then .vetoSameAgent
  else if d.sessionIdEq then .vetoSameSession
  else if !d.artifactShaMatches then .vetoArtifactMismatch
  else if !d.blindCommitA || !d.blindCommitB then .vetoNonBlindReview
  else if !d.oraclePassA || !d.oraclePassB then .vetoMissingDeterministicOracle
  else .dualTrusted

-- ========== 核心定理：上传零知识密封 ==========

theorem upload_allow_implies_axioms (e : EnvelopeMeta)
    (h : evaluateUploadGate e = .allowEncryptedStore) :
    uploadAxiomsHold e := by
  unfold evaluateUploadGate at h
  unfold uploadAxiomsHold
  repeat (split at h <;> try cases h)
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> simp_all

theorem upload_axioms_imply_allow (e : EnvelopeMeta)
    (h : uploadAxiomsHold e) :
    evaluateUploadGate e = .allowEncryptedStore := by
  rcases h with ⟨hs, hiv, ht, ha, hp, hesc, hown⟩
  unfold evaluateUploadGate
  simp [hs, hiv, ht, ha, hp, hesc, hown]

theorem unsealed_upload_always_vetoed (e : EnvelopeMeta) (hu : e.isSealed = false) :
    evaluateUploadGate e ≠ .allowEncryptedStore := by
  intro hall
  have := (upload_allow_implies_axioms e hall).1
  simp [hu] at this

theorem admin_escrow_always_vetoed (e : EnvelopeMeta) (hesc : e.adminEscrowPresent = true) :
    evaluateUploadGate e ≠ .allowEncryptedStore := by
  intro hall
  have := (upload_allow_implies_axioms e hall).2.2.2.2.2.1
  simp [hesc] at this

theorem plaintext_leak_always_vetoed (e : EnvelopeMeta) (hp : e.plaintextMarkerAbsent = false) :
    evaluateUploadGate e ≠ .allowEncryptedStore := by
  intro hall
  have := (upload_allow_implies_axioms e hall).2.2.2.2.1
  simp [hp] at this

-- ========== 核心定理：无管理员后门与跨用户隔离 ==========

theorem decrypt_allow_implies_axioms (r : DecryptRequest)
    (h : evaluateDecryptGate r = .allowDecrypt) :
    decryptAxiomsHold r := by
  unfold evaluateDecryptGate at h
  unfold decryptAxiomsHold
  repeat (split at h <;> try cases h)
  · simp_all
  · simp_all

theorem admin_never_decrypts (r : DecryptRequest) (ha : r.role = .admin) :
    evaluateDecryptGate r ≠ .allowDecrypt := by
  intro hall
  have hax := decrypt_allow_implies_axioms r hall
  rcases hax.2.2.2 with ⟨ho, _, _⟩ | ⟨hu, _, _⟩
  · simp [ha] at ho
  · simp [ha] at hu

theorem cloud_storage_never_decrypts (r : DecryptRequest) (hc : r.role = .cloudStorage) :
    evaluateDecryptGate r ≠ .allowDecrypt := by
  intro hall
  have hax := decrypt_allow_implies_axioms r hall
  rcases hax.2.2.2 with ⟨ho, _, _⟩ | ⟨hu, _, _⟩
  · simp [hc] at ho
  · simp [hc] at hu

theorem other_user_without_grant_cannot_decrypt (r : DecryptRequest)
    (hu : r.role = .otherUser) (hg : r.hasValidOwnerGrant = false) :
    evaluateDecryptGate r ≠ .allowDecrypt := by
  intro hall
  have hax := decrypt_allow_implies_axioms r hall
  rcases hax.2.2.2 with ⟨ho, _, _⟩ | ⟨_, hgr, _⟩
  · simp [hu] at ho
  · simp [hg] at hgr

theorem missing_owner_key_never_decrypts (r : DecryptRequest) (hk : r.hasOwnerDeviceKey = false) :
    evaluateDecryptGate r ≠ .allowDecrypt := by
  intro hall
  have hax := decrypt_allow_implies_axioms r hall
  rcases hax.2.2.2 with ⟨_, _, hkey⟩ | ⟨_, _, hkey⟩ <;> simp [hk] at hkey

theorem owner_with_valid_key_decrypts (r : DecryptRequest)
    (hrole : r.role = .owner) (hmatch : r.principalMatchesOwner = true)
    (hkey : r.hasOwnerDeviceKey = true) (hmac : r.macValid = true)
    (haad : r.aadMatches = true) (hesc : r.adminEscrowPresent = false) :
    evaluateDecryptGate r = .allowDecrypt := by
  unfold evaluateDecryptGate
  simp [hrole, hmatch, hkey, hmac, haad, hesc]

-- ========== 核心定理：Codex ↔ AGY 背靠背独立互审 ==========

theorem dual_trust_implies_axioms (d : DualAgentReceipt)
    (h : evaluateDualTrustGate d = .dualTrusted) :
    dualTrustAxiomsHold d := by
  unfold evaluateDualTrustGate at h
  unfold dualTrustAxiomsHold
  repeat (split at h <;> try cases h)
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩ <;> simp_all <;> omega

theorem self_review_always_vetoed (d : DualAgentReceipt) (hsame : d.agentA = d.agentB) :
    evaluateDualTrustGate d ≠ .dualTrusted := by
  intro hall
  have hneq := (dual_trust_implies_axioms d hall).2.2.1
  exact hneq hsame

theorem non_blind_review_always_vetoed (d : DualAgentReceipt)
    (hnb : d.blindCommitA = false ∨ d.blindCommitB = false) :
    evaluateDualTrustGate d ≠ .dualTrusted := by
  intro hall
  have hax := dual_trust_implies_axioms d hall
  unfold dualTrustAxiomsHold at hax
  rcases hnb with ha | hb
  · simp [ha] at hax
  · simp [hb] at hax

theorem missing_oracle_always_vetoed (d : DualAgentReceipt)
    (hno : d.oraclePassA = false ∨ d.oraclePassB = false) :
    evaluateDualTrustGate d ≠ .dualTrusted := by
  intro hall
  have hax := dual_trust_implies_axioms d hall
  unfold dualTrustAxiomsHold at hax
  rcases hno with ha | hb
  · simp [ha] at hax
  · simp [hb] at hax

-- ========== 反例与基线自证 ==========

def validEnvelope : EnvelopeMeta := {
  isSealed := true
  hasUniqueIv := true
  hasAuthTag := true
  aadBound := true
  plaintextMarkerAbsent := true
  adminEscrowPresent := false
  ownerKeyWrappedOnly := true
}

theorem ce_valid_envelope_allowed :
    evaluateUploadGate validEnvelope = .allowEncryptedStore := by decide

theorem ce_admin_escrow_rejected :
    evaluateUploadGate { validEnvelope with adminEscrowPresent := true }
      = .vetoAdminEscrowForbidden := by decide

theorem ce_plaintext_upload_rejected :
    evaluateUploadGate { validEnvelope with isSealed := false }
      = .vetoUnsealedPayload := by decide

theorem ce_admin_decrypt_rejected :
    evaluateDecryptGate {
      role := .admin
      principalMatchesOwner := false
      hasOwnerDeviceKey := false
      hasValidOwnerGrant := false
      macValid := true
      aadMatches := true
      adminEscrowPresent := false
    } = .denyUnauthorizedRole := by decide

theorem ce_other_user_decrypt_rejected :
    evaluateDecryptGate {
      role := .otherUser
      principalMatchesOwner := false
      hasOwnerDeviceKey := false
      hasValidOwnerGrant := false
      macValid := true
      aadMatches := true
      adminEscrowPresent := false
    } = .denyMissingKeyOrGrant := by decide

theorem ce_valid_dual_trust_allowed :
    evaluateDualTrustGate {
      agentA := 1 -- codex
      agentB := 2 -- agy
      sessionIdEq := false
      artifactShaMatches := true
      blindCommitA := true
      blindCommitB := true
      oraclePassA := true
      oraclePassB := true
    } = .dualTrusted := by decide

theorem ce_same_agent_rejected :
    evaluateDualTrustGate {
      agentA := 1
      agentB := 1
      sessionIdEq := false
      artifactShaMatches := true
      blindCommitA := true
      blindCommitB := true
      oraclePassA := true
      oraclePassB := true
    } = .vetoSameAgent := by decide

theorem ce_non_blind_review_rejected :
    evaluateDualTrustGate {
      agentA := 1
      agentB := 2
      sessionIdEq := false
      artifactShaMatches := true
      blindCommitA := true
      blindCommitB := false
      oraclePassA := true
      oraclePassB := true
    } = .vetoNonBlindReview := by decide

#print axioms upload_allow_implies_axioms
#print axioms upload_axioms_imply_allow
#print axioms unsealed_upload_always_vetoed
#print axioms admin_escrow_always_vetoed
#print axioms admin_never_decrypts
#print axioms cloud_storage_never_decrypts
#print axioms other_user_without_grant_cannot_decrypt
#print axioms missing_owner_key_never_decrypts
#print axioms owner_with_valid_key_decrypts
#print axioms dual_trust_implies_axioms
#print axioms self_review_always_vetoed
#print axioms non_blind_review_always_vetoed
#print axioms missing_oracle_always_vetoed

end TrustVault
