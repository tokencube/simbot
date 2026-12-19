//! Apple 式零知识端到端加密信封门禁与双 Agent（`codex` ↔ `agy`）背靠背独立互审纯核。
//!
//! 严格与 [TrustVault.lean](../../../formal/trust_vault/TrustVault.lean) 逐行同构：
//! - `#![no_std]` 兼容、零堆分配、零 `unsafe`、零系统 I/O；
//! - 证明与校验仅覆盖协议状态机与信息流边界，底层密码学原语（AES-256 / HMAC-SHA256 /
//!   SHA-256）属于 TCB，在 `simbot` CLI 中单独诚实声明并由本地加密库执行。

/// 协议参与主体（与 `TrustVault.Role` 同构）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustRole {
    Owner,
    OtherUser,
    Admin,
    CloudStorage,
}

/// 上传至云端 / PG / S3 的加密信封抽象元数据（零明文、零密钥字段）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeMeta {
    pub is_sealed: bool,
    pub has_unique_iv: bool,
    pub has_auth_tag: bool,
    pub aad_bound: bool,
    pub plaintext_marker_absent: bool,
    pub admin_escrow_present: bool,
    pub owner_key_wrapped_only: bool,
}

/// 云端上传门禁裁决（与 `TrustVault.UploadVerdict` 同构）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadVerdict {
    AllowEncryptedStore,
    VetoUnsealedPayload,
    VetoMissingIv,
    VetoMissingAuthTag,
    VetoMissingAad,
    VetoPlaintextLeak,
    VetoAdminEscrowForbidden,
    VetoNonOwnerKeyWrap,
}

/// 纯函数校验云端上传零知识密封门禁（与 Lean `evaluateUploadGate` 逐行一致）。
pub const fn evaluate_upload_gate(e: EnvelopeMeta) -> UploadVerdict {
    if !e.is_sealed {
        UploadVerdict::VetoUnsealedPayload
    } else if !e.has_unique_iv {
        UploadVerdict::VetoMissingIv
    } else if !e.has_auth_tag {
        UploadVerdict::VetoMissingAuthTag
    } else if !e.aad_bound {
        UploadVerdict::VetoMissingAad
    } else if !e.plaintext_marker_absent {
        UploadVerdict::VetoPlaintextLeak
    } else if e.admin_escrow_present {
        UploadVerdict::VetoAdminEscrowForbidden
    } else if !e.owner_key_wrapped_only {
        UploadVerdict::VetoNonOwnerKeyWrap
    } else {
        UploadVerdict::AllowEncryptedStore
    }
}

/// 解密请求上下文（与 `TrustVault.DecryptRequest` 同构）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecryptRequest {
    pub role: TrustRole,
    pub principal_matches_owner: bool,
    pub has_owner_device_key: bool,
    pub has_valid_owner_grant: bool,
    pub mac_valid: bool,
    pub aad_matches: bool,
    pub admin_escrow_present: bool,
}

/// 解密门禁裁决（与 `TrustVault.DecryptVerdict` 同构）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecryptVerdict {
    AllowDecrypt,
    DenyAdminEscrowForbidden,
    DenyTamperedOrBadAad,
    DenyMissingKeyOrGrant,
    DenyUnauthorizedRole,
}

/// 纯函数校验无管理员后门与跨用户隔离解密门禁（与 Lean `evaluateDecryptGate` 逐行一致）。
pub const fn evaluate_decrypt_gate(r: DecryptRequest) -> DecryptVerdict {
    if r.admin_escrow_present {
        DecryptVerdict::DenyAdminEscrowForbidden
    } else if !r.mac_valid || !r.aad_matches {
        DecryptVerdict::DenyTamperedOrBadAad
    } else {
        match r.role {
            TrustRole::Admin | TrustRole::CloudStorage => DecryptVerdict::DenyUnauthorizedRole,
            TrustRole::Owner => {
                if r.principal_matches_owner && r.has_owner_device_key {
                    DecryptVerdict::AllowDecrypt
                } else {
                    DecryptVerdict::DenyMissingKeyOrGrant
                }
            }
            TrustRole::OtherUser => {
                if r.has_valid_owner_grant && r.has_owner_device_key {
                    DecryptVerdict::AllowDecrypt
                } else {
                    DecryptVerdict::DenyMissingKeyOrGrant
                }
            }
        }
    }
}

/// Agent 身份编号（与 `TrustVault.DualAgentReceipt` 约定一致）。
pub const AGENT_UNKNOWN: u8 = 0;
pub const AGENT_CODEX: u8 = 1;
pub const AGENT_AGY: u8 = 2;
pub const AGENT_CLAUDE: u8 = 3;
pub const AGENT_OTHER: u8 = 4;

/// 双 Agent 背靠背独立互审输入（与 `TrustVault.DualAgentReceipt` 同构）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DualAgentReceipt {
    pub agent_a: u8,
    pub agent_b: u8,
    pub session_id_eq: bool,
    pub artifact_sha_matches: bool,
    pub blind_commit_a: bool,
    pub blind_commit_b: bool,
    pub oracle_pass_a: bool,
    pub oracle_pass_b: bool,
}

/// 双 Agent 背靠背信任门禁裁决（与 `TrustVault.DualTrustVerdict` 同构）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DualTrustVerdict {
    DualTrusted,
    VetoSameAgent,
    VetoSameSession,
    VetoArtifactMismatch,
    VetoNonBlindReview,
    VetoMissingDeterministicOracle,
}

/// 纯函数校验双 Agent 背靠背互审（与 Lean `evaluateDualTrustGate` 逐行一致）。
pub const fn evaluate_dual_trust_gate(d: DualAgentReceipt) -> DualTrustVerdict {
    if d.agent_a == 0 || d.agent_b == 0 || d.agent_a == d.agent_b {
        DualTrustVerdict::VetoSameAgent
    } else if d.session_id_eq {
        DualTrustVerdict::VetoSameSession
    } else if !d.artifact_sha_matches {
        DualTrustVerdict::VetoArtifactMismatch
    } else if !d.blind_commit_a || !d.blind_commit_b {
        DualTrustVerdict::VetoNonBlindReview
    } else if !d.oracle_pass_a || !d.oracle_pass_b {
        DualTrustVerdict::VetoMissingDeterministicOracle
    } else {
        DualTrustVerdict::DualTrusted
    }
}

/// 将 Agent 名称映射为稳定枚举编号（零堆分配，`#![no_std]` 兼容）。
/// 未知名称一律返回 `AGENT_UNKNOWN`（触发自审/未知源否决），防止 `"agy"` 与 `"agy-remote"` 冒充异构双审。
pub fn parse_agent_kind(name: &str) -> u8 {
    let t = name.trim();
    if t.is_empty() {
        AGENT_UNKNOWN
    } else if t.eq_ignore_ascii_case("codex")
        || (t.len() > 6 && t[..6].eq_ignore_ascii_case("codex-"))
    {
        AGENT_CODEX
    } else if t.eq_ignore_ascii_case("agy")
        || t.eq_ignore_ascii_case("antigravity")
        || (t.len() > 4 && t[..4].eq_ignore_ascii_case("agy-"))
        || (t.len() > 12 && t[..12].eq_ignore_ascii_case("antigravity-"))
    {
        AGENT_AGY
    } else if t.eq_ignore_ascii_case("claude")
        || t.eq_ignore_ascii_case("claude-code")
        || (t.len() > 7 && t[..7].eq_ignore_ascii_case("claude-"))
    {
        AGENT_CLAUDE
    } else {
        AGENT_UNKNOWN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VALID_ENV: EnvelopeMeta = EnvelopeMeta {
        is_sealed: true,
        has_unique_iv: true,
        has_auth_tag: true,
        aad_bound: true,
        plaintext_marker_absent: true,
        admin_escrow_present: false,
        owner_key_wrapped_only: true,
    };

    const VALID_DUAL: DualAgentReceipt = DualAgentReceipt {
        agent_a: AGENT_CODEX,
        agent_b: AGENT_AGY,
        session_id_eq: false,
        artifact_sha_matches: true,
        blind_commit_a: true,
        blind_commit_b: true,
        oracle_pass_a: true,
        oracle_pass_b: true,
    };

    #[test]
    fn upload_gate_mirrors_lean_theorems_and_counterexamples() {
        assert_eq!(evaluate_upload_gate(VALID_ENV), UploadVerdict::AllowEncryptedStore);
        assert_eq!(
            evaluate_upload_gate(EnvelopeMeta {
                is_sealed: false,
                ..VALID_ENV
            }),
            UploadVerdict::VetoUnsealedPayload
        );
        assert_eq!(
            evaluate_upload_gate(EnvelopeMeta {
                has_unique_iv: false,
                ..VALID_ENV
            }),
            UploadVerdict::VetoMissingIv
        );
        assert_eq!(
            evaluate_upload_gate(EnvelopeMeta {
                has_auth_tag: false,
                ..VALID_ENV
            }),
            UploadVerdict::VetoMissingAuthTag
        );
        assert_eq!(
            evaluate_upload_gate(EnvelopeMeta {
                aad_bound: false,
                ..VALID_ENV
            }),
            UploadVerdict::VetoMissingAad
        );
        assert_eq!(
            evaluate_upload_gate(EnvelopeMeta {
                plaintext_marker_absent: false,
                ..VALID_ENV
            }),
            UploadVerdict::VetoPlaintextLeak
        );
        assert_eq!(
            evaluate_upload_gate(EnvelopeMeta {
                admin_escrow_present: true,
                ..VALID_ENV
            }),
            UploadVerdict::VetoAdminEscrowForbidden
        );
        assert_eq!(
            evaluate_upload_gate(EnvelopeMeta {
                owner_key_wrapped_only: false,
                ..VALID_ENV
            }),
            UploadVerdict::VetoNonOwnerKeyWrap
        );
    }

    #[test]
    fn decrypt_gate_blocks_admin_storage_and_other_users() {
        let base = DecryptRequest {
            role: TrustRole::Owner,
            principal_matches_owner: true,
            has_owner_device_key: true,
            has_valid_owner_grant: false,
            mac_valid: true,
            aad_matches: true,
            admin_escrow_present: false,
        };
        assert_eq!(evaluate_decrypt_gate(base), DecryptVerdict::AllowDecrypt);
        assert_eq!(
            evaluate_decrypt_gate(DecryptRequest {
                role: TrustRole::Admin,
                ..base
            }),
            DecryptVerdict::DenyUnauthorizedRole
        );
        assert_eq!(
            evaluate_decrypt_gate(DecryptRequest {
                role: TrustRole::CloudStorage,
                ..base
            }),
            DecryptVerdict::DenyUnauthorizedRole
        );
        assert_eq!(
            evaluate_decrypt_gate(DecryptRequest {
                role: TrustRole::OtherUser,
                has_owner_device_key: false,
                has_valid_owner_grant: false,
                ..base
            }),
            DecryptVerdict::DenyMissingKeyOrGrant
        );
        assert_eq!(
            evaluate_decrypt_gate(DecryptRequest {
                aad_matches: false,
                ..base
            }),
            DecryptVerdict::DenyTamperedOrBadAad
        );
        assert_eq!(
            evaluate_decrypt_gate(DecryptRequest {
                admin_escrow_present: true,
                ..base
            }),
            DecryptVerdict::DenyAdminEscrowForbidden
        );
    }

    #[test]
    fn dual_trust_gate_enforces_blind_independent_oracle_reviews() {
        assert_eq!(evaluate_dual_trust_gate(VALID_DUAL), DualTrustVerdict::DualTrusted);
        assert_eq!(
            evaluate_dual_trust_gate(DualAgentReceipt {
                agent_b: AGENT_CODEX,
                ..VALID_DUAL
            }),
            DualTrustVerdict::VetoSameAgent
        );
        assert_eq!(
            evaluate_dual_trust_gate(DualAgentReceipt {
                session_id_eq: true,
                ..VALID_DUAL
            }),
            DualTrustVerdict::VetoSameSession
        );
        assert_eq!(
            evaluate_dual_trust_gate(DualAgentReceipt {
                artifact_sha_matches: false,
                ..VALID_DUAL
            }),
            DualTrustVerdict::VetoArtifactMismatch
        );
        assert_eq!(
            evaluate_dual_trust_gate(DualAgentReceipt {
                blind_commit_b: false,
                ..VALID_DUAL
            }),
            DualTrustVerdict::VetoNonBlindReview
        );
        assert_eq!(
            evaluate_dual_trust_gate(DualAgentReceipt {
                oracle_pass_a: false,
                ..VALID_DUAL
            }),
            DualTrustVerdict::VetoMissingDeterministicOracle
        );
    }
}
