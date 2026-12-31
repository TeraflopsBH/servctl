use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationState {
    Pending,
    Planned,
    Previewed,
    Confirmed,
    Authorized,
    Locked,
    IntentPersisted,
    Applying,
    Verifying,
    Reconciling,
    Recovering,
    Succeeded,
    NoChange,
    Failed,
    PartiallyApplied,
    RolledBack,
    RollbackFailed,
    RecoveryRequired,
    Interrupted,
    Rejected,
    Cancelled,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationOutcome {
    Succeeded,
    NoChange,
    Failed,
    PartiallyApplied,
    RolledBack,
    RollbackFailed,
    RecoveryRequired,
    Interrupted,
    Rejected,
    Cancelled,
    Unknown,
}

impl OperationOutcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::NoChange => "no_change",
            Self::Failed => "failed",
            Self::PartiallyApplied => "partially_applied",
            Self::RolledBack => "rolled_back",
            Self::RollbackFailed => "rollback_failed",
            Self::RecoveryRequired => "recovery_required",
            Self::Interrupted => "interrupted",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
            Self::Unknown => "unknown",
        }
    }
}

impl OperationState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Planned => "planned",
            Self::Previewed => "previewed",
            Self::Confirmed => "confirmed",
            Self::Authorized => "authorized",
            Self::Locked => "locked",
            Self::IntentPersisted => "intent_persisted",
            Self::Applying => "applying",
            Self::Verifying => "verifying",
            Self::Reconciling => "reconciling",
            Self::Recovering => "recovering",
            Self::Succeeded => "succeeded",
            Self::NoChange => "no_change",
            Self::Failed => "failed",
            Self::PartiallyApplied => "partially_applied",
            Self::RolledBack => "rolled_back",
            Self::RollbackFailed => "rollback_failed",
            Self::RecoveryRequired => "recovery_required",
            Self::Interrupted => "interrupted",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
            Self::Unknown => "unknown",
        }
    }

    pub fn outcome(self) -> Option<OperationOutcome> {
        match self {
            Self::Succeeded => Some(OperationOutcome::Succeeded),
            Self::NoChange => Some(OperationOutcome::NoChange),
            Self::Failed => Some(OperationOutcome::Failed),
            Self::PartiallyApplied => Some(OperationOutcome::PartiallyApplied),
            Self::RolledBack => Some(OperationOutcome::RolledBack),
            Self::RollbackFailed => Some(OperationOutcome::RollbackFailed),
            Self::RecoveryRequired => Some(OperationOutcome::RecoveryRequired),
            Self::Interrupted => Some(OperationOutcome::Interrupted),
            Self::Rejected => Some(OperationOutcome::Rejected),
            Self::Cancelled => Some(OperationOutcome::Cancelled),
            Self::Unknown => Some(OperationOutcome::Unknown),
            _ => None,
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Succeeded
                | Self::NoChange
                | Self::Failed
                | Self::RolledBack
                | Self::RollbackFailed
                | Self::Rejected
                | Self::Cancelled
        )
    }

    pub fn is_unresolved(self) -> bool {
        matches!(
            self,
            Self::PartiallyApplied | Self::RecoveryRequired | Self::Interrupted | Self::Unknown
        )
    }
}

pub fn legal_transitions(from: OperationState) -> &'static [OperationState] {
    use OperationState as S;
    match from {
        S::Pending => &[
            S::Planned,
            S::Rejected,
            S::Cancelled,
            S::Failed,
            S::RecoveryRequired,
            S::Unknown,
        ],
        S::Planned => &[
            S::Previewed,
            S::IntentPersisted,
            S::Rejected,
            S::Cancelled,
            S::Failed,
            S::RecoveryRequired,
            S::Unknown,
        ],
        S::Previewed => &[
            S::Confirmed,
            S::Planned,
            S::Rejected,
            S::Cancelled,
            S::Failed,
            S::RecoveryRequired,
            S::Unknown,
        ],
        S::Confirmed => &[
            S::Authorized,
            S::Rejected,
            S::Cancelled,
            S::Failed,
            S::RecoveryRequired,
            S::Unknown,
        ],
        S::Authorized => &[
            S::Locked,
            S::Rejected,
            S::Cancelled,
            S::Failed,
            S::RecoveryRequired,
            S::Unknown,
        ],
        S::Locked => &[
            S::IntentPersisted,
            S::Rejected,
            S::Cancelled,
            S::Failed,
            S::RecoveryRequired,
            S::Unknown,
        ],
        S::IntentPersisted => &[
            S::Applying,
            S::Reconciling,
            S::Recovering,
            S::Interrupted,
            S::Unknown,
            S::RecoveryRequired,
        ],
        S::Applying => &[
            S::Verifying,
            S::Reconciling,
            S::Recovering,
            S::Interrupted,
            S::Unknown,
            S::PartiallyApplied,
        ],
        S::Verifying => &[
            S::Succeeded,
            S::NoChange,
            S::Failed,
            S::PartiallyApplied,
            S::Reconciling,
            S::Recovering,
            S::Interrupted,
            S::Unknown,
        ],
        S::Reconciling => &[
            S::Succeeded,
            S::NoChange,
            S::Failed,
            S::PartiallyApplied,
            S::RolledBack,
            S::RecoveryRequired,
            S::Interrupted,
            S::Unknown,
        ],
        S::Recovering => &[
            S::RolledBack,
            S::RollbackFailed,
            S::RecoveryRequired,
            S::Unknown,
        ],
        S::PartiallyApplied => &[
            S::Reconciling,
            S::Recovering,
            S::RecoveryRequired,
            S::Unknown,
        ],
        S::RecoveryRequired => &[S::Recovering, S::Unknown],
        S::Interrupted => &[S::Reconciling, S::RecoveryRequired, S::Unknown],
        S::Unknown => &[S::Reconciling, S::RecoveryRequired],
        S::Succeeded
        | S::NoChange
        | S::Failed
        | S::RolledBack
        | S::RollbackFailed
        | S::Rejected
        | S::Cancelled => &[],
    }
}

pub fn can_transition(from: OperationState, to: OperationState) -> bool {
    legal_transitions(from).contains(&to)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_cannot_skip_planning_and_confirmation() {
        assert!(!can_transition(
            OperationState::Pending,
            OperationState::Applying
        ));
        assert!(can_transition(
            OperationState::Pending,
            OperationState::Planned
        ));
    }

    #[test]
    fn planned_queue_can_upgrade_directly_to_intent_persisted() {
        assert!(can_transition(
            OperationState::Planned,
            OperationState::IntentPersisted
        ));
    }

    #[test]
    fn post_intent_states_cannot_be_rejected_or_cancelled() {
        for state in [
            OperationState::IntentPersisted,
            OperationState::Applying,
            OperationState::Verifying,
            OperationState::Reconciling,
            OperationState::Recovering,
            OperationState::PartiallyApplied,
            OperationState::RecoveryRequired,
            OperationState::Interrupted,
            OperationState::Unknown,
        ] {
            assert!(!can_transition(state, OperationState::Rejected));
            assert!(!can_transition(state, OperationState::Cancelled));
        }
    }

    #[test]
    fn terminal_states_have_no_outgoing_transitions() {
        for state in [
            OperationState::Succeeded,
            OperationState::NoChange,
            OperationState::Failed,
            OperationState::RolledBack,
            OperationState::RollbackFailed,
            OperationState::Rejected,
            OperationState::Cancelled,
        ] {
            assert!(state.is_terminal());
            assert!(legal_transitions(state).is_empty());
        }
    }

    #[test]
    fn recovery_and_unknown_outcomes_are_explicit() {
        assert!(can_transition(
            OperationState::Verifying,
            OperationState::Reconciling
        ));
        assert!(can_transition(
            OperationState::Reconciling,
            OperationState::RecoveryRequired
        ));
        assert!(can_transition(
            OperationState::RecoveryRequired,
            OperationState::Recovering
        ));
        assert!(can_transition(
            OperationState::Recovering,
            OperationState::RolledBack
        ));
        assert!(!can_transition(
            OperationState::Applying,
            OperationState::Succeeded
        ));
        assert_ne!(
            OperationState::Unknown.outcome(),
            Some(OperationOutcome::Failed)
        );
        assert!(OperationState::Unknown.is_unresolved());
    }

    #[test]
    fn pre_intent_failures_are_allowed_but_post_intent_rejection_is_not() {
        for state in [
            OperationState::Pending,
            OperationState::Planned,
            OperationState::Previewed,
            OperationState::Confirmed,
            OperationState::Authorized,
            OperationState::Locked,
        ] {
            assert!(can_transition(state, OperationState::Failed));
            assert!(can_transition(state, OperationState::RecoveryRequired));
            assert!(can_transition(state, OperationState::Unknown));
        }
        assert!(can_transition(
            OperationState::IntentPersisted,
            OperationState::RecoveryRequired
        ));
        assert!(!can_transition(
            OperationState::Verifying,
            OperationState::RecoveryRequired
        ));
        assert!(can_transition(
            OperationState::Verifying,
            OperationState::Reconciling
        ));
    }
}
