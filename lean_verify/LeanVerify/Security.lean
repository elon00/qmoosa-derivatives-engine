import LeanVerify.Invariants
namespace LeanVerify
theorem qmoosa_derivatives_engine_reentrancy_blocked (st : ContractState) (amt val : Nat)
    (hLock : st.locked != 1) : qmoosa_derivatives_engineMint st amt val = none := by
  simp [qmoosa_derivatives_engineMint, hLock]

theorem qmoosa_derivatives_engine_underpaid_rejected (st : ContractState) (amt val : Nat)
    (hUnder : val < amt * qmoosa_derivatives_engineUnitCostWei) : qmoosa_derivatives_engineMint st amt val = none := by
  unfold qmoosa_derivatives_engineMint
  simp [Nat.not_le_of_lt hUnder]

theorem qmoosa_derivatives_engine_zero_owner_rejected (st : ContractState) :
    qmoosa_derivatives_engineAcceptOwner st 0 = none := by
  simp [qmoosa_derivatives_engineAcceptOwner]
end LeanVerify
