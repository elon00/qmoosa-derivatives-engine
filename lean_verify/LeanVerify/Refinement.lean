import LeanVerify.Correctness
namespace LeanVerify
def qmoosa_derivatives_engineInit : ContractState :=
  { owner := 1, pendingOwner := 2, locked := 1, totalSupply := 0, senderBalance := 0 }
example : (qmoosa_derivatives_engineMint qmoosa_derivatives_engineInit 2 (2 * qmoosa_derivatives_engineUnitCostWei)).isSome = true := by decide
example : qmoosa_derivatives_engineMint { qmoosa_derivatives_engineInit with locked := 2 } 1 qmoosa_derivatives_engineUnitCostWei = none := by decide
example : qmoosa_derivatives_engineAcceptOwner qmoosa_derivatives_engineInit 0 = none := by decide
end LeanVerify
