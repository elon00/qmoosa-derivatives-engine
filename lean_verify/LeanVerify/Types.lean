-- Grounded in qmoosa-derivatives-engine (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol, scripts/rea_inspector.py)
namespace LeanVerify
def qmoosa_derivatives_engineUnitCostWei : Nat := 100000
def qmoosa_derivatives_engineMaxCap : Nat := 10000
def qmoosa_derivatives_engineDecimals : Nat := 18
inductive QmoosaDerivativesEngineErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
