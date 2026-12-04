-- Grounded in qmoosa-pqc-mlkem-dashboard (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol, scripts/rea_inspector.py)
namespace LeanVerify
def qmoosa_pqc_mlkem_dashboardUnitCostWei : Nat := 100000
def qmoosa_pqc_mlkem_dashboardMaxCap : Nat := 10000
def qmoosa_pqc_mlkem_dashboardDecimals : Nat := 18
inductive QmoosaPqcMlkemDashboardErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
