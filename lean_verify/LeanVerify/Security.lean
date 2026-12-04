import LeanVerify.Invariants
namespace LeanVerify
theorem qmoosa_pqc_mlkem_dashboard_reentrancy_blocked (st : ContractState) (amt val : Nat)
    (hLock : st.locked != 1) : qmoosa_pqc_mlkem_dashboardMint st amt val = none := by
  simp [qmoosa_pqc_mlkem_dashboardMint, hLock]

theorem qmoosa_pqc_mlkem_dashboard_underpaid_rejected (st : ContractState) (amt val : Nat)
    (hUnder : val < amt * qmoosa_pqc_mlkem_dashboardUnitCostWei) : qmoosa_pqc_mlkem_dashboardMint st amt val = none := by
  unfold qmoosa_pqc_mlkem_dashboardMint
  simp [Nat.not_le_of_lt hUnder]

theorem qmoosa_pqc_mlkem_dashboard_zero_owner_rejected (st : ContractState) :
    qmoosa_pqc_mlkem_dashboardAcceptOwner st 0 = none := by
  simp [qmoosa_pqc_mlkem_dashboardAcceptOwner]
end LeanVerify
