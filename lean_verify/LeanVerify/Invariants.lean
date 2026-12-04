import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_derivatives_engineSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_derivatives_engineMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
