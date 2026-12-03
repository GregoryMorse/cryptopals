import GCM65ParametricControllerQueryTrace65
import GCM65CallbackWork65

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Charge all accepted-response rank callbacks on the same exact query
trace as the cache. Overcharging every accepted response is safe even if a
source branch returns before making its final callback. -/
namespace Cryptopals.GCM65ParametricCallbackTrace65

open Cryptopals.GCM64ParametricRecovery
open Cryptopals.GCM65ParametricControllerQueryTrace65
open Cryptopals.GCM65CallbackWork65

def queryAnswersWith (choose : WindowChoice) (observe : Nat -> Bool) :
    List (BitVec 2176 × Bool) :=
  (recoveryQueriesWith choose observe).map
    (fun tweak => (BitVec.ofNat 2176 tweak, observe tweak))

theorem query_answers_with_length (choose : WindowChoice)
    (observe : Nat -> Bool) :
    (queryAnswersWith choose observe).length =
      (recoverWith choose observe).queries := by
  simp [queryAnswersWith, recovery_queries_with_length]

theorem accepted_callback_count_cap (choose : WindowChoice)
    (observe : Nat -> Bool) :
    (acceptedTweaks (queryAnswersWith choose observe)).length <=
      16646018 := by
  have accepted := accepted_tweaks_le_queries
    (queryAnswersWith choose observe)
  rw [query_answers_with_length] at accepted
  exact le_trans accepted (recoverWith_query_cap choose observe)

/- Callback inputs are indexed by occurrence, since a tweak can be queried
again in a later round with different accumulated knowledge. -/
def callbackChecks (choose : WindowChoice) (observe : Nat -> Bool)
    (rows : Nat -> List Nat) : List (List Nat) :=
  (List.range (acceptedTweaks (queryAnswersWith choose observe)).length).map rows

theorem callback_checks_count (choose : WindowChoice)
    (observe : Nat -> Bool) (rows : Nat -> List Nat) :
    (callbackChecks choose observe rows).length =
      (acceptedTweaks (queryAnswersWith choose observe)).length := by
  simp [callbackChecks]

theorem parametric_callback_xor_bit_cap (choose : WindowChoice)
    (observe : Nat -> Bool) (rows : Nat -> List Nat)
    (rowBound : forall index row, row ∈ rows index -> row < 2 ^ 128)
    (countBound : forall index, (rows index).length <= 256) :
    128 * mapRowXorVisits
      (acceptedTweaks (queryAnswersWith choose observe)) +
      128 * Cryptopals.GCM65RankDescent65.batchVisits
        (callbackChecks choose observe rows) <=
      663275448565760 := by
  apply accepted_callback_xor_bit_cap
    (queryAnswersWith choose observe)
    (callbackChecks choose observe rows)
  . rw [query_answers_with_length]
    have cap := recoverWith_query_cap choose observe
    omega
  . rw [callback_checks_count]
  . intro checked member row rowMember
    rw [callbackChecks, List.mem_map] at member
    obtain ⟨index, _, eq⟩ := member
    subst checked
    exact rowBound index row rowMember
  . intro checked member
    rw [callbackChecks, List.mem_map] at member
    obtain ⟨index, _, eq⟩ := member
    subst checked
    exact countBound index

end Cryptopals.GCM65ParametricCallbackTrace65
