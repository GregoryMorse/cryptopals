import GCM65RankDescent65
import GCM64OptimizedController

set_option autoImplicit false

namespace Cryptopals.GCM65FallbackKnowledgeRankWork65

open Cryptopals.GCM65RankDescent65
open Cryptopals.GCM64OptimizedController

/-- Source call count for ordinary `Independent(knowledge)` passes outside
the accepted-query callback: one condition check per round plus terminal,
one normalization and one post-update check per round, and one pass each
for final-key resolution and the returned rank. -/
def knowledgePassLimit (rounds : Nat) : Nat := 3 * rounds + 3

theorem knowledge_pass_limit_cap (rounds : Nat) (roundBound : rounds ≤ 127) :
    knowledgePassLimit rounds ≤ 384 := by
  unfold knowledgePassLimit
  omega

/-- At most 32 new 128-bit difference rows are appended per completed
round. This is a conservative bound before the next normalization pass. -/
def knowledgeRowLimit (rounds : Nat) : Nat := 32 * rounds

theorem knowledge_row_limit_cap (rounds : Nat) (roundBound : rounds ≤ 127) :
    knowledgeRowLimit rounds ≤ 4064 := by
  unfold knowledgeRowLimit
  omega

/-- Charge each pivot visit four 128-bit primitives for nonzero/leading-bit
tests, basis access and possible XOR, plus one 128-bit preparation charge
per input row. This is a fixed-width mathematical model; dictionary/list
allocation and language runtime are separate. -/
def knowledgeRankBitUnits (passes : List (List Nat)) : Nat :=
  4 * 128 * batchVisits passes +
    128 * (passes.map List.length).sum

theorem total_knowledge_rows_le (passes : List (List Nat))
    (rowMax : ∀ rows ∈ passes, rows.length ≤ 4064) :
    (passes.map List.length).sum ≤ 4064 * passes.length := by
  induction passes with
  | nil => simp
  | cons head tail ih =>
    have headBound := rowMax head (by simp)
    have tailBound : ∀ rows ∈ tail, rows.length ≤ 4064 := by
      intro rows member
      exact rowMax rows (by simp [member])
    have rest := ih tailBound
    simp only [List.map_cons, List.sum_cons, List.length_cons]
    omega

theorem knowledge_rank_bit_units_cap (rounds : Nat)
    (passes : List (List Nat))
    (roundBound : rounds ≤ 127)
    (passCount : passes.length ≤ knowledgePassLimit rounds)
    (rowCount : ∀ rows ∈ passes,
      rows.length ≤ knowledgeRowLimit rounds)
    (bounded : ∀ rows ∈ passes, ∀ row ∈ rows, row < 2 ^ 128) :
    knowledgeRankBitUnits passes ≤ 102473662464 := by
  have passMax : passes.length ≤ 384 := by
    have limit := knowledge_pass_limit_cap rounds roundBound
    omega
  have rowMax : ∀ rows ∈ passes, rows.length ≤ 4064 := by
    intro rows member
    have size := rowCount rows member
    have limit := knowledge_row_limit_cap rounds roundBound
    omega
  have totalRows := total_knowledge_rows_le passes rowMax
  have visits := batch_visits_le_rows passes bounded
  unfold knowledgeRankBitUnits
  omega

theorem knowledge_rank_from_recovery (observe : Nat → Bool)
    (passes : List (List Nat))
    (passCount : passes.length ≤ knowledgePassLimit (recover observe).rounds)
    (rowCount : ∀ rows ∈ passes,
      rows.length ≤ knowledgeRowLimit (recover observe).rounds)
    (bounded : ∀ rows ∈ passes, ∀ row ∈ rows, row < 2 ^ 128) :
    knowledgeRankBitUnits passes ≤ 102473662464 :=
  knowledge_rank_bit_units_cap (recover observe).rounds passes
    (recover_round_cap observe) passCount rowCount bounded

end Cryptopals.GCM65FallbackKnowledgeRankWork65
