import CollisionCascadeController

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionCascadePublic

open CollisionJouxController

abbrev Small := Byte
abbrev Large := Byte × Byte

local instance : Fintype Small :=
  Fintype.ofEquiv (Fin 256) CollisionSourceSearch.byteEquivalence.symm

/-- MD strengthening for an already block-aligned message: 0x80, seven
zero bytes and the 64-bit big-endian original bit length. -/
def padding (levels : Nat) : List Block :=
  [[128] ++ List.replicate 7 0 ++ CollisionCounterEncoding.fixedBytes 8 (128 * levels)]

def domains (level : Nat) : Byte := BitVec.ofNat 8 level

theorem padding_one_block (levels : Nat) : (padding levels).length = 1 := rfl

theorem padding_block_width (levels : Nat) :
    CollisionByteMessages.UniformWidth 16 (padding levels) := by
  intro block member
  simp only [padding, List.mem_singleton] at member
  subst block
  simp [CollisionCounterEncoding.fixed_bytes_length]

theorem padding_length_field (levels : Nat) (within : levels ≤ 17) :
    Cryptopals.SRP.decodeInteger
      (CollisionCounterEncoding.fixedBytes 8 (128 * levels)) = 128 * levels := by
  apply CollisionCounterEncoding.fixed_bytes_decode
  omega

theorem padding_exact_bytes (message : List Block)
    (sized : CollisionByteMessages.UniformWidth 16 message) :
    (message ++ padding message.length).flatten =
      message.flatten ++ ([128] ++ List.replicate 7 0 ++
        CollisionCounterEncoding.fixedBytes 8 (8 * message.flatten.length)) := by
  rw [List.flatten_append, CollisionByteMessages.flatten_length 16 message sized]
  have bits : 8 * (message.length * 16) = 128 * message.length := by omega
  rw [bits]
  simp [padding]

theorem domain_byte_exact (level : Nat) (within : level < 17) :
    (domains level).toNat = level := by
  simp only [domains, BitVec.toNat_ofNat]
  exact Nat.mod_eq_of_lt (by omega)

theorem sixteen_bit_ceiling : Nat.size (Fintype.card Large) = 17 := by
  rw [CollisionSourceSearch.pair_output_card]
  decide +kernel

def solve (f : Small → Block → Small) (g : Large → Block → Large)
    (fInitial : Small) (gInitial : Large) :=
  CollisionCascadeController.run f CollisionCacheRepresentation.byteIndex domains fInitial
    (CollisionCascadeController.digest g gInitial padding) CollisionCacheRepresentation.pairIndex

theorem source_controller_total (f : Small → Block → Small) (g : Large → Block → Large)
    (fInitial : Small) (gInitial : Large) :
    ∃ report, solve f g fInitial gInitial = some report ∧
      CollisionCascadeController.Correct f fInitial
        (CollisionCascadeController.digest g gInitial padding) report ∧
      0 < report.construction.pairs.length ∧ report.construction.pairs.length ≤ 17 := by
  simpa only [solve, sixteen_bit_ceiling] using
    CollisionCascadeController.run_total f CollisionCacheRepresentation.byteIndex
      CollisionCacheRepresentation.byte_index_injective domains fInitial
      (CollisionCascadeController.digest g gInitial padding) CollisionCacheRepresentation.pairIndex
      CollisionCacheRepresentation.pair_index_injective ⟨gInitial⟩
      (by rw [CollisionSourceSearch.byte_output_card]; decide +kernel)

theorem no_exhaustion (f : Small → Block → Small) (g : Large → Block → Large)
    (fInitial : Small) (gInitial : Large) : solve f g fInitial gInitial ≠ none := by
  obtain ⟨report, returned, _⟩ := source_controller_total f g fInitial gInitial
  rw [returned]
  exact Option.some_ne_none report

theorem source_combined_collision (f : Small → Block → Small) (g : Large → Block → Large)
    (fInitial : Small) (gInitial : Large) (report : CollisionCascadeController.Report Small Large)
    (returned : solve f g fInitial gInitial = some report) :
    report.left.flatten ≠ report.right.flatten ∧
    (CollisionCascadeController.digest f fInitial padding report.left,
      CollisionCascadeController.digest g gInitial padding report.left) =
    (CollisionCascadeController.digest f fInitial padding report.right,
      CollisionCascadeController.digest g gInitial padding report.right) := by
  obtain ⟨actual, built, correct, _⟩ := source_controller_total f g fInitial gInitial
  have equal : actual = report := Option.some.inj (built.symm.trans returned)
  subst actual
  exact CollisionCascadeController.returned_combined_collision f padding fInitial
    (CollisionCascadeController.digest g gInitial padding) report correct

theorem source_materialized_messages (f : Small → Block → Small) (g : Large → Block → Large)
    (fInitial : Small) (gInitial : Large) (report : CollisionCascadeController.Report Small Large)
    (returned : solve f g fInitial gInitial = some report) :
    ((CollisionByteMessages.materialize report.construction.pairs).map List.flatten).length =
        2 ^ report.construction.pairs.length ∧
    ((CollisionByteMessages.materialize report.construction.pairs).map List.flatten).Nodup ∧
    ∀ message ∈ (CollisionByteMessages.materialize report.construction.pairs).map List.flatten,
      message.length = 16 * report.construction.pairs.length := by
  obtain ⟨actual, built, correct, _⟩ := source_controller_total f g fInitial gInitial
  have equal : actual = report := Option.some.inj (built.symm.trans returned)
  subst actual
  exact CollisionByteMessages.source_materialization report.construction.pairs correct.1.2.2.1

theorem source_complete_work (f : Small → Block → Small) (g : Large → Block → Large)
    (fInitial : Small) (gInitial : Large) (report : CollisionCascadeController.Report Small Large)
    (returned : solve f g fInitial gInitial = some report) :
    report.construction.calls + report.scoreWork +
        (2 ^ report.construction.pairs.length + 5) * (report.construction.pairs.length + 1) ≤
      report.construction.pairs.length * 257 +
        report.construction.pairs.length * (2 ^ report.construction.pairs.length *
          (report.construction.pairs.length + 1)) +
        (2 ^ report.construction.pairs.length + 5) * (report.construction.pairs.length + 1) := by
  obtain ⟨actual, built, correct, _⟩ := source_controller_total f g fInitial gInitial
  have equal : actual = report := Option.some.inj (built.symm.trans returned)
  subst actual
  have work := CollisionCascadeController.complete_program_work f fInitial
    (CollisionCascadeController.digest g gInitial padding) report correct
  have bound := work.trans (CollisionConstructionCosts.complete_cascade_program_bound
    report.construction.pairs.length (Fintype.card Small))
  simpa only [CollisionSourceSearch.byte_output_card] using bound

/-- Wrong output and no output are both impossible, for every compression
map on these finite state types, rather than only for a sampled fixture. -/
theorem source_failure_empty (f : Small → Block → Small) (g : Large → Block → Large)
    (fInitial : Small) (gInitial : Large) :
    ¬ (solve f g fInitial gInitial = none ∨
      ∃ report, solve f g fInitial gInitial = some report ∧
        (report.left.flatten = report.right.flatten ∨
          (CollisionCascadeController.digest f fInitial padding report.left,
            CollisionCascadeController.digest g gInitial padding report.left) ≠
          (CollisionCascadeController.digest f fInitial padding report.right,
            CollisionCascadeController.digest g gInitial padding report.right))) := by
  intro bad
  rcases bad with exhausted | ⟨report, returned, wrong⟩
  · exact no_exhaustion f g fInitial gInitial exhausted
  · obtain ⟨different, collision⟩ := source_combined_collision f g fInitial gInitial report returned
    rcases wrong with same | unequal
    · exact different same
    · exact unequal collision

end Cryptopals.CollisionCascadePublic
